/**
 * Monitoring seats (2026-12-08): every member may link a computer for free; monitoring (reporting to Coriqo, the
 * managed policy) is licensed per computer. A computer without a seat is local-only: protected here with its own
 * settings, sending nothing. These tests cover the extension's side of that contract:
 *   - POST /v1/enroll/self answers success with `monitoring`, seats and `can_upgrade` (402/409 only from older servers)
 *   - POST /v1/shield/policy answers `monitoring: "off"` for a computer without a seat
 *   - POST /v1/shield/events answers 402 `monitoring_not_licensed` for it
 */
import { describe, expect, it, beforeEach, afterEach } from 'vitest'
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import { webcrypto } from 'node:crypto'
import path from 'node:path'
import vm from 'node:vm'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')
const req = createRequire(import.meta.url)
const S = req(path.join(EXT, 'browser-sync.js'))
const L = req(path.join(EXT, 'coriqo-link.js'))
const J = req(path.join(EXT, 'link-job.js'))
const subtle = webcrypto.subtle

const rulesCtx = { window: {} }
vm.createContext(rulesCtx)
vm.runInContext(read('shield-rules.js'), rulesCtx)
const TIERS = S.tierMap(rulesCtx.window.__shieldRules)

const counts = (days) => ({ v: 1, days })
const app = (o = {}) => ({ checked: 0, secrets: 0, personal: 0, warned: 0, rules: {}, ...o })
const DEVICE = { base: 'https://app.coriqo.io', device_id: 'dev-123' }
const T0 = Date.UTC(2026, 11, 9, 12, 0, 0)
const HOUR = 60 * 60 * 1000

function coriqo(answers) {
  const calls = []
  const fetchImpl = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) })
    const a = answers.shift() ?? { status: 200, body: { accepted: 1, duplicates: 0 } }
    if (a.throws) throw new TypeError('offline')
    return { status: a.status, ok: a.status >= 200 && a.status < 300, json: async () => a.body }
  }
  return { calls, fetchImpl }
}
const sign = async () => 'ed25519:sig'
async function round(answers, state = {}, local, now = T0, extra = {}) {
  const c = coriqo(answers)
  const r = await S.uploadOnce({ fetchImpl: c.fetchImpl, sign, subtle, device: DEVICE, state, localCounts: local, tiers: TIERS,
    now, save: async () => {}, ...extra })
  return { ...r, calls: c.calls.map((x) => x.url.replace(DEVICE.base, '')), bodies: c.calls.map((x) => x.body) }
}
const NOT_LICENSED = { status: 402, body: { error: 'monitoring_not_licensed' } }
const OFF = { status: 200, body: { changed: false, version: null, monitoring: 'off' } }
const ON = { status: 200, body: { changed: false, version: 3, monitoring: 'on' } }

describe('classify', () => {
  it('402 monitoring_not_licensed is not_licensed (top level or in detail), a pause and never a stop', () => {
    expect(S.classify(402, { error: 'monitoring_not_licensed' })).toBe('not_licensed')
    expect(S.classify(402, { detail: { error: 'monitoring_not_licensed' } })).toBe('not_licensed')
    expect(S.STOPS).not.toContain('not_licensed')
  })
  it('any other 402 is still a retry, and 409 seal still stops', () => {
    expect(S.classify(402, { error: 'payment_required' })).toBe('retry')
    expect(S.classify(402, null)).toBe('retry')
    expect(S.classify(409, { error: 'level_mismatch', assigned: 'seal' })).toBe('admin_off')
  })
})

describe('uploader without a monitoring seat', () => {
  const before = counts({ '2026-12-09': { claude: app({ checked: 5, rules: { emails: 2 } }) } })
  const later = counts({ '2026-12-09': { claude: app({ checked: 8, rules: { emails: 3 } }) } })

  it('policy monitoring "off": pauses before any upload, and sends nothing', async () => {
    const r = await round([OFF], {}, before)
    expect(r.calls).toEqual(['/v1/shield/policy'])
    expect(r.outcome).toBe('not_licensed')
    expect(r.state).toMatchObject({ paused: 'not_licensed', monitoring: 'off', policy_at: null, policy_checked_at: T0, last_error: null })
    expect(r.state.stopped).toBeUndefined()
  })
  it('events 402 monitoring_not_licensed: pauses and drops the refused batch', async () => {
    const r = await round([{ status: 200, body: { changed: false } }, NOT_LICENSED], {}, before)
    expect(r.calls).toEqual(['/v1/shield/policy', '/v1/shield/events'])
    expect(r.outcome).toBe('not_licensed')
    expect(r.state.paused).toBe('not_licensed')
    expect(r.state.inflight).toBeNull()
    expect(r.state.stopped).toBeUndefined()
  })
  it('while paused, only the policy is asked: every 6 hours, or a minute apart when the popup opens', async () => {
    const paused = (await round([OFF], {}, before)).state
    expect((await round([], paused, later, T0 + 5 * HOUR)).calls).toEqual([])
    expect((await round([], paused, later, T0 + 30_000, { recheck: true })).calls).toEqual([])
    const asked = await round([OFF], paused, later, T0 + 61_000, { recheck: true })
    expect(asked.calls).toEqual(['/v1/shield/policy'])
    expect(asked.state.policy_checked_at).toBe(T0 + 61_000)
    expect((await round([OFF], paused, later, T0 + 6 * HOUR)).calls).toEqual(['/v1/shield/policy'])
  })
  it('monitoring on again: resumes from that moment, so nothing counted while paused is sent', async () => {
    const paused = (await round([OFF], {}, before)).state
    const resumed = await round([ON], paused, later, T0 + 6 * HOUR)
    expect(resumed.calls).toEqual(['/v1/shield/policy'])
    expect(resumed.outcome).toBe('resumed')
    expect(resumed.state).toMatchObject({ paused: null, monitoring: 'on', resumed_at: T0 + 6 * HOUR, policy_version: 3 })
    expect(resumed.state.sent).toEqual(S.snapshot(later, TIERS))
    // The next round sends only what grows after it.
    const nothing = await round([], resumed.state, later, T0 + 6 * HOUR + 1)
    expect(nothing.outcome).toBe('nothing')
    const grew = counts({ '2026-12-09': { claude: app({ checked: 9, rules: { emails: 3 } }) } })
    const sent = await round([], resumed.state, grew, T0 + 7 * HOUR)
    expect(sent.calls).toEqual(['/v1/shield/events'])
    expect(sent.bodies[0].daily).toEqual([{ date: '2026-12-09', app: 'claude', messages: 1, blocked: 0, redacted: 0, flags: {} }])
  })
  it('an older Coriqo answer without the field also resumes a paused computer', async () => {
    const paused = (await round([NOT_LICENSED], {}, before)).state
    expect(paused.paused).toBe('not_licensed')
    const r = await round([{ status: 200, body: { changed: false } }], paused, later, T0 + 6 * HOUR)
    expect(r.outcome).toBe('resumed')
  })
  it('offline while paused stays paused and asks again on the next hourly round', async () => {
    const paused = (await round([OFF], {}, before)).state
    const r = await round([{ throws: true }], paused, later, T0 + 6 * HOUR)
    expect(r.state.paused).toBe('not_licensed')
    expect(r.outcome).toBe('retry')
    expect((await round([OFF], r.state, later, T0 + 7 * HOUR)).calls).toEqual(['/v1/shield/policy'])
  })
  it('a monitored answer records monitoring "on"', async () => {
    const r = await round([ON, { status: 200, body: { accepted: 1 } }], {}, before)
    expect(r.state.monitoring).toBe('on')
    expect(r.outcome).toBe('ok')
  })
  it('spotted sites never go while paused', async () => {
    const paused = (await round([OFF], {}, before)).state
    const c = coriqo([])
    const d = await S.discoveredOnce({ fetchImpl: c.fetchImpl, sign, subtle, device: DEVICE, state: paused,
      discovered: [{ v: 1, domain: 'x.ai', signal: 'sse', confidence: 0.9, first_seen: '2026-12-09' }], localDay: () => '2026-12-09', now: T0 })
    expect(d.outcome).toBe('nothing')
    expect(c.calls).toEqual([])
  })
})

describe('the enrol answer', () => {
  const enrol = (status, body) => L.requestEnrolGrant({
    fetchImpl: async () => ({ status, ok: status >= 200 && status < 300, json: async () => body }),
    base: 'https://app.coriqo.io', accessToken: 'at', tenant: 'coriqo_msp_usa', device: { publicKey: 'k' } })
  it('reads monitoring, seats and the upgrade link (https only, as given)', async () => {
    const g = await enrol(201, { token: 't', device_index: 5, device_limit: null, monitoring: 'off', seats_used: 3, seats_licensed: 3,
      upgrade_url: 'https://app.coriqo.io/billing', can_upgrade: true })
    expect(g).toMatchObject({ ok: true, deviceIndex: 5, deviceLimit: null, monitoring: 'off', seatsUsed: 3, seatsLicensed: 3,
      upgradeUrl: 'https://app.coriqo.io/billing', canUpgrade: true })
    const odd = await enrol(201, { token: 't', monitoring: 'maybe', upgrade_url: 'http://x.test/', can_upgrade: 'yes', seats_licensed: null })
    expect(odd).toMatchObject({ monitoring: null, upgradeUrl: null, canUpgrade: false, seatsLicensed: null })
  })
  it('an older Coriqo: no monitoring word, and its 402/409 device limit is still understood', async () => {
    expect((await enrol(201, { token: 't', device_index: 2, device_limit: 5 })).monitoring).toBeNull()
    for (const status of [402, 409]) {
      expect(await enrol(status, { error: 'device_limit_reached', limit: 3, count: 3, upgrade_url: 'https://u.test/' }))
        .toEqual({ ok: false, reason: 'device_limit_reached', limit: 3, count: 3, upgradeUrl: 'https://u.test/' })
    }
  })
})

describe('what the popup and sign-in page say', () => {
  const link = { tenant: 'coriqo_msp_usa', device_index: 5, monitoring: 'off' }
  it('not monitored: a neutral line, and "ask your admin" for someone who cannot buy', () => {
    const n = L.monitoringNotice(link, { state: 'off', at: T0 }, T0)
    expect(n).toEqual({ kind: 'off', text: 'Protected on this computer only. Not monitored by Coriqo MSP, United States.',
      ask: 'Ask your Coriqo admin to turn on monitoring.', upgradeUrl: null })
    expect(L.linkSummary(link)).toBe('Connected to Coriqo: Coriqo MSP, United States.') // no "Device 5 of …"
  })
  it('the upgrade link only when Coriqo said this person can buy, and only https', () => {
    const buyer = { ...link, can_upgrade: true, upgrade_url: 'https://app.coriqo.io/billing' }
    expect(L.monitoringNotice(buyer, null, T0)).toMatchObject({ ask: '', upgradeUrl: 'https://app.coriqo.io/billing' })
    expect(L.monitoringNotice({ ...link, upgrade_url: 'https://app.coriqo.io/billing' }, null, T0).upgradeUrl).toBeNull()
    expect(L.monitoringNotice({ ...buyer, upgrade_url: 'javascript:alert(1)' }, null, T0).upgradeUrl).toBeNull()
  })
  it('the live word wins over the link\'s, and "Monitoring is now on" shows for three days after it came on', () => {
    expect(L.monitoringNotice(link, { state: 'on', at: T0 }, T0)).toBeNull()
    const on = { state: 'on', at: T0, resumed_at: T0 }
    expect(L.monitoringNotice(link, on, T0 + HOUR).text).toMatch(/^Monitoring is now on\./)
    expect(L.monitoringNotice(link, on, T0 + 4 * 24 * HOUR)).toBeNull()
    expect(L.monitoringNotice({ ...link, monitoring: undefined }, null, T0)).toBeNull() // an older Coriqo: nothing to say
    expect(L.monitoringNotice(null, { state: 'off' }, T0)).toBeNull()
  })
  it('the link result sentence', () => {
    expect(L.linkedNotMonitoredText('coriqo_msp_usa')).toBe('Connected to Coriqo MSP, United States. This computer is protected here; '
      + "your organization hasn't turned on monitoring for it yet, so nothing is reported to Coriqo.")
  })
  it('the popup and sign-in page carry the line and the re-check', () => {
    expect(read('popup.html')).toContain('id="monitoring-line"')
    expect(read('popup.js')).toContain("type: 'agent.browserMonitoringRecheck'")
    expect(read('login.html')).toContain('id="linked-monitoring"')
    expect(read('background.js')).toContain("case 'agent.browserMonitoringRecheck'")
  })
})

describe('linking a browser without a monitoring seat', () => {
  let store
  const realFetch = globalThis.fetch
  beforeEach(() => { store = {} })
  afterEach(() => { globalThis.fetch = realFetch })
  const chrome = () => ({
    runtime: { getManifest: () => ({ version: '9.9.9' }) },
    storage: {
      managed: { get: async () => ({}) },
      local: {
        get: async (keys) => {
          const list = keys == null ? Object.keys(store) : [].concat(keys)
          return Object.fromEntries(list.filter((k) => k in store).map((k) => [k, store[k]]))
        },
        set: async (o) => { Object.assign(store, JSON.parse(JSON.stringify(o))) },
        remove: async (keys) => { for (const k of [].concat(keys)) delete store[k] },
      },
    },
  })
  async function link(enrolBody) {
    store.coriqo_session = { access_token: 'at', refresh_token: 'rt', expires_at: Date.now() + 10 * HOUR, tenant_slug: 'coriqo_msp_usa' }
    const fetchImpl = async (url) => {
      const p = new URL(url).pathname
      const body = p.endsWith('/nonce') ? { nonce: 'n1' } : enrolBody
      return { status: 200, ok: true, json: async () => body }
    }
    globalThis.fetch = fetchImpl
    const deps = {
      chrome: chrome(), fetch: fetchImpl, crypto: webcrypto, platform: 'MacIntel',
      policyEnabled: async () => true,
      checkServer: async () => ({ state: 'unreachable', endpoint: 'http://127.0.0.1:7323/api/browser' }),
      pairSecret: async () => null,
      browser: async (m) => {
        if (m.type === 'agent.browserKey') return { public_key_hex: 'ab'.repeat(32) }
        if (m.type === 'agent.browserProof') return { public_key_hex: 'ab'.repeat(32), signature: 'ed25519:s' }
        if (m.type === 'agent.browserRedeem') { store.coriqo_browser_device = { device_id: 'dev-9' }; return { ok: true } }
        return null
      },
    }
    return J.run(deps, { base: 'https://app.coriqo.io', tenant: 'coriqo_msp_usa' })
  }
  it('is connected, not an error: says so, and records the seat answer', async () => {
    const r = await link({ token: 'tok', device_index: 4, device_limit: null, monitoring: 'off', seats_used: 3, seats_licensed: 3,
      upgrade_url: 'https://app.coriqo.io/billing', can_upgrade: false })
    expect(r.ok).toBe(true)
    expect(r.monitoring).toBe('off')
    expect(r.text).toBe(L.linkedNotMonitoredText('coriqo_msp_usa'))
    expect(store.coriqo_link).toMatchObject({ tenant: 'coriqo_msp_usa', device_id: 'dev-9', kind: 'browser', monitoring: 'off' })
    expect(store.coriqo_link.upgrade_url).toBeUndefined() // only for someone who may buy
    expect(store[L.MONITORING_KEY]).toMatchObject({ state: 'off' })
    expect(store[J.JOB_KEY]).toMatchObject({ state: 'done', monitoring: 'off' })
  })
  it('keeps the upgrade link for someone who can buy; a monitored link has no extra text', async () => {
    const r = await link({ token: 'tok', monitoring: 'off', upgrade_url: 'https://app.coriqo.io/billing', can_upgrade: true })
    expect(store.coriqo_link).toMatchObject({ can_upgrade: true, upgrade_url: 'https://app.coriqo.io/billing' })
    expect(r.ok).toBe(true)
    const on = await link({ token: 'tok', device_index: 1, device_limit: 3, monitoring: 'on' })
    expect(on).toEqual({ ok: true, link: store.coriqo_link })
    expect(store[L.MONITORING_KEY]).toMatchObject({ state: 'on' })
  })
  it('an older Coriqo (no word) leaves no monitoring record behind', async () => {
    store[L.MONITORING_KEY] = { state: 'off', at: 1 }
    const r = await link({ token: 'tok', device_index: 2, device_limit: 5 })
    expect(r).toEqual({ ok: true, link: store.coriqo_link })
    expect(store[L.MONITORING_KEY]).toBeUndefined()
  })
})
