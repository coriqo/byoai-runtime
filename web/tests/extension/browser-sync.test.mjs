// @vitest-environment node
/**
 * Daily counts to Coriqo from the extension alone (browser-sync.js,
 * browser-key.js and the service worker's uploader): the mapping from
 * local_counts, the deterministic batch id, the signing vector shared with the
 * Python shipper, the consent and managed gating, and when it stops.
 * Offline: stubbed chrome and fetch, no browser.
 */
import { describe, expect, it } from 'vitest'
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
const K = req(path.join(EXT, 'browser-key.js'))
const RECEIPTS = req(path.join(EXT, 'shield-receipts.js'))
const REKOR = req(path.join(EXT, 'rekor-anchor.js'))
const ACCOUNT_STORE = req(path.join(EXT, 'shield-account-store.js'))
const VECTOR = JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'browser_sync_vector.json'), 'utf8'))
const subtle = webcrypto.subtle
const enc = (s) => new TextEncoder().encode(s)

// The shipped ruleset, loaded the way the worker loads it.
const rulesCtx = { window: {} }
vm.createContext(rulesCtx)
vm.runInContext(read('shield-rules.js'), rulesCtx)
const TIERS = S.tierMap(rulesCtx.window.__shieldRules)

const vectorKey = () => subtle.importKey('pkcs8', Buffer.from(VECTOR.pkcs8_b64, 'base64'), { name: 'Ed25519' }, false, ['sign'])
const signWith = (key) => async (bytes) => 'ed25519:' + Buffer.from(await subtle.sign({ name: 'Ed25519' }, key, bytes)).toString('base64')

const counts = (days) => ({ v: 1, days })
const app = (o = {}) => ({ checked: 0, secrets: 0, personal: 0, warned: 0, rules: {}, ...o })

describe('signing vector shared with the Python shipper', () => {
  it('canonical bytes of the events and policy bodies match byoai.recorder.canonical', () => {
    expect(S.canonicalJson(VECTOR.events_body)).toBe(VECTOR.events_canonical)
    expect(S.canonicalJson(VECTOR.policy_body)).toBe(VECTOR.policy_canonical)
  })
  it('signatures over them match DeviceKey.sign byte for byte', async () => {
    const sign = signWith(await vectorKey())
    expect(await sign(enc(VECTOR.events_canonical))).toBe(VECTOR.events_signature)
    expect(await sign(enc(VECTOR.policy_canonical))).toBe(VECTOR.policy_signature)
  })
  it('the link proof is Coriqo\'s signed_message, signed the same way', async () => {
    const p = VECTOR.proof
    const msg = S.proofMessage(p.nonce, p.tenant_slug, VECTOR.public_key_hex)
    expect(new TextDecoder().decode(msg)).toBe(p.message)
    expect(await signWith(await vectorKey())(msg)).toBe(p.signature)
  })
  it('refuses what canonical JSON cannot promise, and a malformed proof input', () => {
    expect(() => S.canonicalJson({ a: 1.5 })).toThrow()
    expect(() => S.canonicalJson({ a: NaN })).toThrow()
    expect(() => S.proofMessage('x\ny', 'acme', VECTOR.public_key_hex)).toThrow('bad_nonce')
    expect(() => S.proofMessage(VECTOR.proof.nonce, 'acme\nother', VECTOR.public_key_hex)).toThrow('bad_tenant')
    expect(() => S.proofMessage(VECTOR.proof.nonce, 'acme', 'AB'.repeat(32))).toThrow('bad_key')
  })
})

// A minimal IndexedDB: enough for browser-key.js, and it stores the CryptoKey object as is.
function fakeIdb() {
  const data = new Map()
  const done = (r, v) => { setTimeout(() => { r.result = v; r.onsuccess?.() }, 0); return r }
  const tx = () => {
    const t = { objectStore: () => ({
      get: (k) => done({}, data.get(k)),
      put: (v, k) => { data.set(k, v); setTimeout(() => t.oncomplete?.(), 0) },
      delete: (k) => { data.delete(k); setTimeout(() => t.oncomplete?.(), 0) },
    }) }
    return t
  }
  const db = { transaction: tx, createObjectStore: () => {}, close: () => {} }
  let made = false
  return { data, open: () => { const r = { result: db }; setTimeout(() => { if (!made) { made = true; r.onupgradeneeded?.() } r.onsuccess?.() }, 0); return r } }
}

describe('browser key', () => {
  it('is Ed25519, not extractable, kept as a CryptoKey, and the same on every use', async () => {
    const idb = fakeIdb()
    const a = await K.publicKeyHex({ idb, subtle })
    const b = await K.publicKeyHex({ idb, subtle })
    expect(a).toMatch(/^[0-9a-f]{64}$/)
    expect(b).toBe(a)
    const kept = idb.data.get('device')
    expect(kept.privateKey.extractable).toBe(false)
    expect(kept.privateKey.algorithm.name).toBe('Ed25519')
    await expect(subtle.exportKey('pkcs8', kept.privateKey)).rejects.toThrow()
    const sig = await K.sign(enc('hello'), { idb, subtle })
    expect(sig).toMatch(/^ed25519:/)
    expect(await subtle.verify({ name: 'Ed25519' }, kept.publicKey, Buffer.from(sig.slice(8), 'base64'), enc('hello'))).toBe(true)
    await K.forget({ idb })
    expect(await K.publicKeyHex({ idb, subtle })).not.toBe(a)
  })
  it('only the service worker loads it: no page or content script does', () => {
    const manifest = read('manifest.json')
    expect(manifest).not.toContain('browser-key.js')
    for (const page of ['popup.html', 'login.html', 'welcome.html']) expect(read(page)).not.toContain('browser-key.js')
    const loaded = [...read('background.js').matchAll(/importScripts\(([^)]*)\)/g)].flatMap((m) => m[1].match(/'[^']+'/g))
    for (const f of ['browser-key.js', 'browser-sync.js']) expect(loaded).toContain(`'${f}'`)
  })
})

describe('mapping local_counts to DailyIn', () => {
  it('maps checked/secrets/personal to messages/blocked/redacted, rules to tier:rule, and never sends warned', () => {
    const rows = S.deltaRows(counts({ '2026-11-28': {
      chatgpt: app({ checked: 5, secrets: 1, personal: 2, warned: 4, rules: { emails: 2, jwt: 1, credential_assign: 1 } }),
    } }), {}, TIERS)
    expect(rows).toEqual([{ date: '2026-11-28', app: 'chatgpt', messages: 5, blocked: 1, redacted: 2,
      flags: { 'pii:emails': 2, 'high:jwt': 1, 'high:credential_assign': 1 } }])
    expect(JSON.stringify(rows)).not.toContain('warn')
  })
  it('the ruleset tiers map secret->high, pii->pii, flag->agent', () => {
    expect(TIERS.emails).toBe('pii')
    expect(TIERS.jwt).toBe('high')
    expect(TIERS.tool_intent).toBe('agent')
  })
  it('drops a rule with no known tier, an unknown app and a malformed day', () => {
    const rows = S.deltaRows(counts({
      '2026-11-28': { claude: app({ checked: 1, rules: { not_a_rule: 3, emails: 1 } }), other: app({ checked: 9 }) },
      'yesterday': { claude: app({ checked: 7 }) },
    }), {}, TIERS)
    expect(rows).toEqual([{ date: '2026-11-28', app: 'claude', messages: 1, blocked: 0, redacted: 0, flags: { 'pii:emails': 1 } }])
  })
  it('sends only what grew since the last acknowledged batch', () => {
    const c1 = counts({ '2026-11-28': { claude: app({ checked: 3, rules: { emails: 1 } }) } })
    const sent = S.applySent({}, S.deltaRows(c1, {}, TIERS))
    expect(S.deltaRows(c1, sent, TIERS)).toEqual([])
    const c2 = counts({ '2026-11-28': { claude: app({ checked: 5, rules: { emails: 1, jwt: 2 } }) } })
    expect(S.deltaRows(c2, sent, TIERS)).toEqual([{ date: '2026-11-28', app: 'claude', messages: 2, blocked: 0, redacted: 0, flags: { 'high:jwt': 2 } }])
  })
  it('a batch body has exactly BatchIn\'s fields and DailyIn rows', () => {
    const rows = S.deltaRows(counts({ '2026-11-28': { claude: app({ checked: 1 }) } }), {}, TIERS)
    const body = S.batchBody({ deviceId: 'dev-1', batchId: 'ab'.repeat(32), rows, now: Date.UTC(2026, 10, 28, 12) })
    expect(Object.keys(body).sort()).toEqual(['batch_id', 'daily', 'device_id', 'level', 'sent_at'])
    expect(body.level).toBe('daily')
    expect(body.sent_at).toBe('2026-11-28T12:00:00Z')
    expect(Object.keys(body.daily[0]).sort()).toEqual(['app', 'blocked', 'date', 'flags', 'messages', 'redacted'])
  })
})

describe('batch_id', () => {
  const rows = [{ date: '2026-11-28', app: 'claude', messages: 1, blocked: 0, redacted: 0, flags: {} }]
  it('is 64 hex and the same for the same batch (a retry is a duplicate)', async () => {
    const a = await S.batchId({ deviceId: 'd', rows, sent: {}, subtle })
    expect(a).toMatch(/^[0-9a-f]{64}$/)
    expect(await S.batchId({ deviceId: 'd', rows, sent: {}, subtle })).toBe(a)
  })
  it('differs for another device, and for the same increase made again later', async () => {
    const a = await S.batchId({ deviceId: 'd', rows, sent: {}, subtle })
    expect(await S.batchId({ deviceId: 'e', rows, sent: {}, subtle })).not.toBe(a)
    expect(await S.batchId({ deviceId: 'd', rows, sent: S.applySent({}, rows), subtle })).not.toBe(a)
  })
})

describe('who decides whether counts are shared', () => {
  it('default: the person, ticked', () => {
    expect(S.sharePolicy(undefined, undefined)).toEqual({ visible: true, locked: false, on: true })
    expect(S.sharePolicy(undefined, { on: false }).on).toBe(false)
  })
  it('"daily" forces it on and locks it; "off" forces it off and hides it', () => {
    expect(S.sharePolicy('daily', { on: false })).toEqual({ visible: true, locked: true, on: true })
    expect(S.sharePolicy('off', { on: true })).toEqual({ visible: false, locked: true, on: false })
  })
  it('the managed schema names the key with exactly those values', () => {
    const schema = JSON.parse(read('managed_schema.json'))
    expect(schema.properties.coriqo_browser_sync.enum).toEqual(['daily', 'off'])
  })
  it('the connect page and the popup show the consent text', () => {
    const text = 'how many messages were checked, blocked or masked, per app. Never your messages.'
    for (const page of ['login.html', 'popup.html']) {
      expect(read(page)).toContain('Share daily counts with')
      expect(read(page)).toContain(text)
    }
    expect(read('login.html')).toMatch(/id="share-counts" checked/)
  })
})

// A scripted Coriqo: answers in order, records every request.
function coriqo(answers) {
  const calls = []
  const fetchImpl = async (url, init) => {
    calls.push({ url, init, body: JSON.parse(init.body) })
    const a = answers.shift() ?? { status: 200, body: { accepted: 1, duplicates: 0 } }
    if (a.throws) throw new TypeError('offline')
    return { status: a.status, ok: a.status >= 200 && a.status < 300, json: async () => a.body }
  }
  return { calls, fetchImpl }
}
const DEVICE = { base: 'https://app.coriqo.io', device_id: 'dev-123' }
const LOCAL = counts({ '2026-11-28': { claude: app({ checked: 2, rules: { emails: 1 } }) } })

async function round(answers, state = {}, local = LOCAL) {
  const c = coriqo(answers)
  const sign = signWith(await vectorKey())
  const saved = []
  const r = await S.uploadOnce({ fetchImpl: c.fetchImpl, sign, subtle, device: DEVICE, state, localCounts: local, tiers: TIERS,
    now: Date.now(), save: async (s) => { saved.push(JSON.parse(JSON.stringify(s))) } })
  return { ...r, calls: c.calls, saved }
}

describe('uploader', () => {
  it('fetches the policy once, then posts a signed daily batch', async () => {
    const r = await round([{ status: 200, body: { changed: true, envelope: { document: { version: 4 } } } }, { status: 200, body: { accepted: 1 } }])
    expect(r.calls.map((c) => c.url)).toEqual(['https://app.coriqo.io/v1/shield/policy', 'https://app.coriqo.io/v1/shield/events'])
    const ev = r.calls[1]
    expect(ev.init.headers['x-coriqo-device']).toBe('dev-123')
    expect(ev.init.headers['x-coriqo-signature']).toMatch(/^ed25519:/)
    expect(ev.init.credentials).toBe('omit')
    expect(ev.init.body).toBe(S.canonicalJson(ev.body)) // the signed bytes are the sent bytes
    expect(ev.body.daily).toEqual([{ date: '2026-11-28', app: 'claude', messages: 2, blocked: 0, redacted: 0, flags: { 'pii:emails': 1 } }])
    expect(r.outcome).toBe('ok')
    expect(r.state.policy_version).toBe(4)
    expect(r.state.inflight).toBeNull()
    expect(r.saved[0].inflight.batch_id).toBe(ev.body.batch_id) // stored before it went out
    const again = await round([], r.state)
    expect(again.outcome).toBe('nothing')
    expect(again.calls).toEqual([])
  })
  it('a failed send keeps the batch and resends it unchanged, same batch_id', async () => {
    const first = await round([{ status: 200, body: { changed: false } }, { status: 503, body: null }])
    expect(first.outcome).toBe('retry')
    const more = counts({ '2026-11-28': { claude: app({ checked: 9, rules: { emails: 4 } }) } })
    const second = await round([{ status: 200, body: { accepted: 1 } }], first.state, more)
    expect(second.calls).toHaveLength(1)
    expect(second.calls[0].body.batch_id).toBe(first.calls[1].body.batch_id)
    expect(second.calls[0].body.daily).toEqual(first.calls[1].body.daily)
    const third = await round([{ status: 200, body: { accepted: 1 } }], second.state, more)
    expect(third.calls[0].body.daily[0].messages).toBe(7) // then what grew meanwhile
  })
  it('409 level_mismatch with assigned "seal": the admin turned sharing off, and it stops', async () => {
    const r = await round([{ status: 200, body: {} }, { status: 409, body: { error: 'level_mismatch', assigned: 'seal' } }])
    expect(r.outcome).toBe('admin_off')
    expect(r.state.stopped).toBe('admin_off')
    const after = await round([], r.state)
    expect(after.calls).toEqual([])
    expect(after.outcome).toBe('stopped')
  })
  for (const status of [401, 403, 404]) {
    it(`${status}: disconnected, and it stops (on the policy fetch or the upload)`, async () => {
      const p = await round([{ status, body: { detail: 'This device has been revoked.' } }])
      expect(p.state.stopped).toBe('disconnected')
      expect(p.calls).toHaveLength(1)
      const e = await round([{ status: 200, body: {} }, { status, body: { detail: 'x' } }])
      expect(e.state.stopped).toBe('disconnected')
      expect((await round([], e.state)).calls).toEqual([])
    })
  }
  it('a stale or future sent_at is a clock problem, not a disconnect', async () => {
    const r = await round([{ status: 200, body: {} }, { status: 401, body: { detail: "Request is stale or dated in the future; check this Mac's clock." } }])
    expect(r.state.stopped).toBeUndefined()
    expect(r.state.last_error).toBe('clock')
    expect(r.state.inflight).toBeTruthy()
  })
  it('offline keeps everything for the next round', async () => {
    const r = await round([{ throws: true }])
    expect(r.outcome).toBe('retry')
    expect(r.state.policy_at).toBeUndefined()
  })
})

// The service worker's uploader, with a stubbed chrome: it never uploads with a Shield app around.
function extract(src, name) {
  const s = src.indexOf(`async function ${name}`)
  if (s < 0) throw new Error(name)
  return src.slice(s, src.indexOf('\n}\n', s) + 2)
}
async function tick({ pinned, shieldUp = false, share, managed, consent = true, device = DEVICE, state = {} }) {
  const bgSrc = read('background.js')
  const consts = bgSrc.slice(bgSrc.indexOf('const BROWSER_DEVICE_KEY'), bgSrc.indexOf('async function managedBrowserSync'))
  const code = consts + ['managedBrowserSync', 'shieldAnswers', 'desktopShieldPresent', 'browserSyncTick'].map((n) => extract(bgSrc, n)).join('\n')
    + `\nconst RECEIPT_KEY = ${/const RECEIPT_KEY = ('[^']+')/.exec(bgSrc)[1]}`
    + '\nlet browserSyncBusy = false\nreturn browserSyncTick'
  const store = { coriqo_browser_device: device, coriqo_browser_share: share, coriqo_browser_state: state, local_counts: LOCAL, pinned_shield: pinned }
  const coriqoCalls = []
  const fetchImpl = async (url, init) => {
    if (String(url).startsWith('http://127.0.0.1')) { if (shieldUp) return { status: 200, ok: true }; throw new TypeError('refused') }
    coriqoCalls.push(url)
    return { status: 200, ok: true, json: async () => ({}) }
  }
  const chrome = { storage: {
    local: { get: async (keys) => Object.fromEntries([].concat(keys).map((k) => [k, store[k]])), set: async (o) => { Object.assign(store, o) } },
    managed: { get: async () => (managed ? { coriqo_browser_sync: managed } : {}) },
  } }
  const key = await vectorKey()
  const g = { BrowserSync: S, BrowserKey: { sign: signWith(key) }, ShieldReceipts: RECEIPTS, ShieldAccountStore: ACCOUNT_STORE, RekorAnchor: REKOR }
  const fn = new Function('chrome', 'fetch', 'globalThis', 'crypto', 'restore', 'consentOn', 'STATS', 'PIN_KEY', 'getEndpoint', 'RULE_TIERS', code)(
    chrome, fetchImpl, g, webcrypto, async () => {}, consent, { KEY: 'local_counts' }, 'pinned_shield',
    async () => 'http://127.0.0.1:17831/api/browser', TIERS)
  const outcome = await fn({ force: true })
  return { outcome, coriqoCalls, store }
}

describe('service worker uploader gating', () => {
  it('uploads when no Shield answers, none was paired, and sharing is on', async () => {
    const r = await tick({})
    expect(r.outcome).toBe('ok')
    expect(r.coriqoCalls).toEqual(['https://app.coriqo.io/v1/shield/policy', 'https://app.coriqo.io/v1/shield/events'])
  })
  it('never uploads when a Shield app answers, or one was ever paired', async () => {
    expect((await tick({ shieldUp: true })).coriqoCalls).toEqual([])
    expect((await tick({ pinned: 'AAAA' })).coriqoCalls).toEqual([])
  })
  it('never uploads when the person unticked it, the admin set "off", or capture consent is off', async () => {
    expect((await tick({ share: { on: false } })).coriqoCalls).toEqual([])
    expect((await tick({ managed: 'off', share: { on: true } })).coriqoCalls).toEqual([])
    expect((await tick({ consent: false })).coriqoCalls).toEqual([])
  })
  it('"daily" from the admin uploads even if the person had unticked it', async () => {
    expect((await tick({ managed: 'daily', share: { on: false } })).outcome).toBe('ok')
  })
  it('never uploads once stopped, or with no linked device', async () => {
    expect((await tick({ state: { stopped: 'admin_off' } })).coriqoCalls).toEqual([])
    expect((await tick({ state: { stopped: 'disconnected' } })).coriqoCalls).toEqual([])
    expect((await tick({ device: null })).coriqoCalls).toEqual([])
  })
})
