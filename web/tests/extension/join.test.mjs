// Joining a Coriqo workspace by paying: the helpers the login page and the background script use.
import { describe, expect, it } from 'vitest'
import { createRequire } from 'node:module'
import { REPO } from './env.mjs'
import path from 'node:path'
import fs from 'node:fs'

const L = createRequire(import.meta.url)(path.join(REPO, 'src/byoai/browser_extension/coriqo-link.js'))
const BASE = 'https://app.coriqo.io'
const NOW = 1_800_000_000_000

const STATE = 'ab'.repeat(32)
const msg = { type: 'coriqo.join.finished', connect: true, state: STATE, tenant: 'acme_msp' }
const pending = { region: 'usa', state: STATE, at: NOW - 60_000 }
const acc = (o = {}) => L.acceptJoinMessage({ msg, senderOrigin: BASE, base: BASE, pending, now: NOW, ...o })

async function bg({ managed, pending, twice = false, burst = 0, msgOverride, sender = { origin: BASE } }) {
  const store = { coriqo_pending_join: pending }
  const calls = { tabs: 0 }
  const tick = () => new Promise((r) => setTimeout(r, 1))
  const chrome = {
    storage: {
      local: { get: async () => { await tick(); return { ...store } }, set: async (o) => { await tick(); Object.assign(store, o) } },
      managed: { get: async () => { await tick(); return managed } },
    },
    runtime: { getManifest: () => ({}), getURL: (x) => x },
    tabs: { create: () => { calls.tabs++ } },
  }
  const fn = new Function('chrome', 'globalThis', extract('background.js', 'handleJoinMessage') + extract('background.js', 'handleJoinOnce') + "; const JOIN_TAB_KEY = 'coriqo_join_tab'; return handleJoinMessage")(chrome, { CoriqoLink: L })
  if (burst) {
    const ok = await Promise.all(Array.from({ length: burst }, () => fn(msgOverride || msg, { origin: BASE })))
    return { ok, store, calls }
  }
  let ok = await fn(msgOverride || msg, sender)
  if (twice) ok = [ok, await fn(msgOverride || msg, { origin: BASE })]
  return { ok, store, calls }
}

describe('join helpers', () => {
  it('builds an address with region, source and state only', () => {
    const u = new URL(L.joinUrl({ base: BASE, region: 'uk', state: STATE }))
    expect(u.origin + u.pathname).toBe('https://app.coriqo.io/join')
    expect([...u.searchParams.keys()].sort()).toEqual(['region', 'source', 'state'])
    expect(u.searchParams.get('state')).toBe(STATE)
    expect([...new URL(L.joinUrl({ base: BASE, state: STATE })).searchParams.keys()].sort()).toEqual(['source', 'state'])
    expect(() => L.joinUrl({ base: 'http://evil.example', state: STATE })).toThrow('bad_base')
  })

  it('makeJoinState gives 64 lowercase hex, different each call', () => {
    const c = { getRandomValues: (a) => { for (let i = 0; i < a.length; i++) a[i] = Math.floor(Math.random() * 256); return a } }
    const a = L.makeJoinState(c), b = L.makeJoinState(c)
    expect(a).toMatch(/^[0-9a-f]{64}$/)
    expect(a).not.toBe(b)
  })

  it('accepts the finished message and returns its tenant', () => {
    expect(acc()).toEqual({ ok: true, connect: true, tenant: 'acme_msp' })
    expect(acc({ msg: { ...msg, connect: false } }).connect).toBe(false)
  })

  it('refuses a state that differs, is missing, short or uppercase', () => {
    expect(acc({ msg: { ...msg, state: 'cd'.repeat(32) } }).ok).toBe(false)
    expect(acc({ msg: { ...msg, state: undefined } }).ok).toBe(false)
    expect(acc({ msg: { ...msg, state: 'ab'.repeat(31) }, pending: { ...pending, state: 'ab'.repeat(31) } }).ok).toBe(false)
    const up = 'AB'.repeat(32)
    expect(acc({ msg: { ...msg, state: up }, pending: { ...pending, state: up } }).ok).toBe(false)
    expect(acc({ pending: { region: 'usa', at: NOW - 1000 } }).ok).toBe(false)
  })

  it('refuses a tenant that does not match the slug pattern', () => {
    // Since 1b63adb a slug may start with a digit and run to 64 characters ('1abc' is accepted).
    for (const t of [undefined, '', 'Acme', '_abc', 'a-b', 'a'.repeat(65), 'a b', 5]) {
      expect(acc({ msg: { ...msg, tenant: t } }).ok).toBe(false)
    }
  })

  it('treats anything but connect === true as no connect', () => {
    expect(acc({ msg: { ...msg, connect: 'yes' } }).connect).toBe(false)
  })

  it('refuses a page that is not the Coriqo address in use', () => {
    for (const origin of ['https://evil.example', 'http://app.coriqo.io', 'https://app.coriqo.io.evil.example', undefined]) {
      expect(acc({ senderOrigin: origin }).ok).toBe(false)
    }
  })

  it('refuses when no join was started, or it is an hour old, or the clock ran backwards', () => {
    expect(L.acceptJoinMessage({ msg, senderOrigin: BASE, base: BASE, pending: null, now: NOW }).ok).toBe(false)
    expect(L.acceptJoinMessage({ msg, senderOrigin: BASE, base: BASE, pending: { ...pending, at: NOW - 3_600_001 }, now: NOW }).ok).toBe(false)
    expect(L.acceptJoinMessage({ msg, senderOrigin: BASE, base: BASE, pending: { ...pending, at: NOW + 5 }, now: NOW }).ok).toBe(false)
  })

  it('refuses any other message type', () => {
    for (const m of [{ type: 'other' }, { type: 'coriqo.join.finished ' }, { type: undefined }]) {
      expect(L.acceptJoinMessage({ msg: m && { ...msg, ...m }, senderOrigin: BASE, base: BASE, pending, now: NOW }).ok).toBe(false)
    }
  })

  it('accepts http only for this computer in a dev build base', () => {
    const local = 'http://localhost:5173'
    expect(L.acceptJoinMessage({ msg, senderOrigin: local, base: local, pending, now: NOW }).ok).toBe(true)
    expect(L.acceptJoinMessage({ msg, senderOrigin: local, base: 'http://evil.example', pending, now: NOW }).ok).toBe(false)
  })
})

// ---- the login page and background script, run from their real source with stubs ----
const EXT = path.join(REPO, 'src/byoai/browser_extension')
const read = (f) => fs.readFileSync(path.join(EXT, f), 'utf8')
function extract(file, name) {
  const src = read(file)
  const s = src.indexOf(`async function ${name}`)
  if (s < 0) throw new Error(`${name} not found in ${file}`)
  return src.slice(s, src.indexOf('\n}\n', s) + 2)
}
const mkStore = (init = {}) => {
  const store = { ...init }
  return { store, chrome: { storage: { local: {
    get: (k, cb) => cb(Object.fromEntries([].concat(k).map((x) => [x, store[x]]))),
    set: (o, cb) => { Object.assign(store, o); cb?.() },
    remove: (k, cb) => { for (const x of [].concat(k)) delete store[x]; cb?.() } } } } }
}
const fresh = () => ({ region: 'usa', state: STATE, tenant: 'acme_usa', at: Date.now() - 1000, accepted: true, connect: true })
function mkRun({ pend, oauth, session, confirm = true, picked, after, policy = true }) {
  const { store, chrome } = mkStore(pend ? { coriqo_pending_join: pend } : {})
  const calls = { oauth: 0, connect: 0 }
  globalThis.CoriqoLink = L
  const fn = new Function('chrome', 'PENDING_JOIN_KEY', 'onOAuth', 'getSession', 'onConnect', 'confirmAutoConnect', 'document', 'getPolicy', 'closeSoonIfLinked',
    extract('login.js', 'runAfterJoin') + '; return runAfterJoin')(chrome, 'coriqo_pending_join',
    async () => { calls.oauth++; return oauth }, async () => session, async (t) => { calls.connect++; calls.tenant = t },
    async () => { after?.(); return confirm },
    { querySelector: () => (picked === undefined ? null : { value: typeof picked === 'function' ? picked() : picked }) }, async () => ({ enabled: policy }),
    () => { calls.closeSoon = (calls.closeSoon || 0) + 1 })
  return { fn, calls, store }
}
const goodSession = (over = {}) => ({ via: 'oauth', at: Date.now() + 5, tenant_slug: 'acme_usa', tenants: ['acme_usa'], ...over })

describe('E1 auto-join never connects with an older session', () => {
  it('does not connect when sign-in was cancelled but an older session is stored', async () => {
    const r = mkRun({ pend: fresh(), oauth: false, session: { via: 'oauth', at: 1, tenant_slug: 'old', tenants: ['old'] } })
    expect(await r.fn()).toBe(true)
    expect(r.calls.connect).toBe(0)
  })
  it('does not connect when onOAuth says true but the session predates this run', async () => {
    const r = mkRun({ pend: fresh(), oauth: true, session: goodSession({ at: Date.now() - 600_000 }) })
    await r.fn()
    expect(r.calls.connect).toBe(0)
  })
  it('does not connect when the session names another workspace than the join', async () => {
    const r = mkRun({ pend: fresh(), oauth: true, session: goodSession({ tenant_slug: 'acme_uk', tenants: ['acme_uk', 'acme_usa'] }) })
    await r.fn()
    expect(r.calls.connect).toBe(0)
  })
  it('does not connect when the joined workspace is missing from the account', async () => {
    const r = mkRun({ pend: fresh(), oauth: true, session: goodSession({ tenant_slug: 'acme_corp', tenants: ['acme_corp'] }) })
    await r.fn()
    expect(r.calls.connect).toBe(0)
  })
  it('connects once for a fresh session in the joined workspace, and consumes the flag', async () => {
    const r = mkRun({ pend: fresh(), oauth: true, session: goodSession() })
    expect(await r.fn()).toBe(true)
    expect(r.calls.connect).toBe(1)
    expect(r.calls.tenant).toBe('acme_usa') // onConnect is told the joined workspace, not left to read the picker
    expect(r.store.coriqo_pending_join).toBeUndefined()
  })
  it('does not connect when connect was not ticked', async () => {
    const r = mkRun({ pend: { ...fresh(), connect: false }, oauth: true, session: goodSession() })
    await r.fn()
    expect(r.calls.connect).toBe(0)
  })
  it('manual flow unchanged: no accepted flag means no run at all', async () => {
    const r = mkRun({ pend: { tenant: 'x', at: Date.now() }, oauth: true, session: goodSession() })
    expect(await r.fn()).toBe(false)
    expect(r.calls.oauth).toBe(0)
    expect(r.calls.connect).toBe(0)
  })
})

describe('Y1 nothing changes during the auto-connect window', () => {
  it('does not connect when the picker moves to another workspace in the window', async () => {
    let pick = 'acme_usa'
    const r = mkRun({ pend: fresh(), oauth: true, session: goodSession(), picked: () => pick, after: () => { pick = 'acme_uk' } })
    await r.fn()
    expect(r.calls.connect).toBe(0)
  })
  it('does not connect when the stored session changes workspace in the window', async () => {
    const sess = goodSession()
    const r = mkRun({ pend: fresh(), oauth: true, session: sess, after: () => { sess.tenant_slug = 'acme_uk' } })
    await r.fn()
    expect(r.calls.connect).toBe(0)
  })
  it('does not connect when sign-in is gone or linking was turned off in the window', async () => {
    const sess = goodSession()
    const a = mkRun({ pend: fresh(), oauth: true, session: sess, after: () => { sess.via = 'link' } })
    await a.fn()
    expect(a.calls.connect).toBe(0)
    const b = mkRun({ pend: fresh(), oauth: true, session: goodSession(), policy: false })
    await b.fn()
    expect(b.calls.connect).toBe(0)
  })
  it('connects once when nothing changed', async () => {
    const r = mkRun({ pend: fresh(), oauth: true, session: goodSession(), picked: 'acme_usa' })
    await r.fn()
    expect(r.calls.connect).toBe(1)
  })
  it('the picker is disabled while the status shows, and freed after', () => {
    const src = read('login.js')
    expect(src).toMatch(/r\.disabled = true/)
    expect(src).toMatch(/r\.disabled = false/)
  })
})

describe('E2 the person gets a window to stop the auto-connect', () => {
  it('does not connect when the person cancels', async () => {
    const r = mkRun({ pend: fresh(), oauth: true, session: goodSession(), confirm: false })
    await r.fn()
    expect(r.calls.connect).toBe(0)
  })
  it('only the join page can message the extension, and localhost only in the dev manifest', () => {
    const m = JSON.parse(read('manifest.json'))
    expect(m.externally_connectable.matches.sort()).toEqual(['http://localhost/join*', 'https://app.coriqo.io/join*'])
    expect(m.externally_connectable.matches.every((x) => /^https?:\/\/[^/]+\/join\*$/.test(x))).toBe(true)
  })
  it('host_permissions are what HEAD had (the Shield endpoint and dev Coriqo need all of localhost)', () => {
    const m = JSON.parse(read('manifest.json'))
    expect(m.host_permissions).toEqual(['http://127.0.0.1/*', 'http://localhost/*'])
  })
  it('login.html has the status line and a Cancel button', () => {
    const h = read('login.html')
    expect(h).toContain('id="auto-status"')
    expect(h).toContain('id="auto-cancel"')
    expect(h).toContain('Connecting this computer')
  })
})

describe('E4 stale flags and the admin off switch', () => {
  it('exports the one-hour TTL', () => { expect(L.JOIN_TTL_MS).toBe(3_600_000) })
  it('runAfterJoin drops a flag older than the TTL without signing in', async () => {
    const r = mkRun({ pend: { ...fresh(), at: Date.now() - 3_600_001 }, oauth: true, session: goodSession() })
    expect(await r.fn()).toBe(false)
    expect(r.calls.oauth).toBe(0)
    expect(r.calls.connect).toBe(0)
    expect(r.store.coriqo_pending_join).toBeUndefined()
  })
  it('login page load clears a pending join older than the TTL, keeps a fresh one', async () => {
    for (const [at, kept] of [[Date.now() - 3_600_001, false], [Date.now() - 1000, true]]) {
      const { store, chrome } = mkStore({ coriqo_pending_join: { tenant: 't', at } })
      await new Function('chrome', 'PENDING_JOIN_KEY', extract('login.js', 'clearStalePendingJoin') + '; return clearStalePendingJoin')(
        chrome, 'coriqo_pending_join')()
      // the helper reads the TTL from the loaded link module
      expect(store.coriqo_pending_join !== undefined).toBe(kept)
    }
  })
  it('accepts a join while linking is on', async () => {
    const r = await bg({ managed: {}, pending: { region: 'usa', state: STATE, at: Date.now() - 1000 } })
    expect(r.ok).toBe(true)
    expect(r.calls.tabs).toBe(1)
    expect(r.store.coriqo_pending_join.accepted).toBe(true)
    expect(r.store.coriqo_pending_join.tenant).toBe('acme_msp') // from the message, not the page's own guess
  })
  it('an accepted join is used up: a second message opens no second tab', async () => {
    const r = await bg({ managed: {}, pending: { region: 'usa', state: STATE, at: Date.now() - 1000 }, twice: true })
    expect(r.ok).toEqual([true, false])
    expect(r.calls.tabs).toBe(1)
  })
  it('a burst of concurrent messages opens exactly one tab', async () => {
    const r = await bg({ managed: {}, pending: { region: 'usa', state: STATE, at: Date.now() - 1000 }, burst: 5 })
    expect(r.ok.filter(Boolean).length).toBe(1)
    expect(r.calls.tabs).toBe(1)
  })
  it('if the login tab never ran, the page may try again after a minute (but not before)', async () => {
    const stuck = (ago) => ({ region: 'usa', state: STATE, at: Date.now() - 5000, accepted: true, accepted_at: Date.now() - ago, connect: true })
    const late = await bg({ managed: {}, pending: stuck(61_000) })
    expect(late.ok).toBe(true)
    expect(late.calls.tabs).toBe(1)
    const early = await bg({ managed: {}, pending: stuck(5_000) })
    expect(early.ok).toBe(false)
    expect(early.calls.tabs).toBe(0)
  })
  it('refuses early when the admin turned linking off: no flag, no tab', async () => {
    const r = await bg({ managed: { coriqo_link: 'disabled' }, pending: { region: 'usa', state: STATE, at: Date.now() - 1000 } })
    expect(r.ok).toBe(false)
    expect(r.calls.tabs).toBe(0)
    expect(r.store.coriqo_pending_join.accepted).toBeUndefined()
  })
})

describe('Y1 the connect itself enrols in the joined workspace', () => {
  it('onConnect prefers the workspace it is given over the picker', () => {
    const src = extract('login.js', 'onConnect')
    expect(src).toMatch(/async function onConnect\(forcedTenant(, \{ move = false \} = \{\})?\)/)
    expect(src.indexOf('forcedTenant')).toBeLessThan(src.indexOf("#tenants input[name=tenant]:checked"))
  })
  it('the manual button calls onConnect with no workspace, never the click event', () => {
    expect(read('login.js'))
      .toMatch(/addEventListener\('click', working\(\(\) => onConnect\(\)\)\)/)
  })
})

describe('review fixes: a failed sign-in keeps the join, a used one cannot run twice', () => {
  it('keeps the join open for a retry (accepted off) when sign-in did not work', async () => {
    const r = mkRun({ pend: fresh(), oauth: false, session: null })
    expect(await r.fn()).toBe(true)
    expect(r.calls.connect).toBe(0)
    expect(r.store.coriqo_pending_join).toMatchObject({ tenant: 'acme_usa', accepted: false })
  })
  it('uses the join up once signed in, even when connect was not ticked', async () => {
    const r = mkRun({ pend: { ...fresh(), connect: false }, oauth: true, session: goodSession() })
    await r.fn()
    expect(r.store.coriqo_pending_join).toBeUndefined()
  })
  it('drops a join that is over an hour old without signing in', async () => {
    const r = mkRun({ pend: { ...fresh(), at: Date.now() - 3_700_000 }, oauth: true, session: goodSession() })
    expect(await r.fn()).toBe(false)
    expect(r.calls.oauth).toBe(0)
    expect(r.store.coriqo_pending_join).toBeUndefined()
  })
  it('isPendingJoinFresh: an hour, never the future, never garbage', () => {
    const now = 1_800_000_000_000
    expect(L.isPendingJoinFresh({ at: now - 1000 }, now)).toBe(true)
    expect(L.isPendingJoinFresh({ at: now - 3_600_001 }, now)).toBe(false)
    expect(L.isPendingJoinFresh({ at: now + 5 }, now)).toBe(false)
    expect(L.isPendingJoinFresh({ at: 'x' }, now)).toBe(false)
    expect(L.isPendingJoinFresh(null, now)).toBe(false)
  })
  it('says why when a sign-in has no workspace, and offers a retry', () => {
    const src = read('login.js')
    expect(src).toMatch(/If you just paid, give it a minute and sign in again/)
    expect(read('login.html')).toMatch(/id="join-retry"/)
  })
  it('hides the browser-only note only when a Shield app is positively found (fails safe)', () => {
    const src = read('login.js')
    expect(read('login.html')).toMatch(/<p class="fine" id="upsell-card" hidden>/)
    const body = src.slice(src.indexOf('function shieldFound'), src.indexOf('function shieldFound') + 200)
    const shieldFound = new Function(`${body.slice(0, body.indexOf('\n}') + 2)}; return shieldFound`)()
    expect(shieldFound({ state: 'ok' }, null)).toBe(true)
    expect(shieldFound({ state: 'paired' }, null)).toBe(true)
    expect(shieldFound({ state: 'unreachable' }, 'abc')).toBe(true) // paired before
    for (const c of [null, undefined, { state: 'unreachable' }, { state: 'mismatch' }, { error: 'x' }, { state: 'weird' }]) {
      expect(shieldFound(c, null)).toBe(false)
    }
    expect(src).toMatch(/try \{ check = await sendBg\(\{ type: 'agent\.checkServer' \}\) \} catch/)
    expect(src).toMatch(/el\('upsell-card'\)\.hidden = shieldFound\(check, pinnedAny\)/)
  })
  it('names the host Shield refused, from the failed link request', () => {
    const src = read('login.js')
    expect(read('link-job.js')).toMatch(/sentBase = base\n\s+const enrolled = await L\.linkLocalShield/)
    expect(read('link-job.js')).toMatch(/code: 'host_not_allowed', sentBase/)
    expect(src).toMatch(/showHostHelp\(r\.sentBase\)/)
    expect(src).not.toMatch(/showHostHelp[^\n]*getApiBase/)
    expect(read('login.html')).toMatch(/<summary>For IT<\/summary>/)
  })
  it('the connected view can link again, and shows the device count the popup shows', () => {
    expect(read('login.html')).toMatch(/id="connect-again"/)
    expect(read('login.js')).toMatch(/el\('connect-again'\)\.addEventListener\('click', \(\) => \{\n\s+cancelClose\(\)\n\s+el\('linked-card'\)\.hidden = true\n\s+el\('connect-card'\)\.hidden = false/)
    expect(L.linkDevice({ device_index: 2, device_limit: 5 })).toBe('Device 2 of 5.')
    // Connected after a sign-in here: the tab closes on its own, unless "Keep it open" is pressed.
    expect(read('login.html')).toMatch(/id="stay-open"/)
    expect(read('login.js')).toMatch(/await autoLink\(t\.tenant_slug, list\)\n\s+closeSoonIfLinked\(\)/)
    expect(read('login.js')).toMatch(/chrome\.tabs\.remove\(tab\.id\)/)
    expect(L.linkDevice({ device_index: 2 })).toBe('Device 2.')
    expect(L.linkDevice({})).toBe('')
    expect(L.linkSummary({ tenant: 'acme_usa', device_index: 1, device_limit: 1 })).toBe('Connected to Coriqo: Acme, United States. Device 1 of 1.')
    expect(L.workspaceName('acme_usa')).toBe('Acme, United States')
  })

  it('Open dashboard goes to this computer in the signed-in workspace, via Coriqo sign-in', () => {
    // connected: this computer's own page
    expect(L.dashboardUrl('https://app.coriqo.io', 'coriqo_msp_usa', 'dev_FE6VKSRIVQZBZO5F5XG5FNQTS4'))
      .toBe('https://app.coriqo.io/login?tenant=coriqo_msp_usa&next=%2Fagents%2Fdevices%2Fdev_FE6VKSRIVQZBZO5F5XG5FNQTS4')
    // not connected yet: the person's devices in that workspace
    expect(L.dashboardUrl('http://localhost:5173/', 'acme_uk'))
      .toBe('http://localhost:5173/login?tenant=acme_uk&next=%2Fmy-devices')
    // an odd slug or device id is left out, never passed through
    expect(L.dashboardUrl('https://app.coriqo.io', 'x&next=//evil', '../../admin'))
      .toBe('https://app.coriqo.io/login?next=%2Fmy-devices')
    expect(read('login.js')).toMatch(/pointDashboard\(v\)/)
  })
})

describe('no MSP workspace names ship in the extension', () => {
  it('no shipped file names an MSP workspace', () => {
    for (const f of fs.readdirSync(EXT, { recursive: true })) {
      const full = path.join(EXT, f)
      if (!fs.statSync(full).isFile() || /\.(png|jpg|ico)$/.test(f)) continue
      const t = fs.readFileSync(full, 'utf8')
      expect(t, f).not.toMatch(new RegExp('coriqo' + '_msp|JOIN_TENANTS|joinTenantFor'))
    }
  })
})

describe('review fixes: the workspace cannot be swapped by a later message, and the person sees it', () => {
  it('a later message with the same state cannot change the workspace Coriqo already named', async () => {
    const first = { type: 'coriqo.join.finished', connect: true, state: STATE, tenant: 'acme_usa' }
    const second = { ...first, tenant: 'other_ws' }
    const pending = { region: 'usa', state: STATE, at: Date.now() - 1000, accepted: false, tenant: 'acme_usa' }
    const r = await bg({ managed: {}, pending, msgOverride: second })
    expect(r.ok).toBe(false)
    expect(r.calls.tabs).toBe(0)
    expect(r.store.coriqo_pending_join.tenant).toBe('acme_usa')
    const same = await bg({ managed: {}, pending, msgOverride: first })
    expect(same.ok).toBe(true)
  })
  it('the cancel window names the workspace that is about to be connected', () => {
    expect(read('login.html')).toMatch(/id="auto-ws"/)
    expect(read('login.js')).toMatch(/el\('auto-ws'\)\.textContent = workspace/)
  })
  it('the join regions are the known regions, not a second list', () => {
    expect(read('coriqo-link.js')).toMatch(/JOIN_REGIONS = Object\.keys\(REGIONS\)/)
  })
})

describe('a person with no Coriqo account can start from the first screen', () => {
  it('the first screen offers Join, wired to the same join start', () => {
    expect(read('login.html')).toMatch(/id="join-new"/)
    const src = read('login.js')
    expect(src).toMatch(/el\('join-new'\)\.addEventListener\('click', working\(\(\) => onJoin\('request-msg'\)\)\)/)
    expect(src).toMatch(/async function onJoin\(msgId = 'join-msg'\)/)
    expect(extract('login.js', 'onJoin')).not.toMatch(/setMsg\('join-msg'/) // the status goes to the step that is showing
  })
})

describe('the first screen says what is free and what is paid, in two clear paths', () => {
  const html = () => read('login.html')
  it('an existing account signs in; a new personal account needs a paid plan, organisation members do not pay', () => {
    const h = html()
    expect(h).toMatch(/I have a Coriqo account/)
    expect(h).toMatch(/I'm new to Coriqo[\s\S]*Personal and non-business accounts need a paid plan/)
    expect(h).toMatch(/Work for an organisation that uses Coriqo\? Ask your administrator to add you; that's free for you\./)
  })
  it('no email-link sign-in is offered, and every control the script needs is still there once', () => {
    const h = html()
    expect(h).not.toMatch(/id="email-link"|id="send"|id="consume"/)
    for (const id of ['oauth-start', 'join-new', 'join-cost', 'join-workspace', 'request-msg', 'skip', 'lead']) {
      expect([...h.matchAll(new RegExp(`id="${id}"`, 'g'))].length, id).toBe(1)
    }
  })
  it('names no price, plan or payment provider (the amounts live on Coriqo)', () => {
    expect(html()).not.toMatch(/stripe|\$\d|per month|\/mo\b|focused|pro plan/i)
  })
})

describe('review fixes: the first screen keeps its promises honest', () => {
  const h = () => read('login.html')
  it('says pairing with a local Shield needs no account and no payment, on every step', () => {
    const html = h()
    const leadAt = html.indexOf('id="lead"')
    expect(html.slice(leadAt, leadAt + 400)).toMatch(/needs no account and no payment/)
    expect(leadAt).toBeLessThan(html.indexOf('id="step-request"')) // outside the steps, so no step hides it
  })
  it('does not promise the computer connects: that depends on the box the person ticks on Coriqo', () => {
    expect(h()).not.toMatch(/connects this computer when you finish/)
  })
  it('the join button starts disabled, so nobody can start paying before the price is shown', () => {
    expect(h()).toMatch(/<button class="primary" id="join-new" disabled>/)
  })
})


describe('join offer (price line comes from Coriqo at run time)', () => {
  const ok = (summary) => ({ summary })
  it('parseJoinOffer accepts a normal summary only', () => {
    expect(L.parseJoinOffer(ok('one plan, billed on Coriqo'))).toBe('one plan, billed on Coriqo')
    for (const bad of [null, undefined, 'x', 5, [], {}, ok(''), ok(7), ok('a'.repeat(121)), ok('a <b> c'), ok('a\nb'), ok('a\u0007b')]) {
      expect(L.parseJoinOffer(bad)).toBeNull()
    }
    expect(L.parseJoinOffer(ok('a'.repeat(120)))).toBe('a'.repeat(120))
  })
  it('parseJoinOffer rejects bidi and zero-width format characters', () => {
    for (const c of ['\u202e', '\u200b', '\u200f', '\u2066', '\u2069', '\ufeff']) {
      expect(L.parseJoinOffer(ok(`Free ${c}now`))).toBeNull()
    }
  })
  it('fetchJoinOffer refuses redirects', async () => {
    let seen
    await L.fetchJoinOffer({ fetchImpl: async (u, i) => { seen = i; return res(200, { summary: 'S' }) }, base: BASE })
    expect(seen.redirect).toBe('error')
  })
  const res = (status, body, json = true) => ({ status, ok: status === 200, json: async () => { if (!json) throw new Error('x'); return body } })
  it('fetchJoinOffer returns the string, or null on any failure', async () => {
    let seen
    const good = async (url, init) => { seen = { url, init }; return res(200, { summary: 'S' }) }
    expect(await L.fetchJoinOffer({ fetchImpl: good, base: BASE })).toBe('S')
    expect(seen.url).toBe(`${BASE}/api/v1/billing/msp-join/offer`)
    expect(seen.init.credentials).toBe('omit')
    expect(seen.init.method || 'GET').toBe('GET')
    expect(await L.fetchJoinOffer({ fetchImpl: async () => { throw new Error('net') }, base: BASE })).toBeNull()
    expect(await L.fetchJoinOffer({ fetchImpl: async () => res(503, { summary: 'S' }), base: BASE })).toBeNull()
    expect(await L.fetchJoinOffer({ fetchImpl: async () => res(200, null, false), base: BASE })).toBeNull()
    expect(await L.fetchJoinOffer({ fetchImpl: good, base: 'http://evil.example' })).toBeNull()
    expect(await L.fetchJoinOffer({ fetchImpl: good, base: 'nonsense' })).toBeNull()
  })
  it('fetchJoinOffer gives up on a hung fetch', async () => {
    const t = Date.now()
    expect(await L.fetchJoinOffer({ fetchImpl: () => new Promise(() => {}), base: BASE, timeoutMs: 20 })).toBeNull()
    expect(Date.now() - t).toBeLessThan(1000)
  })
  it('fetchJoinOffer sends only a known region, and full returns the workspace name', async () => {
    let url
    const fetchImpl = async (u) => { url = u; return res(200, { summary: 'S', workspace: { slug: 'coriqo_msp_uk', name: 'Coriqo MSP, United Kingdom' } }) }
    expect(await L.fetchJoinOffer({ fetchImpl, base: BASE, region: 'uk', full: true })).toEqual({ summary: 'S', workspace: 'Coriqo MSP, United Kingdom', options: [] })
    expect(new URL(url).searchParams.get('region')).toBe('uk')
    await L.fetchJoinOffer({ fetchImpl, base: BASE, region: 'mars' })
    expect(new URL(url).searchParams.has('region')).toBe(false)
    expect(await L.fetchJoinOffer({ fetchImpl, base: BASE, region: 'usa' })).toBe('S')
  })
  it('parseJoinOptions keeps plain labels and savings in order, and drops anything else', () => {
    const opts = [{ interval: 'month', label: 'A each month' }, { interval: 'year', label: 'B each year', saving: 'Save C' },
      { label: '<b>x</b>' }, { label: 'ok', saving: 'bad\u202e' }, 'x', null, { interval: 'week' }]
    expect(L.parseJoinOptions({ options: opts })).toEqual([
      { interval: 'month', label: 'A each month' }, { interval: 'year', label: 'B each year', saving: 'Save C' }, { label: 'ok' }])
    expect(L.parseJoinOptions({ options: 'x' })).toEqual([])
    expect(L.parseJoinOptions(null)).toEqual([])
    expect(L.parseJoinOptions({ options: Array(9).fill({ label: 'L' }) })).toHaveLength(4)
  })
  it('parseJoinWorkspace rejects markup and junk', () => {
    expect(L.parseJoinWorkspace({ workspace: { name: '<b>x</b>' } })).toBeNull()
    expect(L.parseJoinWorkspace({ workspace: 'x' })).toBeNull()
    expect(L.parseJoinWorkspace({})).toBeNull()
    expect(L.parseJoinWorkspace({ workspace: { name: ' Acme ' } })).toBe('Acme')
  })
  const dir = path.join(REPO, 'src/byoai/browser_extension')
  const loginJs = fs.readFileSync(path.join(dir, 'login.js'), 'utf8')
  it('login.js fills #join-cost with textContent, after the policy-off return', () => {
    expect(fs.readFileSync(path.join(dir, 'login.html'), 'utf8')).toMatch(/<p id="join-cost" hidden><\/p>/)
    expect(loginJs).toMatch(/node\.textContent\s*=/)
    expect(fs.readFileSync(path.join(dir, 'login.html'), 'utf8')).not.toMatch(/price on Coriqo before you pay/)
    expect(loginJs).not.toMatch(/innerHTML/)
    const off = loginJs.indexOf("setMsg('request-msg', OFF_TEXT, 'bad')\n    return")
    const call = loginJs.indexOf('fetchJoinOffer')
    expect(off).toBeGreaterThan(0)
    expect(call).toBeGreaterThan(off)
  })
  // A dollar price, not a regex replacement backreference such as '$1' or '.$1'.
  // A dollar amount, but not a regex replacement like '.$1' (a '$' right after a '.').
  const PRICE = /(?<!\.)\$\d/
  it('nothing numeric or priced is hardcoded in the shipped files', () => {
    for (const f of ['login.html', 'login.js', 'coriqo-link.js']) {
      const s = fs.readFileSync(path.join(dir, f), 'utf8')
      expect(s, f).not.toMatch(PRICE)
      expect(s, f).not.toMatch(/per month|per year|a year/i)
    }
    for (const f of fs.readdirSync(dir).filter((x) => /\.(js|html|json|md)$/.test(x))) {
      expect(fs.readFileSync(path.join(dir, f), 'utf8'), f).not.toMatch(PRICE)
    }
  })
})

describe('review fixes: the price card reads cleanly and never contradicts itself', () => {
  const L2 = createRequire(import.meta.url)(path.join(REPO, 'src/byoai/browser_extension/coriqo-link.js'))
  it('a summary of only spaces is not a price, and surrounding spaces are trimmed', () => {
    expect(L2.parseJoinOffer({ summary: '     ' })).toBeNull()
    expect(L2.parseJoinOffer({ summary: '\t ' })).toBeNull()
    expect(L2.parseJoinOffer({ summary: '  X per month  ' })).toBe('X per month')
  })
  it('with no price the join button is disabled and hidden, and the card says joining is unavailable', () => {
    const body = read('login.js').match(/async function loadJoinCost\(\) \{[\s\S]*?\n\}/)[0]
    expect(body).toMatch(/\} else \{\s*btn\.disabled = true\s*btn\.hidden = true\s*node\.textContent = "Joining isn't available right now\. Try again later\."/)
  })
  it('the join button keeps a short label; the price is shown in the card, as text', () => {
    const body = read('login.js').match(/async function loadJoinCost\(\) \{[\s\S]*?\n\}/)[0]
    expect(body).toMatch(/btn\.textContent = 'Join Coriqo'/)
    expect(body).not.toMatch(/btn\.textContent = `/)
    expect(read('login.js')).toMatch(/el\('join-figure'\)\.textContent = /)
  })
  it('the paid-plan paragraph does not say connecting costs nothing; the organisation sentence is its own paragraph', () => {
    const h = read('login.html')
    const paid = h.match(/<p><b>Personal and non-business accounts need a paid plan\.<\/b>[\s\S]*?<\/p>/)[0]
    expect(paid).not.toMatch(/no cost|covered by your organisation/)
    expect(h).toMatch(/<p>Work for an organisation that uses Coriqo\? Ask your administrator to add you; that's free for you\.<\/p>/)
  })
  it('loadJoinCost reuses the node it looked up', () => {
    const body = read('login.js').match(/async function loadJoinCost\(\) \{[\s\S]*?\n\}/)[0]
    expect(body.match(/el\('join-cost'\)/g).length).toBe(1)
  })
})

describe('skip for now never leaves a dead page', () => {
  it('skip closes the tab, and if it stays open shows a done state with Try it now', () => {
    const js = read('login.js')
    const body = js.match(/async function onSkip\(\) \{[\s\S]*?\n\}/)[0]
    expect(body).toMatch(/window\.close\(\)/)
    expect(body).toMatch(/showSkipped\(\)/)
    // the screen changes before the close, never after waiting on the background
    expect(body.indexOf('showSkipped()')).toBeLessThan(body.indexOf('window.close()'))
    const shown = js.match(/const SKIPPED = \{[\s\S]*?\nasync function showSkipped\(\) \{[\s\S]*?\n\}/)[0]
    // "all set" only when capture is agreed; otherwise it says one step is left and offers to turn it on
    expect(shown).toMatch(/agent\.getConsent/)
    expect(shown).toMatch(/r\?\.granted === true \? 'on' : r\?\.granted === false \? 'off' : 'unknown'/)
    expect(shown).toMatch(/catch \{ return 'unknown' \}/)
    expect(shown).toMatch(/One step left/)
    expect(shown).toMatch(/showStep\('skipped'\)/)
    expect(read('login.html')).not.toMatch(/You're protected/)
    // the Skip screen hides the connect heading and intro
    expect(js).toMatch(/document\.body\.dataset\.step = name/)
    expect(read('login.html')).toMatch(/body\[data-step="skipped"\] \.hero h1/)
    expect(js).toMatch(/\['request', 'join', 'done', 'skipped'\]/)
    // agreed: the try-it steps right here; not agreed: a button to the welcome page's consent question
    expect(shown).toMatch(/el\('tryit'\)\.hidden = state !== 'on'/)
    expect(shown).toMatch(/el\('turn-on'\)\.hidden = state === 'on'/) // never a screen with nothing to press
    expect(js).toMatch(/getURL\('welcome\.html'\)/)
    const html = read('login.html')
    expect(html).toMatch(/<section class="step" id="step-skipped">[\s\S]*id="sample"[\s\S]*chatgpt\.com[\s\S]*claude\.ai[\s\S]*id="turn-on"[\s\S]*<\/section>/)
  })
})

// Closing Coriqo's join tab once this computer is linked: only that tab, only for that join.
describe('join tab close', () => {
  const TAB = 41
  const record = { tab: TAB, origin: BASE, state: STATE, tenant: 'acme_msp', at: NOW - 60_000 }
  const close = { type: 'coriqo.join.close', state: STATE, tenant: 'acme_msp' }
  const linked = { tenant: 'acme_msp', device_index: 1 }
  const ok = (o = {}) => L.acceptJoinClose({ msg: close, senderOrigin: BASE, senderTabId: TAB, record, link: linked, now: NOW, ...o })

  it('accepts the tab that finished the join once the computer is linked there', () => {
    expect(ok()).toEqual({ ok: true, retry: false, tenant: 'acme_msp' })
  })
  it('asks to try again while the link has not landed, or landed elsewhere', () => {
    expect(ok({ link: null })).toEqual({ ok: false, retry: true })
    expect(ok({ link: { tenant: 'other_ws' } })).toEqual({ ok: false, retry: true })
  })
  it('refuses any other tab, origin, state, workspace, message or a stale join', () => {
    for (const o of [{ senderTabId: 42 }, { senderTabId: undefined }, { senderOrigin: 'https://evil.example' },
      { msg: { ...close, state: 'cd'.repeat(32) } }, { msg: { ...close, tenant: 'other_ws' } },
      { msg: { ...close, type: 'coriqo.join.finished' } }, { record: null },
      { record: { ...record, at: NOW - 3_600_001 } }]) {
      expect(ok(o)).toEqual({ ok: false, retry: false })
    }
  })

  async function closer(store, sender) {
    const calls = { removed: [], notes: [], removedKeys: [] }
    const chrome = {
      storage: { local: {
        get: async () => ({ ...store }),
        remove: async (k) => { calls.removedKeys.push(k); delete store[k] },
      } },
      runtime: { getURL: (x) => x },
      notifications: { create: (id, o) => calls.notes.push([id, o]) },
      tabs: { remove: async (id) => { calls.removed.push(id) } },
    }
    const src = extract('background.js', 'handleJoinClose')
    const fn = new Function('chrome', 'globalThis', 'setTimeout', `const JOIN_TAB_KEY = 'coriqo_join_tab'; const JOIN_DONE_NOTE = 'coriqo-join-done';${src}; return handleJoinClose`)(
      chrome, { CoriqoLink: L }, (f) => f())
    return { r: await fn(close, sender), calls }
  }
  it('notifies and closes only the sender tab, once', async () => {
    const store = { coriqo_join_tab: { ...record, at: Date.now() - 1000 }, coriqo_link: linked }
    const { r, calls } = await closer(store, { origin: BASE, tab: { id: TAB } })
    expect(r).toEqual({ ok: true })
    expect(calls.removed).toEqual([TAB])
    expect(calls.notes[0][0]).toBe('coriqo-join-done')
    expect(calls.notes[0][1].title).toBe("You're all set")
    expect(store.coriqo_join_tab).toBeUndefined()
    const again = await closer(store, { origin: BASE, tab: { id: TAB } })
    expect(again.r.ok).toBe(false)
    expect(again.calls.removed).toEqual([])
  })
  it('closes nothing for another tab', async () => {
    const store = { coriqo_join_tab: { ...record, at: Date.now() - 1000 }, coriqo_link: linked }
    const { r, calls } = await closer(store, { origin: BASE, tab: { id: 99 } })
    expect(r.ok).toBe(false)
    expect(calls.removed).toEqual([])
    expect(calls.notes).toEqual([])
  })
})

describe('join tab record', () => {
  const live = () => ({ region: 'usa', state: STATE, at: Date.now() - 1000 })
  it('remembers the tab that finished a join with connect, and no tab without one', async () => {
    const on = await bg({ managed: {}, pending: live(), sender: { origin: BASE, tab: { id: 7 } } })
    expect(on.ok).toBe(true)
    expect(on.store.coriqo_join_tab).toMatchObject({ tab: 7, origin: BASE, state: STATE, tenant: 'acme_msp' })
    const off = await bg({ managed: {}, pending: live(), sender: { origin: BASE, tab: { id: 7 } }, msgOverride: { ...msg, connect: false } })
    expect(off.store.coriqo_join_tab).toBeUndefined()
    const none = await bg({ managed: {}, pending: live() })
    expect(none.store.coriqo_join_tab).toBeUndefined()
  })
})
