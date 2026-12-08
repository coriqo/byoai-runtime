// @vitest-environment jsdom
/**
 * Spotted AI sites in the extension's own pages and in the page: the policy `nudge` key (work-scope.js, the same
 * rules as shield_work_scope.py and the contract fixture), the admin's notice on a spotted site (shield-nudge.js +
 * discover-relay.js), the activity page's panel (dashboard.html / dashboard.js) and the Settings switch
 * (options.html / options.js). Offline: stubbed chrome, no browser.
 */
import { beforeEach, describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { REPO } from './env.mjs'
import { viaWorker } from './port.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')
// eslint-disable-next-line no-new-func
const run = (f) => new Function(read(f))()
const tick = () => new Promise((r) => setTimeout(r, 0))
const settle = async () => { for (let i = 0; i < 10; i++) await tick() }
const POLICY = JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'coriqo_contract', 'policy_keys.json'), 'utf8'))

run('consent.js')
run('discovery.js')
run('work-scope.js')
run('shield-nudge.js')
const D = globalThis.SHIELD_DISCOVERY
const W = globalThis.SHIELD_WORK_SCOPE
const N = globalThis.ShieldNudge

const NUDGE = { target_app: 'claude', url: 'https://claude.ai/new', message: 'Please use the approved assistant.' }
const HOST = 'www.genspark.ai'
const MAP = { [HOST]: { domain: HOST, signal: ['request_shape', 'stream_shape'], confidence: 0.95, first_seen: 1764590000000, last_seen: 1764593600000, model: 'gpt-4o' } }
const BROAD = { mode: 'broad', on: true, needs_permission: false, holds_permission: true, error: null }

describe('policy key nudge (work-scope.js cleanNudge)', () => {
  it('follows the shared contract fixture', () => {
    for (const p of POLICY.valid) if (p.nudge) expect(W.cleanNudge(p.nudge)).toEqual(p.nudge)
    for (const b of POLICY.invalid) if (b.row.nudge) expect(W.cleanNudge(b.row.nudge)).toBeNull()
  })
  it.each([
    ['a javascript url', { ...NUDGE, url: 'javascript:alert(1)' }],
    ['an http url', { ...NUDGE, url: 'http://claude.ai' }],
    ['a space in the url', { ...NUDGE, url: 'https://a b.com' }],
    ['a url over 300', { ...NUDGE, url: `https://x.com/${'a'.repeat(290)}` }],
    ['an empty message', { ...NUDGE, message: '' }],
    ['a newline', { ...NUDGE, message: 'a\nb' }],
    ['201 characters', { ...NUDGE, message: 'é'.repeat(201) }],
    ['a sentence as target_app', { ...NUDGE, target_app: 'two words' }],
    ['an extra key', { ...NUDGE, extra: 1 }],
    ['a missing key', { target_app: 'claude', url: 'https://claude.ai' }],
    ['an array', [NUDGE]],
  ])('refuses %s (the same cases as test_shield_discovered.py)', (_n, bad) => {
    expect(W.cleanNudge(bad)).toBeNull()
  })
  it('counts characters, not UTF-16 units', () => {
    expect(W.cleanNudge({ ...NUDGE, message: '😀'.repeat(200) })).toEqual({ ...NUDGE, message: '😀'.repeat(200) })
  })
})

describe('shield-nudge.js decideDiscovered', () => {
  const base = { consented: true, host: HOST, status: BROAD, discovered: MAP, policy: { nudge: NUDGE }, today: '2026-12-01' }
  it('shows the admin message on a spotted site while broad mode is on', () => {
    expect(N.decideDiscovered(base)).toEqual({ host: HOST, text: NUDGE.message, url: NUDGE.url, target_app: 'claude' })
  })
  it('the managed nudge wins over the policy one', () => {
    const managed = { ...NUDGE, message: 'From the browser policy.' }
    expect(N.decideDiscovered({ ...base, managedNudge: managed }).text).toBe('From the browser policy.')
    expect(N.decideDiscovered({ ...base, managedNudge: { bad: 1 } }).text).toBe(NUDGE.message)
  })
  it.each([
    ['no consent', { consented: false }],
    ['broad mode off', { status: { mode: 'proxy' } }],
    ['a site not spotted', { host: 'other.example.com' }],
    ['no nudge', { policy: {} }],
    ['an invalid nudge', { policy: { nudge: { ...NUDGE, url: 'http://x.com' } } }],
    ['dismissed today', { dismissed: { [HOST]: '2026-12-01' } }],
  ])('nothing with %s', (_n, o) => {
    expect(N.decideDiscovered({ ...base, ...o })).toBeNull()
  })
  it('a dismissal lasts the local day', () => {
    expect(N.decideDiscovered({ ...base, dismissed: { [HOST]: '2026-11-30' } })).not.toBeNull()
    expect(N.dismissDiscovered({ 'old.com': '2026-11-30', 'b.com': '2026-12-01' }, HOST, '2026-12-01'))
      .toEqual({ 'b.com': '2026-12-01', [HOST]: '2026-12-01' })
  })
})

function fakeChrome({ local = {}, managed = {}, replies = {} } = {}) {
  const listeners = []
  const created = []
  const removed = []
  const requested = []
  const pick = (src, k) => (k == null ? { ...src } : Object.fromEntries([].concat(k).map((x) => [x, src[x]])))
  const chrome = {
    runtime: {
      id: 'x', lastError: undefined, getURL: (p = '') => `chrome-extension://x/${p}`, getManifest: () => ({ version: '9.9.9' }),
      sendMessage: (msg, cb) => { const r = typeof replies[msg.type] === 'function' ? replies[msg.type]() : replies[msg.type]; if (cb) setTimeout(() => cb(r), 0); return Promise.resolve(r) },
    },
    storage: {
      local: {
        get: (k, cb) => { const v = pick(local, k); if (cb) { setTimeout(() => cb(v), 0); return undefined } return Promise.resolve(v) },
        set: (o, cb) => { Object.assign(local, o); cb?.(); return Promise.resolve() },
      },
      managed: { get: (k, cb) => { const v = pick(managed, k); if (cb) { setTimeout(() => cb(v), 0); return undefined } return Promise.resolve(v) } },
      onChanged: { addListener: (f) => listeners.push(f) },
    },
    permissions: {
      request: async (o) => { requested.push(o); return true },
      remove: async (o) => { removed.push(o); return true },
    },
    tabs: { create: (o) => created.push(o) },
  }
  const change = (changes, area = 'local') => { for (const f of listeners) f(changes, area); if (area === 'local') chrome.__localChanged(changes) }
  viaWorker(chrome)
  return { chrome, local, managed, created, removed, requested, change }
}

describe('discover-relay.js: the admin notice in the page', () => {
  let shadows
  beforeEach(() => {
    document.documentElement.innerHTML = '<head></head><body></body>'
    delete globalThis.__shieldDiscoverRelay
    // The notice uses a closed shadow root; open it here so the test can look inside.
    shadows = []
    const attach = Element.prototype.attachShadow
    Element.prototype.attachShadow = function () { const r = attach.call(this, { mode: 'open' }); shadows.push(r); return r }
  })
  const relay = async (local, managed) => {
    const f = fakeChrome({ local, managed })
    globalThis.chrome = f.chrome
    run('discover-relay.js')
    await settle()
    return f
  }
  const card = () => shadows.at(-1)?.querySelector('.card')

  it('shows the message as text, with Open and Dismiss, only on a spotted site', async () => {
    Object.defineProperty(window, 'location', { value: new URL(`https://${HOST}/agents?q=secret`), configurable: true })
    const evil = { ...NUDGE, message: '<img src=x onerror=alert(1)>' }
    const f = await relay({ consent: { version: 1 }, discovery_status: BROAD, ai_discovered: MAP, shield_policy: { nudge: evil } })
    expect(card().textContent).toContain('<img src=x onerror=alert(1)>')
    expect(card().querySelector('img')).toBeNull()
    const [open, dismiss] = card().querySelectorAll('button')
    expect(open.textContent).toBe('Open claude')
    let opened = null
    window.open = (u, t, feat) => { opened = [u, t, feat] }
    open.click()
    expect(opened).toEqual([NUDGE.url, '_blank', 'noopener,noreferrer'])
    dismiss.click()
    expect(document.documentElement.querySelector('div[style]')).toBeNull()
    expect(Object.keys(f.local.discovered_nudge_dismissed)).toEqual([HOST])
  })

  it('nothing on a site that is not spotted, or with broad mode off', async () => {
    Object.defineProperty(window, 'location', { value: new URL('https://other.example.com/'), configurable: true })
    await relay({ consent: { version: 1 }, discovery_status: BROAD, ai_discovered: MAP, shield_policy: { nudge: NUDGE } })
    expect(card()).toBeUndefined()
    Object.defineProperty(window, 'location', { value: new URL(`https://${HOST}/`), configurable: true })
    delete globalThis.__shieldDiscoverRelay
    await relay({ consent: { version: 1 }, discovery_status: { mode: 'proxy' }, ai_discovered: MAP, shield_policy: { nudge: NUDGE } })
    expect(card()).toBeUndefined()
  })

  it('appears once the site is spotted, and goes when the list is cleared', async () => {
    Object.defineProperty(window, 'location', { value: new URL(`https://${HOST}/`), configurable: true })
    const f = await relay({ consent: { version: 1 }, discovery_status: BROAD, shield_policy: { nudge: NUDGE } })
    expect(card()).toBeUndefined()
    f.local.ai_discovered = MAP
    f.change({ ai_discovered: { newValue: MAP } })
    await settle()
    expect(card().textContent).toContain(NUDGE.message)
    delete f.local.ai_discovered
    f.change({ ai_discovered: { newValue: undefined } })
    await settle()
    expect(document.documentElement.querySelector('div[style]')).toBeNull()
  })
})

function loadPage(file) {
  const html = read(file)
  document.documentElement.innerHTML = html.slice(html.indexOf('<head'), html.lastIndexOf('</html>')).replace(/<script[\s\S]*?<\/script>/g, '')
}

describe('dashboard.html: Unknown AI tools spotted', () => {
  const open = async (local, managed = {}) => {
    loadPage('dashboard.html')
    const f = fakeChrome({ local, managed, replies: { 'agent.checkServer': { state: 'unreachable' } } })
    globalThis.chrome = f.chrome
    run('coriqo-link.js')
    run('link-job.js')
    run('shield-stats.js')
    run('dashboard.js')
    await settle()
    return f
  }
  const $ = (id) => document.getElementById(id)

  it('lists each site with first and last seen, signals in plain words and the model, not reported', async () => {
    await open({ consent: { version: globalThis.SHIELD_CONSENT_VERSION }, discovery_status: BROAD, ai_discovered: MAP })
    expect($('spotted-count').textContent).toBe('(1)')
    expect($('spotted-table').hidden).toBe(false)
    const cells = [...$('spotted-rows').querySelectorAll('td')].map((td) => td.textContent)
    expect(cells[0]).toBe(HOST)
    expect(cells[3]).toBe('Seen by its requests and its reply stream')
    expect(cells[4]).toBe('gpt-4o')
    expect($('spotted-note').textContent).toMatch(/Kept on this computer only/)
  })

  it('says "reported to your organisation" with a paired Shield or a sharing Coriqo link', async () => {
    await open({ discovery_status: BROAD, ai_discovered: MAP, pinned_shield: 'k' })
    expect($('spotted-rows').textContent).toContain('reported to your organisation')
    expect($('spotted-note').textContent).toMatch(/reported to your organisation as unregistered AI tools/)
    await open({ discovery_status: BROAD, ai_discovered: MAP, coriqo_browser_device: { device_id: 'd' }, coriqo_browser_share: { on: false } })
    expect($('spotted-rows').textContent).not.toContain('reported')
    await open({ discovery_status: BROAD, ai_discovered: MAP, pinned_shield: 'k', ai_discovered_shield_off: { until: Date.now() + 60_000 } })
    expect($('spotted-rows').textContent).not.toContain('reported')
  })

  it('explains an empty list: broad mode off, waiting, or nothing yet', async () => {
    await open({ discovery_status: { mode: 'proxy' } })
    expect($('spotted-table').hidden).toBe(true)
    expect($('spotted-note').textContent).toMatch(/off/)
    await open({ discovery_status: { ...BROAD, on: false, needs_permission: true } })
    expect($('spotted-note').textContent).toMatch(/waiting/)
    await open({ discovery_status: BROAD })
    expect($('spotted-note').textContent).toMatch(/No unknown AI tools spotted yet/)
  })

  it('redraws when a site is spotted', async () => {
    const f = await open({ discovery_status: BROAD })
    f.local.ai_discovered = MAP
    f.change({ ai_discovered: { newValue: MAP } })
    await settle()
    expect($('spotted-count').textContent).toBe('(1)')
  })
})

describe('options.html: the Unknown AI sites switch', () => {
  const open = async (status) => {
    loadPage('options.html')
    const f = fakeChrome({ replies: { 'agent.discoveryStatus': () => ({ status: status(), discovered: MAP }), 'agent.getConsent': { granted: true },
      'agent.getEndpoint': { endpoint: 'http://127.0.0.1:17831/api/browser' }, 'agent.rekorStatus': { error: 'x' } } })
    globalThis.chrome = f.chrome
    run('shield-common.js')
    run('site-grants.js')
    // Run this page's DOMContentLoaded handler directly, so handlers from earlier tests never run again.
    let ready = null
    const add = document.addEventListener
    document.addEventListener = (t, fn, o) => { if (t === 'DOMContentLoaded') ready = fn; else add.call(document, t, fn, o) }
    try { run('options.js') } finally { document.addEventListener = add }
    ready()
    await settle()
    return f
  }
  const $ = (id) => document.getElementById(id)

  it('shows a switch and a status line, and no list (the list is on the activity page)', async () => {
    await open(() => BROAD)
    expect($('discovery-section').hidden).toBe(false)
    expect($('discovery-on').checked).toBe(true)
    expect($('discovery-msg').textContent).toMatch(/^On:/)
    expect(document.body.textContent).not.toContain(HOST)
    expect($('discovery-list')).toBeNull()
  })

  it('on asks for every site from the click; off gives it back', async () => {
    let held = false
    const f = await open(() => ({ ...BROAD, on: held, needs_permission: !held, holds_permission: held }))
    expect($('discovery-on').checked).toBe(false)
    expect($('discovery-msg').textContent).toMatch(/^Waiting for permission/)
    $('discovery-on').checked = true
    held = true
    $('discovery-on').dispatchEvent(new Event('change'))
    await settle()
    expect(f.requested).toEqual([{ origins: ['<all_urls>'] }])
    expect($('discovery-on').checked).toBe(true)
    $('discovery-on').checked = false
    held = false
    $('discovery-on').dispatchEvent(new Event('change'))
    await settle()
    expect(f.removed).toEqual([{ origins: ['<all_urls>'] }])
    expect($('discovery-on').checked).toBe(false)
  })

  it('links to the activity page, and keeps Remove access when broad mode is off', async () => {
    const f = await open(() => BROAD)
    $('discovery-open').click()
    expect(f.created).toEqual([{ url: 'chrome-extension://x/dashboard.html' }])
    await open(() => ({ mode: 'proxy', on: false, holds_permission: true }))
    expect($('discovery-section').hidden).toBe(true)
    expect($('discovery-leftover').hidden).toBe(false)
  })
})
