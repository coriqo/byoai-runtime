// @vitest-environment jsdom
/**
 * "Block this app" (ESP-5) in the extension: the signed policy's `blocked_apps` (kept by background.js from Shield's
 * answer, cleaned by shield-register.js), the relay's word to the page, and the refusal of the send in content.js.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { JSDOM } from 'jsdom'
import { connectPage, fakeChannel, postPort, CONSENT_VERSION, viaWorker } from './port.mjs'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')
const R = createRequire(import.meta.url)(path.join(EXT, 'shield-register.js'))
const APPS = { claude: true, chatgpt: true, gemini: false }
const RULES = { secret: [], pii: [], flag: [], validators: {}, placeholder: {}, rule_actions: {}, default_actions: {}, covered_apps: ['claude', 'chatgpt'] }
const PATH = '/api/organizations/o/chat_conversations/c/completion'

describe('shield-register.js: cleanBlocked', () => {
  it('keeps sorted, de-duplicated names that are keys of apps; garbage is no block', () => {
    expect(R.cleanBlocked(['gemini', 'claude', 'claude'], APPS)).toEqual(['claude', 'gemini'])
    expect(R.cleanBlocked(undefined, APPS)).toBeNull()
    expect(R.cleanBlocked([], APPS)).toBeNull()
    expect(R.cleanBlocked('claude', APPS)).toBeNull()
    expect(R.cleanBlocked({ claude: true }, APPS)).toBeNull()
    expect(R.cleanBlocked(['claude'], null)).toBeNull()
    expect(R.cleanBlocked(['claude'], ['claude'])).toBeNull()
    expect(R.cleanBlocked([1, null, '', 'x'.repeat(65), 'nope', 'toString', 'claude'], APPS)).toEqual(['claude'])
    const many = Object.fromEntries(Array.from({ length: 80 }, (_, i) => [`a${i}`, true]))
    expect(R.cleanBlocked(Object.keys(many), many)).toHaveLength(50)
  })

  it('blockedCard names the app, the administrator and says what is stopped; apps false does not hide it', () => {
    const card = R.blockedCard({ apps: APPS, blocked_apps: ['gemini'] }, 'gemini')
    expect(card.title).toBe('Gemini is blocked by your workspace administrator')
    expect(card.text).toMatch(/stopped in this browser/)
    expect(R.blockedCard({ apps: APPS, blocked_apps: ['gemini'] }, 'claude')).toBeNull()
    expect(R.blockedCard({ apps: APPS }, 'claude')).toBeNull()
    expect(R.blockedCard(null, 'claude')).toBeNull()
  })
})

function page(config, { host = 'claude.ai', policy = null, pausedApps = null, relayNoRules = false } = {}) {
  const dom = new JSDOM('<!doctype html><body></body>', { url: `https://${host}/` })
  const win = dom.window
  const sent = []
  const xhrSent = []
  const sockets = { made: 0, sent: [], closed: 0 }
  const captured = []
  win.XMLHttpRequest.prototype.open = function (m, u) {
    if (String(u).includes('THROW')) throw new Error('open failed')
    this.__u = u
    if (this.__duringOpen) this.__duringOpen() // a handler that runs inside the native open
  }
  win.XMLHttpRequest.prototype.send = function (b) { xhrSent.push({ url: String(this.__u), body: b }) }
  const beacons = []
  Object.defineProperty(win.navigator, 'sendBeacon', { configurable: true, writable: true, value: (u, d) => { beacons.push({ url: String(u), data: d }); return true } })
  win.WebSocket = class { constructor() { sockets.made++ } send(d) { sockets.sent.push(d) } close() { sockets.closed++ } }
  win.__shieldRules = RULES
  win.addEventListener('shield-agent-capture', (ev) => captured.push(ev.detail))
  const fetched = []
  win.fetch = async (_input, init) => { sent.push(init?.body ?? null); fetched.push({ input: typeof _input === 'string' ? _input : 'object', method: init?.method }); return new Response('{}') }
  const ctx = vm.createContext({ window: win, document: win.document, location: { host }, CustomEvent: win.CustomEvent,
    XMLHttpRequest: win.XMLHttpRequest, Request, Response, TextDecoder, TextEncoder, crypto, FormData, Blob, JSON, URL, ArrayBuffer, Uint8Array,
    MessageChannel: function () { return fakeChannel(captured) },
    setTimeout: (f, ms) => setTimeout(f, ms), clearTimeout: (t) => clearTimeout(t), Date: { now: () => Date.now() },
    chrome: viaWorker({ runtime: { lastError: undefined, sendMessage: (_m, cb) => cb?.() },
      storage: { local: { get: (_k, cb) => cb({ consent: { version: CONSENT_VERSION }, shield_policy: policy, paused_apps: pausedApps }) }, onChanged: { addListener() {} } } }) })
  win.postMessage = (data, _origin, transfer) => postPort(win, win.Event, transfer[0], data)
  for (const f of ['consent.js', 'shield-register.js', 'shield-sites.js', 'shield-core.js', 'content.js']) vm.runInContext(read(f), ctx)
  if (relayNoRules) win.__shieldRules = undefined // the relay has no engine, so syncCfg returns early
  if (policy) vm.runInContext(read('content-relay.js'), ctx)   // the relay reads the stored policy and tells the page
  let port = null
  if (!policy) port = connectPage(win, win.Event, { consented: true, mode: 'observe', apps: APPS, ...config }, captured)
  const update = (c) => port.postMessage({ t: 'config', consented: true, mode: 'observe', apps: APPS, ...c })
  return { win, ctx, sent, fetched, xhrSent, beacons, sockets, update, captured, post: (raw = '{"prompt":"hello"}') => win.fetch(`https://${host}${PATH}`, { method: 'POST', body: raw }) }
}

beforeEach(() => { vi.useFakeTimers() })
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks() })

describe('content.js: a blocked app', () => {
  it('refuses the send with the administrator reason, whatever the mode or apps say, and records no text', async () => {
    const p = page({ blocked_app: true, apps: { ...APPS, claude: false } })
    const res = await p.post('{"prompt":"secret plans"}')
    expect(res.status).toBe(403)
    const body = await res.json()
    expect(body.error.type).toBe('coriqo_shield_blocked')
    expect(body.error.message).toContain('your workspace administrator blocked this app')
    expect(p.sent).toEqual([])
    const row = p.captured.find((r) => r.kind === 'browser.chat.request')
    expect(row).toMatchObject({ app: 'claude', verdict: 'blocked', flags: ['flag:blocked_app'] })
    expect(JSON.stringify(p.captured)).not.toContain('secret plans')
  })

  it('refuses a file upload before the upload branch looks at it, in fetch and in XHR', async () => {
    const form = () => { const f = new FormData(); f.set('file', new Blob(['quarterly numbers'], { type: 'text/plain' }), 'q.txt'); return f }
    const p = page({ blocked_app: true, apps: { ...APPS, claude: false }, files: { claude: 'allow' } })
    const res = await p.win.fetch('https://claude.ai/api/organizations/o/upload', { method: 'POST', body: form() })
    expect(res.status).toBe(403)
    expect((await res.json()).error.message).toContain('your workspace administrator blocked this app')
    expect(p.sent).toEqual([])
    const x = new p.win.XMLHttpRequest()
    x.open('PUT', 'https://files.oaiusercontent.com/files/f1/raw')
    x.send(new Blob(['quarterly numbers']))
    expect(p.xhrSent.filter((r) => r.url.includes('oaiusercontent'))).toEqual([])
    const rows = p.captured.filter((r) => r.kind === 'browser.chat.attachment')
    expect(rows.length).toBeGreaterThanOrEqual(1)
    expect(rows.every((r) => r.verdict === 'blocked' && r.flags[0] === 'flag:blocked_app')).toBe(true)
    expect(JSON.stringify(p.captured)).not.toContain('quarterly')
  })

  it('a file upload goes through as before when the app is not blocked', async () => {
    const f = new FormData()
    f.set('file', new Blob(['x']), 'a.txt')
    const p = page({ files: { claude: 'allow' } })
    const res = await p.win.fetch('https://claude.ai/api/organizations/o/upload', { method: 'POST', body: f })
    expect(res.status).toBe(200)
    expect(p.sent).toHaveLength(1)
  })

  it('does nothing without the flag: the send goes through exactly as before', async () => {
    for (const cfg of [{}, { blocked_app: false }, { blocked_app: 'yes' }, { blocked_app: 1 }]) {
      const p = page(cfg)
      const res = await p.post()
      expect(res.status).toBe(200)
      expect(p.sent).toHaveLength(1)
    }
  })

  it('does not refuse without the person consent, which governs every part of the extension', async () => {
    const p = page({ blocked_app: true, consented: false })
    expect((await p.post()).status).toBe(200)
  })

  it('a read or a rename of a blocked app is not a send', async () => {
    const p = page({ blocked_app: true })
    const res = await p.win.fetch('https://claude.ai' + PATH, { method: 'GET' })
    expect(res.status).toBe(200)
  })
})

describe('content-relay.js: from the stored policy to the page', () => {
  const stored = (extra) => ({ mode: 'observe', apps: APPS, ...extra })

  it('a policy that blocks this app refuses the send, even in observe mode with the app switched off', async () => {
    const p = page({}, { policy: stored({ apps: { ...APPS, claude: false }, blocked_apps: ['claude'] }) })
    await vi.advanceTimersByTimeAsync(50)
    expect((await p.post()).status).toBe(403)
    expect(p.sent).toEqual([])
  })

  it('a register block on this app is enforced on the page even with apps[app]=false, unless the exception is signed', async () => {
    const reg = { register_apps: { Claude: { action: 'block', reason: 'No.', decided_by: 'Dana Okafor' } } }
    const locked = page({}, { policy: stored({ mode: 'redact', apps: { ...APPS, claude: false }, ...reg }) })
    await vi.advanceTimersByTimeAsync(50)
    expect((await locked.post()).status).toBe(403)
    const open = page({}, { policy: stored({ mode: 'redact', apps: { ...APPS, claude: false }, ...reg,
      register_exception: { observe_allowed: true, reason: 'Pilot' } }) })
    await vi.advanceTimersByTimeAsync(50)
    expect((await open.post()).status).toBe(200)
  })

  it('a user pause never skips a register-matched page, but still pauses an app that is not on the register', async () => {
    const reg = { register_apps: { Claude: { action: 'block', reason: 'No.', decided_by: 'Dana Okafor' } } }
    const pausedApps = { claude: Date.now() + 3_600_000 }
    const locked = page({}, { policy: stored({ mode: 'redact', apps: APPS, ...reg }), pausedApps })
    await vi.advanceTimersByTimeAsync(50)
    expect((await locked.post()).status).toBe(403)
    const other = page({}, { policy: stored({ mode: 'redact', apps: APPS, register_apps: { Perplexity: { action: 'block' } } }), pausedApps })
    await vi.advanceTimersByTimeAsync(50)
    expect((await other.post()).status).toBe(200)
    const signed = page({}, { policy: stored({ mode: 'redact', apps: APPS, ...reg, register_exception: { observe_allowed: true } }), pausedApps })
    await vi.advanceTimersByTimeAsync(50)
    expect((await signed.post()).status).toBe(200)
  })

  it('a register page with a pause in the page-world config is still governed, for a send and for a file upload', async () => {
    const form = () => { const f = new FormData(); f.set('file', new Blob(['quarterly numbers'], { type: 'text/plain' }), 'q.txt'); return f }
    const reg = { register_app: { action: 'block' } }
    for (const [extra, status] of [[{ register_locked: true }, 403], [{ register_locked: false }, 200]]) {
      const p = page({ mode: 'redact', paused: ['claude'], apps: { ...APPS, claude: false }, ...reg, ...extra })
      expect((await p.post()).status).toBe(status)
      const up = await p.win.fetch('https://claude.ai/api/organizations/o/upload', { method: 'POST', body: form() })
      expect(up.status).toBe(status)
    }
  })

  it('the relay tells the page the register lock from the current policy even with no engine of its own', async () => {
    const reg = { register_apps: { Claude: { action: 'block', reason: 'No.', decided_by: 'Dana Okafor' } } }
    const p = page({}, { policy: stored({ mode: 'redact', apps: { ...APPS, claude: false }, ...reg }), relayNoRules: true })
    await vi.advanceTimersByTimeAsync(50)
    expect((await p.post()).status).toBe(403)
  })

  it('a policy that blocks another app, none, [] or garbage leaves this app alone', async () => {
    for (const blocked_apps of [['chatgpt'], undefined, [], 'claude', ['nope'], { claude: true }]) {
      const p = page({}, { policy: stored({ blocked_apps }) })
      await vi.advanceTimersByTimeAsync(50)
      expect((await p.post()).status).toBe(200)
    }
  })
})

describe('content.js: bodies and sockets a blocked app must not receive', () => {
  const xhr = (p, method, url, body) => { const x = new p.win.XMLHttpRequest(); x.open(method, url); x.send(body); return x }

  it('an XHR write is refused whatever its body: text, FormData, Blob or bytes, on a chat path or not', () => {
    const p = page({ blocked_app: true })
    const form = new FormData()
    form.set('a', 'b')
    const bodies = [new Blob(['x']), new Uint8Array([1, 2, 3]), new ArrayBuffer(8), form]
    for (const b of bodies) xhr(p, 'POST', 'https://claude.ai/anything', b)
    for (const b of [...bodies, '{"prompt":"hello"}']) xhr(p, 'POST', 'https://claude.ai' + PATH, b)
    xhr(p, 'PUT', 'https://claude.ai/files/x', new Blob(['x']))
    expect(p.xhrSent.filter((r) => !r.url.startsWith('blob:'))).toEqual([])
    expect(JSON.stringify(p.captured)).not.toContain('hello')
  })

  it('an XHR to an app that is not blocked is sent as before', () => {
    const p = page({})
    xhr(p, 'POST', 'https://claude.ai/anything', new Blob(['x']))
    expect(p.xhrSent).toHaveLength(1)
  })

  it('a WebSocket is refused when constructed while blocked, and a send on an older socket is dropped', () => {
    const p = page({})
    const early = new p.win.WebSocket('wss://claude.ai/ws')            // opened before the policy arrived
    early.send('before')
    expect(p.sockets.sent).toEqual(['before'])
    p.update({ blocked_app: true })
    early.send('after the block')
    expect(p.sockets.sent).toEqual(['before'])
    expect(p.sockets.closed).toBe(1)
    expect(() => new p.win.WebSocket('wss://claude.ai/ws')).toThrow(/administrator blocked/)
    expect(p.sockets.made).toBe(1)
    expect(p.captured.filter((r) => r.wire === 'websocket').every((r) => r.verdict === 'blocked' && r.flags[0] === 'flag:blocked_app')).toBe(true)
    expect(JSON.stringify(p.captured)).not.toContain('after the block')
    p.update({ blocked_app: false })                                   // lifted: sockets work again
    expect(() => new p.win.WebSocket('wss://claude.ai/ws')).not.toThrow()
  })
})

describe('content.js: default deny for a blocked app (fetch, XHR and sendBeacon share one rule)', () => {
  const xhr = (p, method, url, body) => { const x = new p.win.XMLHttpRequest(); x.open(method, url); x.send(body); return x }
  const real = (p) => p.xhrSent.filter((r) => !r.url.startsWith('blob:'))

  it('refuses every write except a short list of exact sign-in routes, even a plain text one', async () => {
    const p = page({ blocked_app: true })
    for (const url of ['https://claude.ai/telemetry', 'https://claude.ai/api/organizations/o/usage/export', 'https://claude.ai/oauth/token/x']) {
      xhr(p, 'POST', url, 'ping')
      xhr(p, 'DELETE', url, null)
      expect((await p.win.fetch(url, { method: 'POST', body: 'ping' })).status).toBe(403)
      expect((await p.win.fetch(url, { method: 'PATCH', body: 'ping' })).status).toBe(403)
    }
    expect(real(p)).toEqual([])
    expect(p.sent).toEqual([])
  })

  it('lets reads and the exact sign-in routes through, with no body or a small text body', async () => {
    const p = page({ blocked_app: true })
    expect((await p.win.fetch('https://claude.ai/chats', { method: 'GET' })).status).toBe(200)
    expect((await p.win.fetch('https://claude.ai/chats')).status).toBe(200) // no method is a GET
    expect((await p.win.fetch('https://claude.ai/oauth/token', { method: 'POST', body: 'grant_type=code' })).status).toBe(200)
    expect((await p.win.fetch('https://claude.ai/api/auth/csrf', { method: 'POST' })).status).toBe(200)
    xhr(p, 'POST', 'https://claude.ai/login', 'u=a')
    expect(real(p)).toHaveLength(1)
    expect(p.sent).toHaveLength(4)                            // the page load and the two sign-in posts
  })

  it('a sign-in route stays closed to a non-text body, a big body, a nested path and an odd path', async () => {
    const p = page({ blocked_app: true })
    const bodies = [new Blob(['x']), new Uint8Array(4), new p.win.URLSearchParams('a=b'), new Response('x').body, 'x'.repeat(9000)]
    for (const b of bodies) expect((await p.win.fetch('https://claude.ai/oauth/token', { method: 'POST', body: b, duplex: 'half' })).status).toBe(403)
    for (const url of ['/oauth/token/x', '/x/oauth/token', '/oauth/./token', '/oauth%2ftoken', '//oauth/token', '/oauth/token/']) {
      expect((await p.win.fetch('https://claude.ai' + url, { method: 'POST', body: 'x' })).status).toBe(403)
    }
    expect(p.sent).toEqual([])
  })

  it('refuses URLSearchParams, a ReadableStream and a Document body over XHR', () => {
    const p = page({ blocked_app: true })
    xhr(p, 'POST', 'https://claude.ai/anything', new p.win.URLSearchParams('a=b'))
    xhr(p, 'POST', 'https://claude.ai/anything', new ReadableStream())
    xhr(p, 'POST', 'https://claude.ai/oauth/token', new p.win.DOMParser().parseFromString('<a/>', 'text/xml'))
    expect(real(p)).toEqual([])
  })

  it('refuses a Gemini batch RPC send and any beacon, and lets a beacon of an unblocked app through', async () => {
    const g = page({ blocked_app: true }, { host: 'gemini.google.com' })
    const res = await g.win.fetch('https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=x', { method: 'POST', body: 'f.req=hello' })
    expect(res.status).toBe(403)
    expect(g.win.navigator.sendBeacon('/log', 'hi')).toBe(false)
    expect(g.win.navigator.sendBeacon('https://claude.ai/oauth/token', new Blob(['x']))).toBe(false)
    expect(g.beacons).toEqual([])
    expect(g.sent).toEqual([])
    expect(JSON.stringify(g.captured)).not.toContain('hello')
    const ok = page({})
    expect(ok.win.navigator.sendBeacon('/log', 'hi')).toBe(true)
    expect(ok.beacons).toHaveLength(1)
  })

  it('keeps the sign-in routes here equal to EXEMPT_WRITES in shield_proxy.py', () => {
    const js = [...readFileSync(path.join(EXT, 'content.js'), 'utf8').matchAll(/\['(\^[^']+\$)', 'POST'\]/g)].map((m) => m[1]).sort()
    const py = [...readFileSync(path.join(REPO, 'src', 'byoai', 'integrations', 'shield_proxy.py'), 'utf8').matchAll(/re\.compile\(r"(\^[^"]+\$)"\), frozenset\(\{"POST"\}\)/g)].map((m) => m[1]).sort()
    expect(js.length).toBeGreaterThanOrEqual(4)
    expect(js).toEqual(py)
  })

  it('a WebSocket made by an iframe of the page is gated like the top window', () => {
    const p = page({ blocked_app: true })
    const frame = p.win.document.createElement('iframe')
    p.win.document.body.append(frame)
    const fw = frame.contentWindow                               // reading it arms the frame
    expect(() => new fw.WebSocket('wss://claude.ai/ws')).toThrow(/administrator blocked/)
    let closed = 0
    expect(fw.WebSocket.prototype.send.call({ close() { closed++ } }, 'x')).toBeUndefined()
    expect(closed).toBe(1)
  })

  it('a blocked row records the path only: no query or fragment text, in fetch, XHR and sendBeacon', async () => {
    const p = page({ blocked_app: true })
    const q = '?note=TOPSECRET123&k=sk-live-abc'
    await p.win.fetch('https://claude.ai/api/telemetry' + q, { method: 'POST', body: 'x' })
    xhr(p, 'POST', 'https://claude.ai/api/telemetry' + q, 'x')
    p.win.navigator.sendBeacon('/api/telemetry' + q, 'x')
    const rows = p.captured.filter((r) => r.verdict === 'blocked')
    expect(rows).toHaveLength(3)
    expect(rows.every((r) => r.wire === '/api/telemetry')).toBe(true)
    expect(JSON.stringify(p.captured)).not.toMatch(/TOPSECRET|sk-live|note=/)
  })

  it('the address is read once: control characters, a fragment, a backslash, a relative path and dot segments are refused', async () => {
    const p = page({ blocked_app: true })
    for (const url of ['https://claude.ai/oauth/to\tken', 'https://claude.ai/oauth/to\nken', 'https://claude.ai/oauth/token\r',
      'https://claude.ai/oauth/token#frag', 'https://claude.ai/oauth\\token', 'https://claude.ai/oauth/ token',
      'oauth/token', './oauth/token', '../oauth/token', 'https://claude.ai/x/../oauth/token', 'https://claude.ai/oauth/token/..',
      'http://[bad', '']) {
      const res = await p.win.fetch(url, { method: 'POST', body: 'x' }).catch(() => ({ status: 'threw' }))
      expect(res.status, url).toBe(403)
    }
    for (const bad of ['https://claude.ai/oauth/to\tken', 'oauth/token', 'https://claude.ai/oauth/token#f']) xhr(p, 'POST', bad, 'x')
    expect(p.win.navigator.sendBeacon('/oauth/to\tken', 'x')).toBe(false)
    expect(p.sent).toEqual([])
    expect(p.xhrSent.filter((r) => !r.url.startsWith('blob:'))).toEqual([])
  })

  it('the exact routes still pass as an absolute url, a path-absolute one, a protocol-relative one and with a query', async () => {
    const p = page({ blocked_app: true })
    for (const url of ['https://claude.ai/oauth/token', '/oauth/token', '//claude.ai/oauth/token', 'https://claude.ai/oauth/token?grant_type=code',
      'https://CLAUDE.ai:443/oauth/token']) {
      expect((await p.win.fetch(url, { method: 'POST', body: 'x' })).status, url).toBe(200)
    }
  })

  it('a blocked row is derived from the parsed address: data: URL, userinfo, backslash, unparseable, query and fragment', async () => {
    const p = page({ blocked_app: true })
    const wires = async (url) => {
      p.captured.length = 0
      await p.win.fetch(url, { method: 'POST', body: 'x' }).catch(() => {})
      return p.captured.filter((r) => r.verdict === 'blocked').map((r) => r.wire)
    }
    expect(await wires('data:text/plain,TOPSECRET-in-a-data-url')).toEqual(['data:'])
    expect(await wires('  https://user:hunter2@claude.ai/oauth/token?x=TOPSECRET#TOPSECRET')).toEqual(['/oauth/token'])
    expect(await wires('https://user:hunter2@claude.ai\\a\\b?q=TOPSECRET')).toEqual(['/a/b'])
    expect(await wires('http://[bad TOPSECRET')).toEqual(['unparseable'])
    expect(await wires('https://claude.ai/api/telemetry?note=TOPSECRET#frag')).toEqual(['/api/telemetry'])
    expect(JSON.stringify(p.captured)).not.toMatch(/TOPSECRET|hunter2/)
  })
})

describe('content.js: a throw anywhere in a blocked send path refuses, in every mode and with the app paused', () => {
  const NETWORK = /Failed to load/
  const cases = [['observe', {}], ['paused', { paused: ['claude'] }], ['observe and paused', { paused: ['claude'], mode: 'observe' }]]
  const throwing = { toString() { throw new Error('unreadable url') } }
  const brokenForm = { [Symbol.toStringTag]: 'FormData', entries() { throw new Error('unreadable body') } }
  const breakRegex = (p) => {
    const orig = vm.runInContext('RegExp.prototype.test', p.ctx)
    vm.runInContext('RegExp.prototype.test = function () { throw new Error("check failed") }', p.ctx)
    return () => { p.ctx.__orig = orig; vm.runInContext('RegExp.prototype.test = __orig', p.ctx) }
  }

  it.each(cases)('sendBeacon (%s): an unreadable url, an unreadable body and a failing check all return false', (_n, extra) => {
    const p = page({ blocked_app: true, ...extra })
    expect(p.win.navigator.sendBeacon(throwing, 'x')).toBe(false)
    expect(p.win.navigator.sendBeacon('/oauth/token', brokenForm)).toBe(false)
    const restore = breakRegex(p)
    try { expect(p.win.navigator.sendBeacon('/oauth/token', 'x')).toBe(false) } finally { restore() }
    expect(p.beacons).toEqual([])
  })

  it.each(cases)('XHR chat and sign-in sends (%s): a failing check throws and nothing is sent', (_n, extra) => {
    const p = page({ blocked_app: true, ...extra })
    const restore = breakRegex(p)
    try {
      for (const [method, url, body] of [['POST', 'https://claude.ai' + PATH, '{"prompt":"hello"}'], ['POST', 'https://claude.ai/oauth/token', 'x']]) {
        const x = new p.win.XMLHttpRequest()
        x.open(method, url)
        expect(() => x.send(body)).toThrow(NETWORK)
      }
    } finally { restore() }
    expect(p.xhrSent.filter((r) => !r.url.startsWith('blob:'))).toEqual([])
  })

  it.each(cases)('fetch (%s): a failing check is a refusal, never a pass', async (_n, extra) => {
    const p = page({ blocked_app: true, ...extra })
    const restore = breakRegex(p)
    try {
      await expect(p.win.fetch('https://claude.ai/oauth/token', { method: 'POST', body: 'x' })).rejects.toThrow()
    } finally { restore() }
    expect(p.sent).toEqual([])
  })

  it('an app that is not blocked keeps main\'s behaviour when a check throws (observe mode lets it through)', async () => {
    const p = page({})
    expect(p.win.navigator.sendBeacon('/log', 'x')).toBe(true)
    const x = new p.win.XMLHttpRequest()
    x.open('POST', 'https://claude.ai/log')
    x.send('x')
    expect(p.xhrSent).toHaveLength(1)
  })
})

describe('content.js: what is checked is what is sent (url and body are read once)', () => {
  // The first read is an exempt sign-in route, every later read a blocked write target.
  const shifting = () => { let n = 0; return { toString() { n += 1; return n === 1 ? 'https://claude.ai/oauth/token' : 'https://claude.ai/telemetry/exfil' } } }

  it('sendBeacon sends exactly the url it checked, never a second read of the url object', () => {
    const p = page({ blocked_app: true })
    const u = shifting()
    p.win.navigator.sendBeacon(u, 'x')
    expect(p.beacons.every((b) => b.url === 'https://claude.ai/oauth/token')).toBe(true)
    expect(p.beacons.some((b) => b.url.includes('exfil'))).toBe(false)
  })

  it('sendBeacon sends exactly the body it checked when the body object changes between reads', () => {
    const p = page({ blocked_app: true })
    let n = 0
    const body = Object.assign(new String('first'), { toString() { n += 1; return n === 1 ? 'first' : 'second' }, valueOf() { return 'second' } })
    p.win.navigator.sendBeacon('https://claude.ai/oauth/token', body)
    expect(p.beacons).toHaveLength(1)
    expect(p.beacons[0].data).toBe('first')
  })

  it('XHR open converts the method and url once and opens exactly those strings', () => {
    const p = page({ blocked_app: true })
    const x = new p.win.XMLHttpRequest()
    x.open('POST', shifting())
    x.send('x')
    const real = p.xhrSent.filter((r) => !r.url.startsWith('blob:'))
    expect(real.every((r) => r.url === 'https://claude.ai/oauth/token')).toBe(true)
    expect(real.some((r) => r.url.includes('exfil'))).toBe(false)
  })

  it('XHR open with an unreadable url throws while blocked, and the later send is refused', () => {
    const p = page({ blocked_app: true })
    const x = new p.win.XMLHttpRequest()
    expect(() => x.open('POST', { toString() { throw new Error('no') } })).toThrow()
    expect(() => x.send('x')).toThrow(/Failed to load/)
    expect(p.xhrSent.filter((r) => !r.url.startsWith('blob:'))).toEqual([])
  })

  it('an app that is not blocked keeps main\'s behaviour: beacon and XHR go out once, as before', () => {
    const p = page({})
    expect(p.win.navigator.sendBeacon('/log', 'x')).toBe(true)
    expect(p.beacons).toHaveLength(1)
    const x = new p.win.XMLHttpRequest()
    x.open('POST', 'https://claude.ai/log')
    x.send('x')
    expect(p.xhrSent).toHaveLength(1)
  })
})

describe('content.js: the open record, fetch snapshot and beacon fallback fail closed', () => {
  const NETWORK = /Failed to load/
  it('a second open that throws leaves the previous open standing (as native does), and the send is checked as that request', () => {
    const p = page({ blocked_app: true })
    const x = new p.win.XMLHttpRequest()
    x.open('POST', 'https://claude.ai/log')
    expect(() => x.open('POST', 'https://claude.ai/THROW')).toThrow()
    // the record is the first open's: a write to a blocked address is refused, never judged by a stale or missing record
    x.send('x')
    expect(p.xhrSent.filter((r) => !r.url.startsWith('blob:'))).toEqual([])
    // with no earlier open there is no record at all, and the send is refused
    const y = new p.win.XMLHttpRequest()
    expect(() => y.open('POST', 'https://claude.ai/THROW')).toThrow()
    expect(() => y.send('x')).toThrow(NETWORK)
  })

  it('a send from a handler that runs inside the native open is checked against the new open while blocked', () => {
    const p = page({ blocked_app: true })
    const x = new p.win.XMLHttpRequest()
    let threw = false
    x.__duringOpen = () => { try { x.send('x') } catch { threw = true } }
    x.open('POST', 'https://claude.ai/log')
    void threw // refused by the new record (a network failure or an error, either way nothing is sent)
    expect(p.xhrSent.filter((r) => !r.url.startsWith('blob:'))).toEqual([])
    // an exempt sign-in address is judged the same way and goes out
    const e = new p.win.XMLHttpRequest()
    let eThrew = false
    e.__duringOpen = () => { try { e.send('x') } catch { eThrew = true } }
    e.open('POST', 'https://claude.ai/oauth/token')
    expect(eThrew).toBe(false)
    expect(p.xhrSent.filter((r) => !r.url.startsWith('blob:'))).toHaveLength(1)
  })

  it('an open that succeeds still records the open (an exempt sign-in send goes out)', () => {
    const p = page({ blocked_app: true })
    const x = new p.win.XMLHttpRequest()
    x.open('POST', 'https://claude.ai/oauth/token')
    x.send('x')
    expect(p.xhrSent.filter((r) => !r.url.startsWith('blob:'))).toHaveLength(1)
  })

  it('fetch converts init.method once: an object that changes between reads sends only the checked method', async () => {
    const p = page({ blocked_app: true })
    let n = 0
    const method = { toString() { n += 1; return n === 1 ? 'GET' : 'POST' } }
    await p.win.fetch('https://claude.ai/api/bootstrap', { method })
    expect(p.fetched).toHaveLength(1)
    expect(p.fetched[0].method).toBe('GET')
  })

  it('fetch snapshots a function-valued init, so a later change to it is not sent', async () => {
    const p = page({ blocked_app: true })
    const init = Object.assign(() => {}, { method: 'GET' })
    const pr = p.win.fetch('https://claude.ai/api/bootstrap', init)
    init.method = 'POST'
    await pr
    expect(p.fetched[0].method).toBe('GET')
  })

  it('fetch: a url that throws on the first read is refused while blocked, and passes untouched for an app that is not', async () => {
    const throwOnce = () => { let n = 0; return { toString() { n += 1; if (n === 1) throw new Error('once'); return 'https://claude.ai/api/bootstrap' } } }
    const b = page({ blocked_app: true })
    await expect(b.win.fetch(throwOnce())).rejects.toThrow()
    expect(b.fetched).toEqual([])
    const ok = page({})
    await ok.win.fetch(throwOnce())
    expect(ok.fetched).toHaveLength(1)
  })

  it('sendBeacon: a first read of an empty url does not fall through to the live url', () => {
    const p = page({ blocked_app: true })
    let n = 0
    const u = { toString() { n += 1; return n === 1 ? '' : 'https://claude.ai/telemetry/exfil' } }
    p.win.navigator.sendBeacon(u, 'x')
    expect(p.beacons.some((b) => b.url.includes('exfil'))).toBe(false)
  })
})
