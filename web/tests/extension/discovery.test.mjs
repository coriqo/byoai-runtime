// @vitest-environment node
/**
 * Broad mode (W2-B): the page-world wrapper (discover-main.js), the relay
 * (discover-relay.js) and the pure logic (discovery.js), each in a bare vm
 * context with a stand-in window, fetch and XMLHttpRequest. Real Node
 * Response objects carry the streams, so clone()/tee behaviour is the real one.
 * The service worker side is in discovery.node-test.mjs.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')
const CORPUS_DIR = path.join(REPO, 'tests', 'shield_shapes_corpus')
const corpus = readdirSync(CORPUS_DIR).filter((f) => f.endsWith('.json'))
  .map((f) => ({ file: f, ...JSON.parse(readFileSync(path.join(CORPUS_DIR, f), 'utf8')) }))
const rawBody = (c) => (c.body_raw != null ? c.body_raw : c.body != null ? JSON.stringify(c.body) : null)

const sseBody = (text) => new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(text)); c.close() } })
const SSE_TEXT = 'data: {"model":"gpt-sample-1","choices":[{"delta":{"content":"secret reply words"}}]}\n\ndata: [DONE]\n\n'

class FakeXHR {
  constructor() { this.listeners = {}; this.responseType = ''; this.responseText = ''; this.headers = {}; this.sent = null }
  open(method, url) { this.method = method; this.url = url }
  setRequestHeader(n, v) { this.headers[n.toLowerCase()] = v }
  send(body) { this.sent = body }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f) }
  removeEventListener(t, f) { this.listeners[t] = (this.listeners[t] || []).filter((x) => x !== f) }
  getResponseHeader(n) { return this.respHeaders?.[n.toLowerCase()] ?? null }
  fire(t) { for (const f of this.listeners[t] || []) f({ type: t }) }
}

/** A page with discover-main.js loaded. `respond` decides what the page's own fetch returns. */
function page({ respond, shapes = true, postThrows = false, detectorThrows = false } = {}) {
  const posted = []
  const calls = []
  const win = {
    postMessage(data, target) {
      if (postThrows) throw new Error('postMessage boom')
      posted.push({ data: structuredClone(data), target })
    },
  }
  win.fetch = function (input, init) {
    calls.push({ input, init, self: this })
    const r = respond ? respond(input, init) : new Response('{}', { headers: { 'content-type': 'application/json' } })
    return r instanceof Promise ? r : Promise.resolve(r)
  }
  win.XMLHttpRequest = FakeXHR
  const ctx = vm.createContext({ window: win, Request, Response, TextDecoder, TextEncoder, setTimeout, clearTimeout,
    WeakMap, WeakSet, Promise })
  ctx.globalThis = ctx
  // In a page, window is the global; here they are two objects, so mirror what the scripts touch.
  win.globalThis = ctx
  if (shapes) vm.runInContext(read('shield-ai-shapes.js'), ctx)
  if (detectorThrows) ctx.__shieldAiShapes = { detectShape() { throw new Error('detector boom') }, toDiscovered() { throw new Error('x') } }
  const origFetch = win.fetch
  vm.runInContext(read('discover-main.js'), ctx)
  return { win, ctx, posted, calls, origFetch }
}

const settle = async (cond, ms = 2000) => {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (cond()) return true
    await new Promise((r) => setTimeout(r, 5))
  }
  return cond()
}

describe('discover-main.js (page world)', () => {
  it('wraps fetch, removes the detector global, and keeps the original reachable for the page', () => {
    const p = page()
    expect(p.win.fetch).not.toBe(p.origFetch)
    expect(p.ctx.__shieldAiShapes).toBeUndefined()
  })

  it('a chat POST posts one message with shape, model and signal only', async () => {
    const p = page()
    const c = corpus.find((x) => x.file === 'pos_openai.json')
    await p.win.fetch('https://llm.example.test/v1/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: rawBody(c) })
    expect(p.posted).toHaveLength(1)
    expect(p.posted[0].data).toEqual({ __shieldDiscover: 1, shape: 'chat_messages', model: 'gpt-sample-1', signal: 'request_shape' })
    const flat = JSON.stringify(p.posted)
    expect(flat).not.toContain('hello sample')
    expect(flat).not.toContain('llm.example.test')
    // first hit per page per signal only
    await p.win.fetch('https://llm.example.test/v1/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: rawBody(c) })
    expect(p.posted).toHaveLength(1)
  })

  it('reads headers given as a Headers object or as pairs', async () => {
    const c = corpus.find((x) => x.file === 'pos_anthropic.json')
    for (const headers of [new Headers({ 'content-type': 'application/json' }), [['Content-Type', 'application/json']]]) {
      const p = page()
      await p.win.fetch('/x', { method: 'POST', headers, body: rawBody(c) })
      expect(p.posted.map((m) => m.data.signal)).toEqual(['request_shape'])
    }
  })

  it.each(corpus.filter((c) => c.expect === null).map((c) => [c.file, c]))('ignores the negative %s', async (_f, c) => {
    const p = page()
    const body = rawBody(c)
    await p.win.fetch('/x', { method: c.method, headers: { 'content-type': c.content_type }, body: body ?? undefined })
    expect(p.posted).toEqual([])
  })

  it('every positive request in the corpus is seen', async () => {
    for (const c of corpus.filter((x) => x.expect && x.method === 'POST' && rawBody(x))) {
      const p = page()
      await p.win.fetch('/x', { method: 'POST', headers: { 'content-type': c.content_type }, body: rawBody(c) })
      expect(p.posted.map((m) => m.data.shape), c.file).toEqual([c.expect])
    }
  })

  it('an SSE reply is seen from a copy while the page reads the whole stream unchanged', async () => {
    const p = page({ respond: () => new Response(sseBody(SSE_TEXT), { headers: { 'content-type': 'text/event-stream' } }) })
    const res = await p.win.fetch('/stream')
    expect(await res.text()).toBe(SSE_TEXT)
    expect(await settle(() => p.posted.length === 1)).toBe(true)
    expect(p.posted[0].data).toEqual({ __shieldDiscover: 1, shape: 'sse_delta', model: 'gpt-sample-1', signal: 'stream_shape' })
    expect(JSON.stringify(p.posted)).not.toContain('secret reply words')
  })

  it('an Anthropic-style stream is seen too; a JSON reply is not', async () => {
    const c = corpus.find((x) => x.file === 'pos_sse_anthropic.json')
    const text = c.response_head.split('\n\n').slice(1).join('\n\n')
    const p = page({ respond: () => new Response(sseBody(text), { headers: { 'content-type': 'text/event-stream; charset=utf-8' } }) })
    await (await p.win.fetch('/s')).text()
    expect(await settle(() => p.posted.length === 1)).toBe(true)
    const q = page({ respond: () => new Response(SSE_TEXT, { headers: { 'content-type': 'application/json' } }) })
    await (await q.win.fetch('/j')).text()
    await new Promise((r) => setTimeout(r, 30))
    expect(q.posted).toEqual([])
  })

  it('returns the very same promise and response, and passes the call through untouched', async () => {
    let made
    const p = page({ respond: () => (made = new Response('ok')) })
    const init = { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' }
    const promise = p.win.fetch('/u', init)
    const res = await promise
    expect(res).toBe(made)
    expect(await res.text()).toBe('ok')
    expect(p.calls[0].input).toBe('/u')
    expect(p.calls[0].init).toBe(init)
    expect(p.calls[0].self).toBe(p.win)
  })

  it('a rejected fetch rejects for the page with the same error, and nothing else', async () => {
    const err = new Error('offline')
    const p = page({ respond: () => Promise.reject(err) })
    await expect(p.win.fetch('/x')).rejects.toBe(err)
    expect(p.posted).toEqual([])
  })

  it('never throws into the page when the detector or postMessage throws', async () => {
    const c = corpus.find((x) => x.file === 'pos_openai.json')
    for (const opts of [{ detectorThrows: true }, { postThrows: true }]) {
      const p = page({ ...opts, respond: () => new Response(sseBody(SSE_TEXT), { headers: { 'content-type': 'text/event-stream' } }) })
      const res = await p.win.fetch('/x', { method: 'POST', headers: { 'content-type': 'application/json' }, body: rawBody(c) })
      expect(await res.text()).toBe(SSE_TEXT)
      const x = new p.win.XMLHttpRequest()
      x.open('POST', '/x')
      x.setRequestHeader('Content-Type', 'application/json')
      expect(() => x.send(rawBody(c))).not.toThrow()
      expect(p.posted).toEqual([])
    }
  })

  it('with no detector loaded it leaves fetch alone', () => {
    const p = page({ shapes: false })
    expect(p.win.fetch).toBe(p.origFetch)
  })

  it('XHR: a chat POST is seen, the request goes out unchanged', () => {
    const p = page()
    const c = corpus.find((x) => x.file === 'pos_mistral.json')
    const x = new p.win.XMLHttpRequest()
    x.open('POST', 'https://chat.example.test/api')
    x.setRequestHeader('Content-Type', 'application/json')
    x.send(rawBody(c))
    expect(x.sent).toBe(rawBody(c))
    expect(x.headers['content-type']).toBe('application/json')
    expect(x.url).toBe('https://chat.example.test/api')
    expect(p.posted.map((m) => m.data)).toEqual([{ __shieldDiscover: 1, shape: 'chat_messages', model: expect.anything(), signal: 'request_shape' }])
  })

  it('XHR: a streamed SSE reply is seen from responseText; a non-AI one is not', () => {
    const p = page()
    const x = new p.win.XMLHttpRequest()
    x.open('GET', '/s')
    x.send()
    x.respHeaders = { 'content-type': 'text/event-stream' }
    x.responseText = SSE_TEXT
    x.fire('progress')
    expect(p.posted.map((m) => m.data.signal)).toEqual(['stream_shape'])
    const q = page()
    const y = new q.win.XMLHttpRequest()
    y.open('GET', '/s')
    y.send()
    y.respHeaders = { 'content-type': 'text/event-stream' }
    y.responseText = 'data: {"type":"ping"}\n\n'
    y.fire('load')
    expect(q.posted).toEqual([])
  })
})

/** The relay in a bare isolated world. */
function relay() {
  const sent = []
  const handlers = []
  const win = { addEventListener: (t, f) => { if (t === 'message') handlers.push(f) } }
  const chrome = { runtime: { sendMessage: (m) => { sent.push(m); return Promise.resolve() } } }
  const ctx = vm.createContext({ window: win, chrome })
  ctx.globalThis = ctx
  vm.runInContext(read('discovery.js'), ctx)
  vm.runInContext(read('discover-relay.js'), ctx)
  const fire = (data, source = win) => { for (const h of handlers) h({ source, data }) }
  return { sent, fire, win }
}

describe('discover-relay.js (isolated world)', () => {
  const ok = { __shieldDiscover: 1, shape: 'chat_messages', model: 'gpt-sample-1', signal: 'request_shape' }

  it('forwards a valid same-window message with only the four known fields, once per signal', () => {
    const r = relay()
    r.fire({ ...ok, text: 'hello', url: 'https://x/y' })
    r.fire(ok)
    r.fire({ ...ok, signal: 'stream_shape', shape: 'sse_delta', model: null })
    expect(r.sent).toEqual([
      { type: 'agent.aiDiscovered', shape: 'chat_messages', model: 'gpt-sample-1', signal: 'request_shape' },
      { type: 'agent.aiDiscovered', shape: 'sse_delta', model: null, signal: 'stream_shape' },
    ])
  })

  it.each([
    ['another window', ok, {}],
    ['no tag', { ...ok, __shieldDiscover: undefined }],
    ['a wrong tag', { ...ok, __shieldDiscover: '1' }],
    ['an unknown signal', { ...ok, signal: 'dom' }],
    ['an unknown shape', { ...ok, shape: 'anything' }],
    ['a model with text in it', { ...ok, model: 'hello my password is x' }],
    ['a model that is not a string', { ...ok, model: { a: 1 } }],
    ['a string', 'shield'],
    ['null', null],
  ])('rejects %s', (_name, data, source) => {
    const r = relay()
    r.fire(data, source ?? r.win)
    expect(r.sent).toEqual([])
  })
})

describe('discovery.js (pure)', () => {
  const ctx = vm.createContext({ URL })
  ctx.globalThis = ctx
  vm.runInContext(read('shield-ai-shapes.js'), ctx)
  vm.runInContext(read('discovery.js'), ctx)
  const D = ctx.SHIELD_DISCOVERY
  const toDiscovered = ctx.__shieldAiShapes.toDiscovered
  const plain = (x) => JSON.parse(JSON.stringify(x))

  it('managed wins over policy; broad only when asked for', () => {
    expect(D.effectiveMode(undefined, undefined)).toBe('proxy')
    expect(D.effectiveMode(undefined, 'broad')).toBe('broad')
    expect(D.effectiveMode('off', 'broad')).toBe('off')
    expect(D.effectiveMode('broad', 'off')).toBe('broad')
    expect(D.effectiveMode('BROAD', 'x')).toBe('proxy')
  })

  it('merges signals, keeps first_seen and the model, sets confidence', () => {
    let m = D.mergeSighting({}, { host: 'genspark.ai', signal: 'stream_shape', model: null, now: 1000 }, toDiscovered)
    expect(plain(m['genspark.ai'])).toEqual({ domain: 'genspark.ai', signal: ['stream_shape'], confidence: 0.8, first_seen: 1000, last_seen: 1000 })
    m = D.mergeSighting(m, { host: 'genspark.ai', signal: 'request_shape', model: 'gpt-4o', now: 2000 }, toDiscovered)
    expect(plain(m['genspark.ai'])).toEqual({ domain: 'genspark.ai', signal: ['stream_shape', 'request_shape'], confidence: 0.95,
      first_seen: 1000, last_seen: 2000, model: 'gpt-4o' })
    m = D.mergeSighting(m, { host: 'genspark.ai', signal: 'request_shape', model: null, now: 3000 }, toDiscovered)
    expect(m['genspark.ai'].model).toBe('gpt-4o')
    expect(D.mergeSighting(m, { host: 'Bad Host', signal: 'request_shape', now: 1 }, toDiscovered)).toBeNull()
    expect(D.mergeSighting(m, { host: 'a.b', signal: 'dom', now: 1 }, toDiscovered)).toBeNull()
  })

  it('keeps at most 200 hosts, dropping the one seen longest ago', () => {
    let m = {}
    for (let i = 0; i < 201; i++) m = D.mergeSighting(m, { host: `h${i}.example`, signal: 'request_shape', now: 10 + i }, toDiscovered)
    expect(Object.keys(m)).toHaveLength(200)
    expect(m['h0.example']).toBeUndefined()
    expect(m['h200.example']).toBeDefined()
  })

  it('scripts run on all sites except the covered ones, top frame only', () => {
    const defs = D.definitions(['https://claude.ai/*'])
    expect(plain(defs.map((d) => [d.id, d.js, d.world, d.matches, d.excludeMatches, d.allFrames]))).toEqual([
      ['shield-discover-main', ['shield-ai-shapes.js', 'discover-main.js'], 'MAIN', ['<all_urls>'], ['https://claude.ai/*'], false],
      ['shield-discover-iso', ['discovery.js', 'work-scope.js', 'shield-nudge.js', 'discover-relay.js'], null, ['<all_urls>'], ['https://claude.ai/*'], false],
    ])
    expect(plain(D.hostsOfMatches(['https://claude.ai/*', 'https://m365.cloud.microsoft/chat', '<all_urls>']))).toEqual(['claude.ai', 'm365.cloud.microsoft'])
    expect(D.hostOfTabUrl('https://GenSpark.ai/agents?id=1')).toBe('genspark.ai')
    expect(D.hostOfTabUrl('chrome-extension://x/options.html')).toBeNull()
    expect(D.hostOfTabUrl('file:///etc/passwd')).toBeNull()
  })

  const entry = (o = {}) => ({ domain: 'www.genspark.ai', signal: ['request_shape'], first_seen: 5, last_seen: 9, ...o })
  const MAP = { 'www.genspark.ai': entry() }
  const BROAD = { mode: 'broad', on: true }

  it('wireRow is the contract row: v, domain, signal, confidence, first_seen, model? and nothing else', () => {
    const contract = JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'coriqo_contract', 'browser.ai.discovered.json'), 'utf8'))
    for (const row of contract.valid) expect(plain(D.wireRow(row))).toEqual(row)
    for (const bad of contract.invalid) {
      const got = D.wireRow(bad.row)
      // A sentence in model drops the model, never passes it on; every other invalid row is refused.
      if (bad.why === 'model carries a sentence') expect(got.model).toBeUndefined()
      else if (bad.why === 'no text field') expect(Object.keys(got)).not.toContain('prompt')
      else expect(got).toBeNull()
    }
    expect(Object.keys(D.wireRow(D.cleanMap(MAP)['www.genspark.ai']))).not.toContain('last_seen')
  })

  it('reportRoute: Shield when paired, Coriqo when connected and sharing, never with broad mode off', () => {
    const st = { discovery_status: BROAD }
    expect(D.reportRoute({ discovery_status: { mode: 'proxy' }, pinned_shield: 'k' })).toBeNull()
    expect(D.reportRoute({ ...st, pinned_shield: 'k' })).toBe('shield')
    expect(D.reportRoute(st)).toBeNull()
    const dev = { ...st, coriqo_browser_device: { device_id: 'd' } }
    expect(D.reportRoute(dev)).toBe('coriqo')
    expect(D.reportRoute({ ...dev, coriqo_browser_share: { on: false } })).toBeNull()
    expect(D.reportRoute({ ...dev, coriqo_browser_share: { on: false } }, 'daily')).toBe('coriqo')
    expect(D.reportRoute(dev, 'off')).toBeNull()
    expect(D.reportRoute({ ...dev, coriqo_browser_state: { stopped: 'disconnected' } })).toBeNull()
    // a paired Shield that said it skips these rows: not reported, until the day is up
    expect(D.reportRoute({ ...st, pinned_shield: 'k', ai_discovered_shield_off: { until: 2000 } }, undefined, 1000)).toBeNull()
    expect(D.reportRoute({ ...st, pinned_shield: 'k', ai_discovered_shield_off: { until: 2000 } }, undefined, 3000)).toBe('shield')
  })

  it('once per host per local day', () => {
    expect(D.shouldReport(undefined, 'a.com', '2026-12-01')).toBe(true)
    const m = D.markReported({ 'old.com': '2026-11-30', 'b.com': '2026-12-01' }, 'a.com', '2026-12-01')
    expect(plain(m)).toEqual({ 'b.com': '2026-12-01', 'a.com': '2026-12-01' })
    expect(D.shouldReport(m, 'a.com', '2026-12-01')).toBe(false)
    expect(D.shouldReport(m, 'a.com', '2026-12-02')).toBe(true)
    // a row spotted yesterday, confirmed today: yesterday is marked, today's entries stay, today is still to send
    const y = D.markReported({ 'b.com': '2026-12-02' }, 'a.com', '2026-12-01', '2026-12-02')
    expect(plain(y)).toEqual({ 'b.com': '2026-12-02', 'a.com': '2026-12-01' })
    expect(D.shouldReport(y, 'a.com', '2026-12-02')).toBe(true)
    // a host's day never moves back
    expect(plain(D.markReported({ 'a.com': '2026-12-02' }, 'a.com', '2026-12-01', '2026-12-02'))).toEqual({ 'a.com': '2026-12-02' })
  })

  it('badgeFor: an amber dot on a spotted site with broad mode on; the warning wins', () => {
    const b = D.badgeFor({ host: 'www.genspark.ai', map: MAP, status: BROAD })
    expect(b.text).toBe(' ')
    expect(b.color).toBe('#d97706')
    expect(D.badgeFor({ host: 'www.genspark.ai', map: MAP, status: BROAD, warning: true })).toBeNull()
    expect(D.badgeFor({ host: 'other.com', map: MAP, status: BROAD })).toBeNull()
    expect(D.badgeFor({ host: 'www.genspark.ai', map: MAP, status: { mode: 'proxy' } })).toBeNull()
  })

  it('popupLine says it is reported only when it is', () => {
    expect(D.popupLine('a.com', false)).not.toMatch(/Reported/)
    expect(D.popupLine('a.com', true)).toMatch(/Reported to your organisation as an unregistered AI tool\.$/)
  })
})
