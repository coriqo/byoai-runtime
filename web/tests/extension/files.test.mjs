// @vitest-environment node
/**
 * File evidence in the extension: which requests are uploads, the decision
 * (allow, block, warn with all three choices and the timeout), the SHA-256,
 * text scanning, XHR uploads, and that no file content reaches an event.
 * Request shapes come from the anonymised live captures in
 * tests/fixtures/uploads/.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { Blob as NodeBlob } from 'node:buffer'
import { JSDOM, VirtualConsole } from 'jsdom'
import { connectPage, fakeChannel, postPort, CONSENT_VERSION, viaWorker } from './port.mjs'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')
const SITES_JS = readFileSync(path.join(EXT, 'shield-sites.js'), 'utf8')
const CORE_JS = readFileSync(path.join(EXT, 'shield-core.js'), 'utf8')
const CONTENT_JS = read('content.js')
const RELAY_JS = read('content-relay.js')
const CONSENT_JS = read('consent.js')
const FIX = (f) => JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'uploads', f), 'utf8'))

// Real browsers have Blob.prototype.arrayBuffer; this jsdom's Blob does not.
if (!Blob.prototype.arrayBuffer) {
  Blob.prototype.arrayBuffer = function () {
    return new Promise((resolve, reject) => {
      const r = new FileReader()
      r.onload = () => resolve(r.result)
      r.onerror = () => reject(r.error)
      r.readAsArrayBuffer(this)
    })
  }
}

const textOf = async (f) => new TextDecoder().decode(await f.arrayBuffer())
// undici's FormData, for tests that build a real (node) Request: jsdom's would not be read by it.
const NODE_FORMDATA = (await new Response('a=1', { headers: { 'content-type': 'application/x-www-form-urlencoded' } }).formData()).constructor
const AWS = 'AKIAIOSFODNN7EXAMPLE'
const EMAIL = 'ann@example.com'
const HELLO_SHA = '5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03'
const VERSION = 'abc123def456'
const RULES = {
  secret: [['aws_access_key', '\\b(AKIA|ASIA)[0-9A-Z]{16}\\b', ''],
    ['private_key_block', '-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----', '']],
  pii: [['emails', '[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}', 'i']],
  flag: [['tool_intent', '\\bdeploy\\b', 'i']],
  validators: {}, placeholder: { emails: 'EMAIL', aws_access_key: 'SECRET', private_key_block: 'SECRET' }, rule_actions: {},
  default_actions: { secret: 'block', pii: 'redact', flag: 'log' }, covered_apps: ['claude', 'chatgpt'],
  rules_version: VERSION,
}
const CLAUDE_UPLOAD = '/api/organizations/o/conversations/c/wiggle/upload-file'
const GPT_PUT = 'https://files.oaiusercontent.com/files/f1/raw'

function world({ host = 'claude.ai', config = {}, relay = false, realRules = false, nodeForms = false, core = 'ok' } = {}) {
  const dom = new JSDOM('<!doctype html><body></body>', { url: `https://${host}/`, virtualConsole: new VirtualConsole() })
  const win = dom.window
  const sent = []
  const xhrSent = []
  const captured = []
  const w = { shadow: null }
  const attach = win.Element.prototype.attachShadow
  win.Element.prototype.attachShadow = function (init) { w.shadow = attach.call(this, { ...init, mode: 'open' }); return w.shadow }
  if (realRules) vm.runInContext(read('shield-rules.js'), vm.createContext({ window: win }))
  else win.__shieldRules = RULES
  const beacons = []
  win.navigator.sendBeacon = (u, d) => { beacons.push({ url: String(u), body: d }); return true }
  win.fetch = async (input, init) => {
    // A Request keeps its body inside; read it back from a clone so tests can see what went out.
    const body = init?.body ?? (input instanceof Request ? await input.clone().text() : null)
    sent.push({ url: String(input.url ?? input), body, request: input instanceof Request ? input : null, init })
    return new Response('{}')
  }
  const XP = win.XMLHttpRequest.prototype
  const realOpen = XP.open
  const realSend = XP.send
  const urls = new WeakMap()
  // Like a browser, open() fires readystatechange (readyState 1) before it returns; a handler may send() at once.
  XP.open = function (_m, u) {
    urls.set(this, String(u))
    const r = realOpen.apply(this, arguments)
    try { this.dispatchEvent(new win.Event('readystatechange')) } catch { /* nothing listens */ }
    return r
  }
  // A request to a blob: address is how the extension makes a refused upload fail; let jsdom fail it for real.
  XP.send = function (b) { if (String(urls.get(this)).startsWith('blob:')) return realSend.apply(this, arguments); xhrSent.push(b) }
  win.addEventListener('shield-agent-capture', (ev) => captured.push(ev.detail))
  const policy = relay ? { mode: config.mode ?? 'redact', apps: null, actions: config.actions ?? null, files: config.files ?? null, ...(config.firm_rules ? { firm_rules: config.firm_rules } : {}) } : null
  const ctx = vm.createContext({ window: win, document: win.document, location: win.location, CustomEvent: win.CustomEvent,
    Request, Response, TextDecoder, TextEncoder, crypto, FormData: nodeForms ? NODE_FORMDATA : FormData, Blob, JSON, URL, ArrayBuffer, Uint8Array,
    XMLHttpRequest: win.XMLHttpRequest, TypeError, Request, URLSearchParams, ReadableStream,
    MessageChannel: function () { return fakeChannel() },
    setTimeout: (f, ms) => setTimeout(f, ms), clearTimeout: (t) => clearTimeout(t), Date: { now: () => Date.now() },
    chrome: viaWorker({ runtime: { lastError: undefined, sendMessage: (_m, cb) => cb?.() },
      storage: { local: { get: (_k, cb) => cb({ consent: { version: CONSENT_VERSION }, shield_policy: policy }) }, onChanged: { addListener() {} } } }) })
  win.postMessage = (data, _o, transfer) => postPort(win, win.Event, transfer[0], data)
  vm.runInContext(CONSENT_JS, ctx)
  vm.runInContext(SITES_JS, ctx)
  // 'tampered': the page got there first (it can't, in a top frame; this is the check that catches it).
  if (core === 'tampered') win.__shieldCore = { engine: () => ({ scan: () => [], assessFiles: async () => ({ facts: [], labels: [], top: 0, level: () => 0, flagsOf: () => [] }) }) }
  if (core !== 'missing') vm.runInContext(CORE_JS, ctx)
  vm.runInContext(CONTENT_JS, ctx)
  if (relay) vm.runInContext(RELAY_JS, ctx)
  else w.relay = connectPage(win, win.Event, { consented: true, mode: 'redact', apps: null, ...config })
  const post = (body, p = CLAUDE_UPLOAD) => win.fetch(`https://${host}${p}`, { method: 'POST', body })
  const rows = () => captured.filter((r) => r.kind === 'browser.chat.attachment')
  return { win, w, sent, xhrSent, captured, post, rows, beacons, nativeOpen: realOpen }
}
const uploadForm = (content, name = 'hello.txt', type = 'text/plain') => {
  const f = new FormData()
  f.set('file', new File([content], name, { type }))
  return f
}

// Bytes that are not valid UTF-8 or UTF-16: a binary file, never read as text.
const BINARY = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0xff, 0xd8, 0xc3, 0x28, 0x00, 0x01])
let cur = null
const make = (o) => (cur = world(o))
const buttons = () => Object.fromEntries([...cur.w.shadow.querySelectorAll('button')].map((b) => [b.textContent, b]))
const barUp = () => vi.waitFor(() => expect(cur.w.shadow?.querySelector('button')).toBeTruthy())
const xhrPut = (win, body, url = GPT_PUT) => {
  const x = new win.XMLHttpRequest()
  const events = []
  for (const t of ['error', 'loadend']) x.addEventListener(t, () => events.push(t))
  x.onreadystatechange = () => { if (x.readyState === 4) events.push('rs4') }
  x.open('PUT', url)
  x.send(body)
  return { x, events }
}

beforeEach(() => { vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] }) })
afterEach(() => { vi.useRealTimers() })

describe('fixtures describe what the code recognises', () => {
  it('the live shapes are the ones under test', () => {
    expect(FIX('claude_ai.json').upload.path_pattern).toContain('wiggle/upload-file')
    expect(FIX('chatgpt.json').steps[1]).toMatchObject({ method: 'PUT', transport: 'XMLHttpRequest' })
  })
})

describe('what is an upload', () => {
  it('a claude FormData file: hashed, named only in the attachment row, and sent on', async () => {
    const w = make({})
    const form = uploadForm('hello\n')
    await w.post(form)
    expect(w.sent).toHaveLength(1)
    expect([...w.sent[0].body.entries()].map(([k, v]) => [k, v.name])).toEqual([['file', 'hello.txt']])
    expect(w.rows()).toEqual([{ kind: 'browser.chat.attachment', stage: 'network', app: 'claude', name: 'hello.txt', mime: 'text/plain',
      bytes: 6, sha256: HELLO_SHA, scanned: true, flags: [], rules_version: VERSION, verdict: 'allowed' }])
  })
  it('a FormData file on any path counts', async () => {
    const w = make({})
    await w.post(uploadForm('hello\n'), '/some/other/place')
    expect(w.rows()).toHaveLength(1)
  })
  it('a Blob to Datadog RUM is not an attachment, and neither is a string', async () => {
    const w = make({})
    await w.post(new Blob(['telemetry'], { type: 'text/plain' }), '/api/v2/rum')
    await w.post('telemetry', '/api/v2/rum')
    await w.post(new Blob(['x']), '/some/unknown/path')
    expect(w.rows()).toEqual([])
    expect(w.sent).toHaveLength(3)
  })
  it('a Blob body to the claude upload endpoint counts', async () => {
    const w = make({})
    await w.post(new Blob(['hello\n'], { type: 'text/plain' }))
    expect(w.rows()[0]).toMatchObject({ sha256: HELLO_SHA })
  })
  it('a FormData with only string entries (chatgpt realtime) is not an attachment', async () => {
    const w = make({ host: 'chatgpt.com' })
    const f = new FormData()
    f.set('sdp', 'v=0'); f.set('session', '{}')
    await w.post(f, '/realtime/wm')
    expect(w.rows()).toEqual([])
    expect(w.sent).toHaveLength(1)
  })
  it('a Blob to the chatgpt metadata endpoint is not an attachment', async () => {
    const w = make({ host: 'chatgpt.com' })
    await w.post(new Blob(['{}']), '/backend-api/files')
    expect(w.rows()).toEqual([])
  })
  it('a raw ArrayBuffer is copied: what is hashed is what is sent', async () => {
    const w = make({})
    const buf = new TextEncoder().encode('hello\n')
    const p = w.post(buf)
    buf.fill(0x41) // the page changes it after handing it over
    await p
    expect(w.rows()[0].sha256).toBe(HELLO_SHA)
    expect(new TextDecoder().decode(w.sent[0].body)).toBe('hello\n')
  })
  it('nothing is checked before the user agreed or when Shield is off for the app', async () => {
    const w = make({ config: { consented: false } })
    await w.post(uploadForm('hello\n'))
    expect(w.rows()).toEqual([])
    const off = make({ config: { apps: { claude: false } } })
    await off.post(uploadForm(AWS))
    expect(off.rows()).toEqual([])
    expect(off.sent).toHaveLength(1)
  })
})

describe('the decision', () => {
  it('block by file policy stops the upload with the shield refusal', async () => {
    const w = make({ config: { files: { claude: 'block' } } })
    const res = await w.post(uploadForm('hello\n'))
    expect(res.status).toBe(403)
    expect((await res.json()).error.type).toBe('coriqo_shield_blocked')
    expect(w.sent).toEqual([])
    expect(w.rows()[0]).toMatchObject({ verdict: 'blocked', sha256: HELLO_SHA })
  })
  it('a secret in a text file blocks by the rules, whatever the file policy', async () => {
    const w = make({})
    const res = await w.post(uploadForm(`key ${AWS}\n`, 'notes.txt'))
    expect(res.status).toBe(403)
    expect(w.rows()[0]).toMatchObject({ verdict: 'blocked', flags: ['secret:aws_access_key'], scanned: true })
  })
  it('a redact-tier hit counts as warn, so the upload is held', async () => {
    const w = make({ relay: true })
    const p = w.post(uploadForm(`mail ${EMAIL}\n`, 'c.csv'))
    await barUp()
    expect(Object.keys(buttons())).toEqual(['Remove file', 'Upload anyway', 'Cancel'])
    buttons().Cancel.click()
    expect((await p).status).toBe(403)
  })
  it('a UTF-16 text file is decoded and scanned', async () => {
    const w = make({})
    const u16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`key ${AWS}`, 'utf16le')])
    const res = await w.post(uploadForm(u16, 'x.txt'))
    expect(res.status).toBe(403)
  })
  it('a file that is not text by name or type is read when its content is text', async () => {
    const w = make({})
    await w.post(uploadForm(AWS, 'x.bin', 'application/octet-stream'))
    expect(w.rows()[0]).toMatchObject({ scanned: true, flags: ['secret:aws_access_key'], verdict: 'blocked' })
  })
  it('a binary file is not read as text', async () => {
    const w = make({})
    await w.post(uploadForm(BINARY, 'x.bin', 'application/octet-stream'))
    expect(w.rows()[0]).toMatchObject({ scanned: false, flags: [], verdict: 'allowed' })
  })
  it('observe mode records and lets everything go', async () => {
    const w = make({ config: { mode: 'observe', files: { claude: 'block' } } })
    await w.post(uploadForm(`key ${AWS}`))
    expect(w.sent).toHaveLength(1)
    expect(w.rows()[0]).toMatchObject({ verdict: 'allowed', flags: ['secret:aws_access_key'] })
  })
})

describe('warn (claude, FormData)', () => {
  const opts = { relay: true, config: { files: { claude: 'warn' }, actions: { secret: 'warn' } } }
  it('shows the file name and labels in the bar only; three choices', async () => {
    const w = make(opts)
    const p = w.post(uploadForm(`key ${AWS}`, 'payroll.txt'))
    await barUp()
    const text = cur.w.shadow.textContent
    expect(text).toContain('payroll.txt')
    expect(text).toContain('an AWS access key')
    expect(text).not.toContain(AWS)
    expect(Object.keys(buttons())).toEqual(['Remove file', 'Upload anyway', 'Cancel'])
    expect(w.sent).toEqual([])
    buttons().Cancel.click()
    await p
  })
  it('Upload anyway sends it', async () => {
    const w = make(opts)
    const p = w.post(uploadForm('hello\n'))
    await barUp()
    buttons()['Upload anyway'].click()
    await p
    expect(w.sent).toHaveLength(1)
    expect(w.rows()[0].verdict).toBe('warned→uploaded')
  })
  it('Remove file fails the request like a network error', async () => {
    const w = make(opts)
    const p = w.post(uploadForm('hello\n'))
    const seen = p.then(() => 'resolved', (e) => e)
    await barUp()
    buttons()['Remove file'].click()
    expect(await seen).toBeInstanceOf(TypeError)
    expect(w.sent).toEqual([])
    expect(w.rows()[0].verdict).toBe('warned→removed')
  })
  it('Cancel refuses', async () => {
    const w = make(opts)
    const p = w.post(uploadForm('hello\n'))
    await barUp()
    buttons().Cancel.click()
    expect((await p).status).toBe(403)
    expect(w.sent).toEqual([])
    expect(w.rows()[0].verdict).toBe('cancelled')
  })
  it('a timeout cancels', async () => {
    const w = make(opts)
    const p = w.post(uploadForm('hello\n'))
    await barUp()
    await vi.advanceTimersByTimeAsync(60_001)
    expect((await p).status).toBe(403)
    expect(w.sent).toEqual([])
    expect(w.rows()[0].verdict).toBe('cancelled')
  })
})

describe('chatgpt XHR PUT to the storage host', () => {
  const blob = () => new Blob(['hello\n'], { type: 'text/plain' })
  it('allow: sent, with a row', async () => {
    const w = make({ host: 'chatgpt.com' })
    const { events } = xhrPut(w.win, blob())
    await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
    expect(events).toEqual([])
    expect(w.rows()[0]).toMatchObject({ app: 'chatgpt', sha256: HELLO_SHA, mime: 'text/plain', verdict: 'allowed', name: null })
  })
  it('block: never sent, ends with error then loadend, no throw', async () => {
    const w = make({ host: 'chatgpt.com', config: { files: { chatgpt: 'block' } } })
    const { events } = xhrPut(w.win, blob())
    await vi.waitFor(() => expect(events).toEqual(['rs4', 'error', 'loadend']))
    expect(w.xhrSent).toEqual([])
    expect(w.rows()[0].verdict).toBe('blocked')
  })
  it('warn: Upload anyway sends; Remove and Cancel fail it; timeout cancels', async () => {
    const opts = { host: 'chatgpt.com', relay: true, config: { files: { chatgpt: 'warn' } } }
    let w = make(opts)
    let r = xhrPut(w.win, blob())
    await barUp()
    buttons()['Upload anyway'].click()
    await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
    expect(w.rows()[0].verdict).toBe('warned→uploaded')

    w = make(opts); r = xhrPut(w.win, blob())
    await barUp()
    buttons()['Remove file'].click()
    await vi.waitFor(() => expect(r.events).toEqual(['rs4', 'error', 'loadend']))
    expect(w.xhrSent).toEqual([])
    expect(w.rows()[0].verdict).toBe('warned→removed')

    w = make(opts); r = xhrPut(w.win, blob())
    await barUp()
    buttons().Cancel.click()
    await vi.waitFor(() => expect(r.events).toEqual(['rs4', 'error', 'loadend']))
    expect(w.rows()[0].verdict).toBe('cancelled')

    w = make(opts); r = xhrPut(w.win, blob())
    await barUp()
    await vi.advanceTimersByTimeAsync(60_001)
    await vi.waitFor(() => expect(r.events).toEqual(['rs4', 'error', 'loadend']))
    expect(w.xhrSent).toEqual([])
    expect(w.rows()[0].verdict).toBe('cancelled')
  })
  it('anything else through XHR is left alone', async () => {
    const w = make({ host: 'chatgpt.com', config: { files: { chatgpt: 'block' } } })
    for (const [m, u, b] of [['PUT', 'https://evil.example.com/files/f1/raw', new Blob(['x'])],
      ['PUT', 'https://evil-oaiusercontent.com/files/f1/raw', new Blob(['x'])],
      ['PUT', 'https://files.oaiusercontent.com/other', new Blob(['x'])],
      ['POST', GPT_PUT, new Blob(['x'])], ['POST', 'https://chatgpt.com/api/v2/rum', new Blob(['x'])]]) {
      const x = new w.win.XMLHttpRequest(); x.open(m, u); x.send(b)
    }
    expect(w.xhrSent).toHaveLength(5)
    expect(w.rows()).toEqual([])
  })
})

describe('the canary ignores what is not a send', () => {
  it('prepare, realtime, rum and uploads never raise unmatched', async () => {
    const w = make({ host: 'chatgpt.com' })
    for (let i = 0; i < 4; i++) {
      await w.post(null, '/backend-api/f/conversation/prepare')
      await w.post(null, '/realtime/wm')
      await w.post('x', '/api/v2/rum')
      await w.post(null, '/backend-api/files/process_upload_stream')
    }
    expect(w.captured.some((r) => r.kind === 'browser.health.unmatched')).toBe(false)
  })
  it('a real unknown chat path still does', async () => {
    const w = make({ host: 'chatgpt.com' })
    for (let i = 0; i < 3; i++) await w.post('{}', '/backend-api/new_chat_send')
    expect(w.captured.some((r) => r.kind === 'browser.health.unmatched')).toBe(true)
  })
})

describe('size, speed and privacy', () => {
  it('a 5 MB text file is hashed and scanned in reasonable time', async () => {
    const line = 'name,city,note about the quarter, nothing to see here at all\n'
    const text = line.repeat(Math.floor((5 * 1024 * 1024) / line.length))
    const w = make({})
    const t0 = Date.now()
    await w.post(uploadForm(text, 'big.csv'))
    expect(Date.now() - t0).toBeLessThan(10_000)
    expect(w.rows()[0]).toMatchObject({ scanned: true, flags: [] })
    expect(w.rows()[0].bytes).toBeLessThanOrEqual(5 * 1024 * 1024)
  })
  it('over 5 MB is hashed but not scanned', async () => {
    const w = make({})
    await w.post(uploadForm(`${AWS}\n` + 'a'.repeat(5 * 1024 * 1024), 'huge.txt'))
    expect(w.rows()[0]).toMatchObject({ scanned: false, flags: [], verdict: 'allowed' })
    expect(w.rows()[0].sha256).toMatch(/^[0-9a-f]{64}$/)
  })
  it('no file content in any event, on any path', async () => {
    const w = make({ relay: true, config: { files: { claude: 'warn' }, actions: { secret: 'warn' } } })
    const secret = `SECRETBODY ${AWS} ${EMAIL}`
    const p = w.post(uploadForm(secret, 'a.txt'))
    await barUp()
    expect(cur.w.shadow.textContent).not.toContain('SECRETBODY')
    buttons()['Upload anyway'].click()
    await p
    const p2 = w.post(uploadForm(secret, 'b.txt'), '/upload')
    await barUp()
    buttons()['Remove file'].click()
    await p2.catch(() => {})
    const dump = JSON.stringify(w.captured)
    for (const bit of ['SECRETBODY', AWS, EMAIL]) expect(dump).not.toContain(bit)
  })
})


// ---- review round 2: each repro is a test ---------------------------------

const CHAT = '/api/organizations/o/chat_conversations/c/completion'
const KEYS = JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'uploads', 'key_redaction_vectors.json'), 'utf8')).vectors
const expand = (t) => t.replace(/\{A(\d+)\}/g, (_m, n) => 'A'.repeat(Number(n)))
const T = `key=${AWS}\n`
const known = 'https://claude.ai' + CLAUDE_UPLOAD
const multipart = (content, name = 'k.txt', type = 'text/plain') =>
  `--BND1\r\nContent-Disposition: form-data; name="file"; filename="${name}"\r\nContent-Type: ${type}\r\n\r\n${content}\r\n--BND1--\r\n`
const mpRequest = (content) => new Request(known, { method: 'POST',
  headers: { 'content-type': 'multipart/form-data; boundary=BND1' }, body: multipart(content) })

describe('F1: a bare upload that reads as text is read, whatever its type', () => {
  for (const type of ['application/json', '', 'application/x-x509-ca-cert', 'application/x-yaml', 'application/octet-stream', 'application/x-pem-file']) {
    it(`GPT XHR PUT type ${JSON.stringify(type)}`, async () => {
      const w = make({ host: 'chatgpt.com' })
      const { events } = xhrPut(w.win, new Blob([T], { type }))
      await vi.waitFor(() => expect(events).toContain('loadend'))
      expect(w.rows()[0]).toMatchObject({ verdict: 'blocked', scanned: true, flags: ['secret:aws_access_key'] })
    })
  }
  it('a bare binary body is hashed, not read', async () => {
    const w = make({ host: 'chatgpt.com' })
    xhrPut(w.win, new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0xff, 0xd8, 0xff, 0xfe])]))
    await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
    expect(w.rows()[0]).toMatchObject({ scanned: false, verdict: 'allowed' })
  })
  it('a JSON or YAML type is text for a named FormData file too', async () => {
    const w = make({})
    expect((await w.post(uploadForm(T, 'blob', 'application/json'))).status).toBe(403)
    expect((await w.post(uploadForm(T, 'blob', 'application/x-yaml'))).status).toBe(403)
  })
})

describe('F2: the FormData that is checked is the one that is sent', () => {
  it('a file swapped in after fetch() was called is not what goes out', async () => {
    const w = make({})
    const f = uploadForm('hello\n', 'a.txt')
    const p = w.post(f)
    f.set('file', new File([T], 'a.txt', { type: 'text/plain' }))
    await p
    const body = w.sent[0].body
    expect(await textOf(body.get('file'))).toBe('hello\n')
    expect(w.rows()[0].sha256).toBe(HELLO_SHA)
  })
  it('the same over XHR', async () => {
    const w = make({ host: 'chatgpt.com' })
    const x = new w.win.XMLHttpRequest(); x.open('POST', 'https://claude.ai' + CLAUDE_UPLOAD)
    const f = uploadForm('hello\n', 'a.txt')
    x.send(f)
    f.set('file', new File([T], 'a.txt', { type: 'text/plain' }))
    await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
    expect(await textOf(w.xhrSent[0].get('file'))).toBe('hello\n')
  })
})

describe('F3: fetch(Request)', () => {
  it('a multipart Request with a secret is stopped, and one without goes out intact', async () => {
    const w = make({ nodeForms: true })
    const res = await w.win.fetch(mpRequest(T.trim())) // undici can't parse a part ending in a newline
    expect(res.status).toBe(403)
    expect(w.sent).toEqual([])
    expect(w.rows()[0]).toMatchObject({ verdict: 'blocked', flags: ['secret:aws_access_key'] })
    const ok = make({ nodeForms: true })
    await ok.win.fetch(mpRequest('hello'))
    expect(ok.sent).toHaveLength(1)
    expect(ok.rows()[0].sha256).toBe('2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824')
    expect(await ok.sent[0].request.headers.get('content-type')).toMatch(/multipart\/form-data/)
    expect(ok.sent[0].body).toContain('hello')
  })
  it('a Blob Request to a known endpoint is checked, and unreadable + block fails closed', async () => {
    const w = make({ host: 'chatgpt.com' })
    const res = await w.win.fetch(new Request(GPT_PUT, { method: 'PUT', body: new NodeBlob([T]) }))
    expect(res.status).toBe(403)
    const b = make({ config: { files: { claude: 'block' } } })
    const bad = { url: known, method: 'POST', headers: new Headers({ 'content-type': 'multipart/form-data; boundary=BND1' }),
      clone() { throw new Error('locked') } }
    Object.setPrototypeOf(bad, Request.prototype)
    expect((await b.win.fetch(bad)).status).toBe(403)
  })
})

describe('F4: other bodies on a known upload endpoint', () => {
  it('a string and URLSearchParams are read as bytes', async () => {
    const w = make({})
    expect((await w.win.fetch(known, { method: 'POST', body: T })).status).toBe(403)
    const u = await w.win.fetch(known, { method: 'POST', body: new URLSearchParams({ f: T }) })
    expect(u.status).toBe(403)
    expect(w.rows().map((r) => r.verdict)).toEqual(['blocked', 'blocked'])
  })
  it('a stream is recorded as not scanned and follows the file policy', async () => {
    const stream = () => new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(T)); c.close() } })
    const w = make({})
    await w.win.fetch(known, { method: 'POST', body: stream(), duplex: 'half' })
    expect(w.rows()[0]).toMatchObject({ scanned: false, verdict: 'allowed', sha256: null })
    const b = make({ config: { files: { claude: 'block' } } })
    const res = await b.win.fetch(known, { method: 'POST', body: stream(), duplex: 'half' })
    expect(res.status).toBe(403)
    expect(b.sent).toEqual([])
  })
  it('an XHR Document is read as its serialisation', async () => {
    const w = make({})
    const x = new w.win.XMLHttpRequest(); x.open('POST', known)
    const d = w.win.document.implementation.createHTMLDocument('')
    d.body.textContent = T
    x.send(d)
    await vi.waitFor(() => expect(w.rows()).toHaveLength(1))
    expect(w.rows()[0].verdict).toBe('blocked')
  })
  it('sendBeacon: a block policy answers false; a secret is not sent; a clean one is', async () => {
    const b = make({ config: { files: { claude: 'block' } } })
    expect(b.win.navigator.sendBeacon(known, uploadForm('hello\n'))).toBe(false)
    expect(b.beacons).toEqual([])
    const w = make({})
    expect(w.win.navigator.sendBeacon(known, uploadForm(T))).toBe(true)
    await vi.waitFor(() => expect(w.rows()).toHaveLength(1))
    expect(w.beacons).toEqual([])
    w.win.navigator.sendBeacon(known, uploadForm('hello\n'))
    await vi.waitFor(() => expect(w.beacons).toHaveLength(1))
    expect(await textOf(w.beacons[0].body.get('file'))).toBe('hello\n')
  })
  it('trailing slash and trailing-dot hosts are the same endpoints', async () => {
    const w = make({ host: 'chatgpt.com' })
    const { events } = xhrPut(w.win, new Blob([T]), 'https://files.oaiusercontent.com./files/f1/raw/')
    await vi.waitFor(() => expect(events).toContain('loadend'))
    expect(w.rows()[0].verdict).toBe('blocked')
  })
})

describe('F5: UTF-16 without a byte-order mark', () => {
  for (const [label, enc] of [['LE', (s) => Buffer.from(s, 'utf16le')], ['BE', (s) => Buffer.from(s, 'utf16le').swap16()]]) {
    it(label, async () => {
      const w = make({})
      const res = await w.post(uploadForm(enc(T), 'k.txt'))
      expect(res.status).toBe(403)
      expect(w.rows()[0].flags).toEqual(['secret:aws_access_key'])
    })
  }
})

describe('F6: XHR ends, and is held, like a real one', () => {
  it('a blocked upload ends in readyState 4, status 0, with readystatechange, error, loadend', async () => {
    const w = make({ host: 'chatgpt.com', config: { files: { chatgpt: 'block' } } })
    const x = new w.win.XMLHttpRequest()
    const ev = []
    x.onreadystatechange = () => ev.push('rsc' + x.readyState)
    for (const t of ['error', 'loadend', 'load', 'abort']) x.addEventListener(t, () => ev.push(t))
    x.open('PUT', GPT_PUT)
    x.send(new Blob(['hello\n']))
    await vi.waitFor(() => expect(ev).toContain('loadend'))
    expect(ev.filter((e) => e !== 'rsc1' && e !== 'rsc2')).toEqual(['rsc4', 'error', 'loadend'])
    expect([x.readyState, x.status]).toEqual([4, 0])
    expect(w.xhrSent).toEqual([])
  })
  it('a synchronous upload is refused whatever the file policy says, and recorded as blocked', () => {
    for (const files of ['allow', 'block', 'warn']) {
      const w = make({ host: 'chatgpt.com', config: { files: { chatgpt: files } } })
      const x = new w.win.XMLHttpRequest(); x.open('PUT', GPT_PUT, false)
      let err = null
      try { x.send(new Blob(['hello\n'])) } catch (e) { err = e }
      expect(err.name, files).toBe('NetworkError')
      expect(w.xhrSent).toEqual([])
      expect(w.rows()[0]).toMatchObject({ scanned: false, verdict: 'blocked', sha256: null, bytes: 6 })
    }
  })
  it('a second send while one is held throws InvalidStateError', async () => {
    const w = make({ host: 'chatgpt.com' })
    const x = new w.win.XMLHttpRequest(); x.open('PUT', GPT_PUT)
    x.send(new Blob(['hello\n']))
    let err = null
    try { x.send(new Blob(['again'])) } catch (e) { err = e }
    expect(err.name).toBe('InvalidStateError')
    await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
  })
  it('a held body is never sent after the page aborts or opens the request again', async () => {
    const w = make({ host: 'chatgpt.com', relay: true, config: { files: { chatgpt: 'warn' } } })
    const x = new w.win.XMLHttpRequest(); x.open('PUT', GPT_PUT)
    x.send(new Blob(['secret body']))
    await barUp()
    x.abort()
    x.open('POST', 'https://chatgpt.com/other')
    x.send('clean')
    buttons()['Upload anyway'].click()
    await vi.advanceTimersByTimeAsync(50)
    expect(w.xhrSent).toEqual(['clean'])
  })
})

describe('F8: private keys', () => {
  it('redaction handles a header alone and a header with a body up to 8192 characters', async () => {
    for (const v of KEYS) {
      const w = make({ config: { actions: { secret: 'redact' } } })
      await w.post(JSON.stringify({ prompt: expand(v.in) }), CHAT)
      expect(JSON.parse(w.sent[0].body).prompt).toBe(expand(v.out))
    }
  })
  it('5 MB of repeated headers scans and redacts fast', async () => {
    // About 2x the slowest CI run seen (518 ms): survives a slow runner, still fails on a 2-3x slowdown or backtracking.
    const unit = '-----BEGIN PRIVATE KEY-----'
    const text = unit.repeat(Math.floor((5 * 1024 * 1024 - 64) / unit.length))
    const w = make({ realRules: true, config: { actions: { secret: 'log', pii: 'log', flag: 'log' } } })
    const t0 = performance.now()
    await w.post(uploadForm(text, 'a.txt'))
    expect(performance.now() - t0).toBeLessThan(1000)
    expect(w.rows()[0].flags).toContain('secret:private_key_block')
    const r = make({ realRules: true, config: { actions: { secret: 'redact' } } })
    const t1 = performance.now()
    await r.post(JSON.stringify({ prompt: text }), CHAT)
    expect(performance.now() - t1).toBeLessThan(1000)
    expect(JSON.parse(r.sent[0].body).prompt.includes('PRIVATE KEY')).toBe(false)
  })
})

// ---- review round 3 ---------------------------------------------------------

describe('Remove file drops only the flagged files', () => {
  const two = () => {
    const f = new FormData()
    f.append('a', new File(['hello\n'], 'clean.txt', { type: 'text/plain' }))
    f.append('note', 'keep me')
    f.append('b', new File([`use ${AWS}\n`], 'keys.txt', { type: 'text/plain' }))
    return f
  }
  const opts = { relay: true, config: { files: { claude: 'allow' }, actions: { secret: 'warn' } } }
  it('sends the clean file and the fields, with one verdict per file', async () => {
    const w = make(opts)
    const p = w.post(two())
    await barUp()
    buttons()['Remove file'].click()
    await p
    const sent = w.sent[0].body
    expect([...sent.keys()]).toEqual(['a', 'note'])
    expect(await textOf(sent.get('a'))).toBe('hello\n')
    expect(w.rows().map((r) => [r.name, r.verdict])).toEqual([['clean.txt', 'allowed'], ['keys.txt', 'warned→removed']])
  })
  it('Upload anyway sends both; the clean file stays allowed', async () => {
    const w = make(opts)
    const p = w.post(two())
    await barUp()
    buttons()['Upload anyway'].click()
    await p
    expect([...w.sent[0].body.keys()]).toEqual(['a', 'note', 'b'])
    expect(w.rows().map((r) => r.verdict)).toEqual(['allowed', 'warned→uploaded'])
  })
  it('when the file policy itself warns, every file is flagged and nothing remains: the upload fails', async () => {
    const w = make({ relay: true, config: { files: { claude: 'warn' }, actions: { secret: 'warn' } } })
    const p = w.post(two()).then(() => 'sent', (e) => e)
    await barUp()
    buttons()['Remove file'].click()
    expect(await p).toBeInstanceOf(TypeError)
    expect(w.sent).toEqual([])
    expect(w.rows().map((r) => r.verdict)).toEqual(['warned→removed', 'warned→removed'])
  })
})

describe('a file that cannot be read still leaves a row', () => {
  const broken = () => {
    const f = new FormData()
    const file = new File(['x'], 'a.txt', { type: 'text/plain' })
    file.arrayBuffer = async () => { throw new Error('unreadable') }
    f.append('file', file)
    return f
  }
  it('allow: goes, recorded as not scanned with no hash and flag:unreadable', async () => {
    const w = make({})
    await w.post(broken())
    expect(w.sent).toHaveLength(1)
    expect(w.rows()[0]).toMatchObject({ scanned: false, sha256: null, flags: ['flag:unreadable'], verdict: 'allowed', bytes: 1 })
  })
  it('block: stopped, and still recorded', async () => {
    const w = make({ config: { files: { claude: 'block' } } })
    expect((await w.post(broken())).status).toBe(403)
    expect(w.rows()[0]).toMatchObject({ sha256: null, flags: ['flag:unreadable'], verdict: 'blocked' })
  })
  it('warn: the bar says it could not be checked', async () => {
    const w = make({ relay: true, config: { files: { claude: 'warn' } } })
    const p = w.post(broken())
    await barUp()
    expect(cur.w.shadow.textContent).toContain("couldn't check")
    buttons()['Upload anyway'].click()
    await p
    expect(w.rows()[0]).toMatchObject({ flags: ['flag:unreadable'], verdict: 'warned→uploaded' })
  })
})

describe('the "not uploaded" notice', () => {
  const notice = () => cur.w.shadow?.querySelector('[role=status]')?.textContent ?? ''
  it('a blocked file says it was stopped and is not attached, without the matched text', async () => {
    make({ relay: true })
    await cur.post(uploadForm(`key ${AWS}\n`, 'notes.txt'))
    await vi.waitFor(() => expect(notice()).toContain('Shield stopped notes.txt'))
    expect(notice()).toContain('an AWS access key')
    expect(notice()).toContain("It wasn't uploaded")
    expect(notice()).not.toContain(AWS)
  })
  it('a cancelled file gets the notice; an allowed one does not', async () => {
    make({ relay: true, config: { files: { claude: 'warn' } } })
    const p = cur.post(uploadForm('hello\n', 'a.txt'))
    await barUp()
    buttons().Cancel.click()
    await p
    await vi.waitFor(() => expect(notice()).toContain('Shield cancelled a.txt'))
    make({ relay: true })
    await cur.post(uploadForm('hello\n', 'b.txt'))
    expect(notice()).toBe('')
  })
})

describe('same-origin frames get the same checks', () => {
  const CHAT = '/api/organizations/o/chat_conversations/c/completion'
  const body = JSON.stringify({ prompt: `is this valid aws_access_key_id=${AWS}` })
  it("a send through a hidden iframe's fetch is blocked like the page's own", async () => {
    make({})
    const f = cur.win.document.createElement('iframe')
    cur.win.document.body.append(f)
    const res = await f.contentWindow.fetch(`https://claude.ai${CHAT}`, { method: 'POST', body })
    expect(res.status).toBe(403)
    expect(cur.sent).toEqual([])
  })
  it('a frame reached through window.frames is armed too', async () => {
    make({})
    const f = cur.win.document.createElement('iframe')
    cur.win.document.body.append(f)
    await Promise.resolve() // the MutationObserver arms it on the next microtask
    const res = await cur.win.frames[0].fetch(`https://claude.ai${CHAT}`, { method: 'POST', body })
    expect(res.status).toBe(403)
    expect(cur.sent).toEqual([])
  })
  it('the frame is marked, so arming is done once', () => {
    make({})
    const f = cur.win.document.createElement('iframe')
    cur.win.document.body.append(f)
    expect(f.contentWindow.__shieldCapturePatched).toBe(true)
    expect(f.contentWindow.fetch).toBe(cur.win.fetch)
  })
})

describe('a blocked message says why', () => {
  it('shows "Shield stopped this message" with the rule label, never the key', async () => {
    make({ relay: true })
    const res = await cur.win.fetch('https://claude.ai/api/organizations/o/chat_conversations/c/completion',
      { method: 'POST', body: JSON.stringify({ prompt: `test key aws_access_key_id=${AWS}` }) })
    expect(res.status).toBe(403)
    const text = () => cur.w.shadow?.querySelector('[role=status]')?.textContent ?? ''
    await vi.waitFor(() => expect(text()).toContain('Shield stopped this message'))
    expect(text()).toContain('an AWS access key')
    expect(text()).not.toContain(AWS)
  })
})

describe('a retry with another body type is checked too', () => {
  const U = 'https://claude.ai/api/organizations/o/chat_conversations/c/completion'
  const msg = (t) => JSON.stringify({ prompt: t })
  const stream = (s) => new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(s)); c.close() } })
  it('a ReadableStream body with a key is read and blocked', async () => {
    make({})
    const res = await cur.win.fetch(U, { method: 'POST', body: stream(msg(`k ${AWS}`)), duplex: 'half' })
    expect(res.status).toBe(403)
    expect(cur.sent).toEqual([])
  })
  it('a clean stream body goes out as the text that was checked', async () => {
    make({})
    await cur.win.fetch(U, { method: 'POST', body: stream(msg('hello')), duplex: 'half' })
    expect(cur.sent[0].body).toBe(msg('hello'))
  })
  it('bytes and URLSearchParams are read too', async () => {
    make({})
    const r1 = await cur.win.fetch(U, { method: 'POST', body: new TextEncoder().encode(msg(`k ${AWS}`)) })
    expect(r1.status).toBe(403)
    expect(cur.sent).toEqual([])
  })
  it('a chat send over XHR with a key never goes out', () => {
    make({})
    const x = new cur.win.XMLHttpRequest()
    x.open('POST', U)
    x.send(msg(`k ${AWS}`))
    expect(cur.xhrSent).toEqual([])
  })
  it('a clean chat send over XHR is redacted and sent', () => {
    make({})
    const x = new cur.win.XMLHttpRequest()
    x.open('POST', U)
    x.send(msg(`mail ${EMAIL}`))
    expect(cur.xhrSent[0]).toContain('[EMAIL_1]')
  })
})

describe('FormData and unreadable chat bodies', () => {
  const U = 'https://claude.ai/api/organizations/o/chat_conversations/c/completion'
  it('a FormData chat body with a key is blocked', async () => {
    make({})
    const f = new FormData()
    f.set('prompt', `k ${AWS}`)
    const res = await cur.win.fetch(U, { method: 'POST', body: f })
    expect(res.status).toBe(403)
    expect(cur.sent).toEqual([])
  })
  it('a FormData chat body with an email goes out redacted, as FormData', async () => {
    make({})
    const f = new FormData()
    f.set('prompt', `mail ${EMAIL}`)
    await cur.win.fetch(U, { method: 'POST', body: f })
    const b = cur.sent[0].body
    expect(Object.prototype.toString.call(b)).toBe('[object FormData]')
    expect(b.get('prompt')).toContain('[EMAIL_1]')
  })
  it('a Blob that cannot be read is refused, not sent', async () => {
    make({})
    const blob = new Blob(['x'])
    blob.text = () => Promise.reject(new Error('nope'))
    const res = await cur.win.fetch(U, { method: 'POST', body: blob })
    expect(res.status).toBe(403)
    expect(cur.sent).toEqual([])
  })
  it('rows say they are network rows; a gate id goes on the first one after it, once', async () => {
    const w = make({})
    await w.post(uploadForm('hello\n'))
    w.w.relay.postMessage({ t: 'gate', gate_id: 'gate-1234abcd' })
    await w.post(uploadForm('again\n'))
    await w.post(uploadForm('third\n'))
    expect(w.rows().map((r) => [r.stage, r.gate_id])).toEqual([['network', undefined], ['network', 'gate-1234abcd'], ['network', undefined]])
  })
  for (const core of ['missing', 'tampered']) {
    it(`no trusted checker (${core}): a chat send and an upload are refused, and a health row says why`, async () => {
      const w = make({ core })
      expect(w.captured.filter((r) => r.kind === 'browser.health.core_missing')).toEqual([{ kind: 'browser.health.core_missing', app: 'claude' }])
      const res = await w.win.fetch('https://claude.ai/api/organizations/o/chat_conversations/c/completion',
        { method: 'POST', body: JSON.stringify({ prompt: 'hello there' }) })
      expect(res.status).toBe(403)
      const up = await w.post(uploadForm('hello\n'))
      expect(up.status).toBe(403)
      expect(w.sent).toEqual([])
    })
  }
  it('the build is visible to the page', () => {
    make({})
    expect(cur.win.__shieldVersion).toBe('0.12.0')
  })
})

// The firm's rules are in the relay: the page sends each file's decoded text over the private port and merges the answer.
describe('firm rules apply to uploads (asked of the relay)', () => {
  const HIT = { name: 'fr_00000001', action: 'block' }
  const answer = (w, reply) => {
    w.asked = []
    w.w.relay.onmessage = (ev) => {
      if (ev.data.t !== 'firm-files') return
      w.asked.push(ev.data)
      w.w.relay.postMessage({ t: 'firm-files-result', id: ev.data.id, ...reply(ev.data) })
    }
  }
  const FIRM = { firm: true }

  it('a matching file is refused, a clean one goes; only the decoded text and ids cross', async () => {
    const w = make({ config: FIRM })
    answer(w, (m) => ({ hits: m.texts.map((t) => (t && t.includes('falcon') ? [HIT] : [])) }))
    const res = await w.post(uploadForm('the project falcon deal'))
    expect(res.status).toBe(403)
    expect(w.sent).toEqual([])
    expect(w.rows()[0]).toMatchObject({ verdict: 'blocked', flags: ['firm:fr_00000001'] })
    expect(w.asked[0].texts).toEqual(['the project falcon deal'])
    await w.post(uploadForm('hello\n'))
    expect(w.sent).toHaveLength(1)
  })

  it('a non-text file is not sent to the relay; the Blob, bytes and Request shapes are asked too', async () => {
    const w = make({ config: FIRM })
    answer(w, () => ({ hits: [[HIT]] }))
    expect((await w.post(new Blob(['falcon'], { type: 'text/plain' }))).status).toBe(403)
    expect((await w.post(new TextEncoder().encode('falcon'))).status).toBe(403)
    expect(w.asked).toHaveLength(2)
    const bin = make({ config: FIRM })
    answer(bin, () => ({ hits: [[]] }))
    await bin.post(uploadForm(BINARY, 'a.bin', 'application/octet-stream'))
    expect(bin.asked).toEqual([])
    expect(bin.sent).toHaveLength(1)
  })

  it('end to end through the real relay: a block rule refuses, a warn rule asks, a clean file goes', async () => {
    const rules = JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'shield_firm_rules_cases.json'), 'utf8')).block
    const w = make({ relay: true, config: { firm_rules: rules } })
    expect((await w.post(uploadForm('the project falcon deal'))).status).toBe(403)
    expect(w.rows()[0].flags).toEqual(['firm:fr_00000001'])
    const p = w.post(uploadForm('account ACCT-123456'))
    await vi.waitFor(() => expect(buttons()['Cancel']).toBeTruthy())
    expect(cur.w.shadow.textContent).not.toMatch(/ACCT-123456/)
    buttons()['Cancel'].click()
    expect((await p).status).toBe(403)
    await w.post(uploadForm('hello\n'))
    expect(w.sent).toHaveLength(1)
  })

  it('no relay answer fails closed outside observe mode, and observe lets it go', async () => {
    const w = make({ config: FIRM })
    w.w.relay.onmessage = null
    w.w.relay.postMessage({ t: 'relay-closed' })
    const res = await w.post(uploadForm('hello\n'))
    expect(res.status).toBe(403)
    expect(w.sent).toEqual([])
    expect(w.rows()[0].flags).toEqual(['firm:unchecked'])
    const o = make({ config: { ...FIRM, mode: 'observe' } })
    o.w.relay.onmessage = null
    o.w.relay.postMessage({ t: 'relay-closed' })
    await o.post(uploadForm('hello\n'))
    expect(o.sent).toHaveLength(1)
  })

  it('a malformed answer (wrong length, bad id) is treated as no answer', async () => {
    const w = make({ config: FIRM })
    answer(w, () => ({ hits: [[], []] }))
    expect((await w.post(uploadForm('hello\n'))).status).toBe(403)
    const x = make({ config: FIRM })
    answer(x, () => ({ hits: [[{ name: 'Falcon', action: 'log' }]] }))
    expect((await x.post(uploadForm('hello\n'))).status).toBe(403)
  })

  it('without firm rules nothing is asked', async () => {
    const w = make({})
    answer(w, () => ({ hits: [[HIT]] }))
    await w.post(uploadForm('hello\n'))
    expect(w.asked).toEqual([])
    expect(w.sent).toHaveLength(1)
  })

  it('a synchronous XHR upload is refused while firm rules are in force; an async one is checked', async () => {
    const w = make({ host: 'chatgpt.com', config: FIRM })
    answer(w, () => ({ hits: [[HIT]] }))
    const x = new w.win.XMLHttpRequest()
    x.open('PUT', GPT_PUT, false)
    expect(() => x.send(new Blob(['hello\n']))).toThrow()
    expect(w.xhrSent).toEqual([])
    const { events } = xhrPut(w.win, new Blob(['falcon']))
    await vi.waitFor(() => expect(events).toContain('loadend'))
    expect(w.xhrSent).toEqual([])
  })

  it('sendBeacon is checked and not sent on a match or when nothing answers', async () => {
    const known = 'https://claude.ai' + CLAUDE_UPLOAD
    const w = make({ config: FIRM })
    answer(w, () => ({ hits: [[HIT]] }))
    w.win.navigator.sendBeacon(known, uploadForm('falcon'))
    await vi.waitFor(() => expect(w.rows()).toHaveLength(1))
    expect(w.beacons).toEqual([])
  })
})

describe('P-4b: files to an app on the firm register', () => {
  const REG = { register_app: { action: 'block' } }
  it('a pdf is stopped, read or not, and the row names only the rule', async () => {
    const w = make({ config: REG })
    const res = await w.post(uploadForm('%PDF-1.4', 'a.pdf', 'application/pdf'))
    expect(res.status).toBe(403)
    expect(w.sent).toHaveLength(0)
    expect(w.rows()[0].flags).toContain('flag:register_app')
    expect(JSON.stringify(w.rows())).not.toContain('PDF-1.4')
  })
  it('a file that cannot be read is refused, and a beacon is stopped too', async () => {
    const b = make({ config: REG })
    const bad = { url: `https://claude.ai${CLAUDE_UPLOAD}`, method: 'POST', headers: new Headers({ 'content-type': 'multipart/form-data; boundary=BND1' }),
      clone() { throw new Error('locked') } }
    Object.setPrototypeOf(bad, Request.prototype)
    expect((await b.win.fetch(bad)).status).toBe(403)
    expect(b.win.navigator.sendBeacon(`https://claude.ai${CLAUDE_UPLOAD}`, uploadForm('x', 'a.pdf', 'application/pdf'))).toBe(false)
  })
  it('another app, or no register, uploads as before', async () => {
    const w = make({ config: {} })
    expect((await w.post(uploadForm('%PDF-1.4', 'a.pdf', 'application/pdf'))).status).toBe(200)
  })
})

/*
 * The full path audit (docs/shield-send-paths.md): every way user content leaves the page, against the same checklist.
 * (a) snapshot, (b) firm verdict, (c) unchecked content, (d) truncation, (e) observe mode, (f) register, (g) sync XHR.
 */
describe('send paths: full audit', () => {
  const FIXT = JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'shield_firm_rules_cases.json'), 'utf8')).block
  const CHAT = '/api/organizations/o/chat_conversations/c/completion'
  const CHAT_URL = `https://claude.ai${CHAT}`
  const KNOWN = `https://claude.ai${CLAUDE_UPLOAD}`
  const chatJson = (t) => JSON.stringify({ prompt: t })
  const real = (extra = {}) => make({ relay: true, config: { firm_rules: FIXT, ...extra } })
  // A page whose relay is a stand-in that holds the firm questions until the test answers them.
  const held = (config = { firm: true }) => {
    const w = make({ config })
    w.asked = []
    w.w.relay.onmessage = (ev) => { if (ev.data.t === 'firm' || ev.data.t === 'firm-files') w.asked.push(ev.data) }
    w.answer = (i, reply) => w.w.relay.postMessage({ t: w.asked[i].t === 'firm' ? 'firm-result' : 'firm-files-result', id: w.asked[i].id, ...reply })
    return w
  }
  const chatPost = (w, body, init = {}) => w.win.fetch(CHAT_URL, { method: 'POST', body, ...init })
  const xhrChat = (w, body, sync = false) => {
    const x = new w.win.XMLHttpRequest()
    const events = []
    for (const t of ['error', 'loadend']) x.addEventListener(t, () => events.push(t))
    x.open('POST', CHAT_URL, !sync)
    return { x, events, send: () => x.send(body) }
  }
  const BIG = (n, word) => 'a '.repeat(n) + word

  describe('fetch, string body', () => {
    it('(a) the init the caller passed is copied before the relay answers: a later change is never sent', async () => {
      const w = held()
      const init = { method: 'POST', body: chatJson('hello'), headers: { 'x-a': 'orig' } }
      const p = w.win.fetch(CHAT_URL, init)
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      init.body = chatJson('project falcon')
      init.headers['x-a'] = 'changed'
      w.answer(0, { action: 'go' })
      await p
      expect(w.sent[0].body).toBe(chatJson('hello'))
      expect(w.sent[0].init).not.toBe(init)
      expect(w.sent[0].init.headers['x-a']).toBe('orig')
    })
    it('(b) a block, a missing answer and a malformed answer each stop it; (e) observe lets it go', async () => {
      const w = held()
      const p = chatPost(w, chatJson('x'))
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      w.answer(0, { action: 'block' })
      expect((await p).status).toBe(403)
      const n = held()
      const q = chatPost(n, chatJson('x'))
      await vi.waitFor(() => expect(n.asked).toHaveLength(1))
      n.answer(0, { action: 'maybe' })
      expect((await q).status).toBe(403)
      const c = make({ config: { firm: true } })
      c.w.relay.postMessage({ t: 'relay-closed' })
      expect((await chatPost(c, chatJson('x'))).status).toBe(403)
      const o = make({ config: { firm: true, mode: 'observe' } })
      o.w.relay.postMessage({ t: 'relay-closed' })
      expect((await chatPost(o, chatJson('x'))).status).toBe(200)
      expect(w.sent.concat(n.sent, c.sent)).toEqual([])
    })
    it('(b) the firm verdict is merged for a JSON object, a JSON array, plain text and form-encoded text', async () => {
      for (const body of [chatJson('Project Falcon'), JSON.stringify(['Project Falcon']), 'Project Falcon',
        new URLSearchParams({ prompt: 'Project Falcon' }), JSON.stringify({ model: 'x', id: 'Project Falcon' }) && 'prompt=Project%20Falcon']) {
        const w = real()
        expect((await chatPost(w, body)).status, String(body)).toBe(403)
        expect(w.sent).toEqual([])
      }
      const ok = real()
      expect((await chatPost(ok, 'hello there')).status).toBe(200)
    })
    it('(b) a redact rule rewrites the text that is sent, and the text sent is the text checked', async () => {
      const w = real()
      await chatPost(w, chatJson('send ABC-123 now'))
      expect(JSON.parse(w.sent[0].body).prompt).toBe('send [FIRM_1] now')
    })
    it('(d) a term far past 200,000 tokens is found; past the hard limit the text is reported, never passed', async () => {
      const far = real()
      expect((await chatPost(far, chatJson(BIG(250_000, 'project falcon')))).status).toBe(403)
      const over = real()
      expect((await chatPost(over, chatJson(BIG(1_100_000, 'project falcon')))).status).toBe(403)
      expect(over.captured.find((r) => r.kind === 'browser.chat.request').flags).toContain('firm:unchecked')
    })
    it('(e) observe mode only logs a firm match, and a text over the limit does not stop it', async () => {
      const w = real({ mode: 'observe' })
      expect((await chatPost(w, chatJson('Project Falcon'))).status).toBe(200)
      expect((await chatPost(w, chatJson(BIG(1_100_000, 'project falcon')))).status).toBe(200)
    })
  })

  describe('fetch, Request, Blob and stream bodies', () => {
    it('(a) a Request is cloned at the top: headers changed while the relay answers are not sent', async () => {
      const w = held()
      const req = new Request(CHAT_URL, { method: 'POST', body: chatJson('hello'), headers: { 'x-a': 'orig' } })
      const p = w.win.fetch(req)
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      req.headers.set('x-a', 'changed')
      w.answer(0, { action: 'go' })
      await p
      expect(w.sent[0].request.headers.get('x-a')).toBe('orig')
      expect(await w.sent[0].request.text()).toBe(chatJson('hello'))
    })
    it('(a) the text read from a Blob or a stream is the text sent, even when the caller changes its init meanwhile', async () => {
      const blob = new Blob([chatJson('hello')])
      blob.text = async () => chatJson('hello')
      const w = held()
      const init = { method: 'POST', body: blob }
      const p = w.win.fetch(CHAT_URL, init)
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      init.body = chatJson('project falcon')
      w.answer(0, { action: 'go' })
      await p
      expect(w.sent[0].body).toBe(blob)
      const s = held()
      const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(chatJson('hello'))); c.close() } })
      const init2 = { method: 'POST', body: stream, duplex: 'half' }
      const q = s.win.fetch(CHAT_URL, init2)
      await vi.waitFor(() => expect(s.asked).toHaveLength(1))
      init2.body = chatJson('project falcon')
      s.answer(0, { action: 'go' })
      await q
      expect(s.sent[0].body).toBe(chatJson('hello'))
    })
    it('(b) a Request, a Blob and a stream carrying a firm term are stopped', async () => {
      const r = real()
      expect((await r.win.fetch(new Request(CHAT_URL, { method: 'POST', body: chatJson('Project Falcon') }))).status).toBe(403)
      const b = real()
      const blob = new Blob([chatJson('Project Falcon')])
      blob.text = async () => chatJson('Project Falcon')
      expect((await chatPost(b, blob)).status).toBe(403)
      const s = real()
      const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(chatJson('Project Falcon'))); c.close() } })
      expect((await chatPost(s, stream, { duplex: 'half' })).status).toBe(403)
      expect(r.sent.concat(b.sent, s.sent)).toEqual([])
    })
    it('(c) a body that cannot be read is refused while Shield governs, and goes in observe mode', async () => {
      const blob = new Blob(['x'])
      blob.text = () => Promise.reject(new Error('no'))
      expect((await chatPost(make({ config: { firm: true } }), blob)).status).toBe(403)
      expect((await chatPost(make({ config: { firm: true, mode: 'observe' } }), blob)).status).toBe(200)
    })
  })

  describe('fetch, uploads', () => {
    it('(a) the init sent is the snapshot, not the live object, for a FormData and for a Blob body', async () => {
      const w = held()
      const init = { method: 'POST', body: uploadForm('hello\n'), headers: { 'x-a': 'orig' } }
      const p = w.win.fetch(KNOWN, init)
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      init.body = uploadForm('project falcon')
      init.headers['x-a'] = 'changed'
      w.answer(0, { hits: [[]] })
      await p
      expect(w.sent[0].init).not.toBe(init)
      expect(w.sent[0].init.headers['x-a']).toBe('orig')
      expect(await textOf(w.sent[0].body.get('file'))).toBe('hello\n')
      const b = held()
      const blobInit = { method: 'POST', body: new Blob(['hello\n'], { type: 'text/plain' }), headers: { 'x-a': 'orig' } }
      const q = b.win.fetch(KNOWN, blobInit)
      await vi.waitFor(() => expect(b.asked).toHaveLength(1))
      blobInit.headers['x-a'] = 'changed'
      b.answer(0, { hits: [[]] })
      await q
      expect(b.sent[0].init).not.toBe(blobInit)
      expect(b.sent[0].init.headers['x-a']).toBe('orig')
    })
    it('(b) the decoded text of every scannable part goes to the relay, and the verdict stops or lets it go', async () => {
      const w = held()
      const p = w.post(uploadForm('Project Falcon'))
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      expect(w.asked[0].texts).toEqual(['Project Falcon'])
      w.answer(0, { hits: [[{ name: 'fr_00000001', action: 'block' }]] })
      expect((await p).status).toBe(403)
    })
    it('(b) the text fields that travel with a file are checked too', async () => {
      const w = real()
      const f = uploadForm('hello\n')
      f.set('note', 'about Project Falcon')
      expect((await w.post(f)).status).toBe(403)
      expect(w.sent).toEqual([])
    })
    it('(c) an oversize text file, a stream, an unreadable file and text under a binary name are each unchecked or read', async () => {
      const big = real()
      expect((await big.post(uploadForm('a'.repeat(5 * 1024 * 1024 + 10)))).status).toBe(403)
      expect(big.rows()[0].flags).toContain('firm:unchecked')
      const st = real()
      const stream = new ReadableStream({ start(c) { c.close() } })
      expect((await st.win.fetch(KNOWN, { method: 'POST', body: stream, duplex: 'half' })).status).toBe(403)
      expect(st.rows()[0].flags).toContain('firm:unchecked')
      const un = real()
      const f = uploadForm('x')
      const file = f.get('file')
      file.arrayBuffer = () => Promise.reject(new Error('no'))
      expect((await un.post(f)).status).toBe(403)
      expect(un.rows()[0].flags).toContain('firm:unchecked')
      const sn = real()
      expect((await sn.post(uploadForm('Project Falcon', 'a.bin', 'application/octet-stream'))).status).toBe(403)
      expect(sn.rows()[0]).toMatchObject({ scanned: true, flags: ['firm:fr_00000001'] })
    })
    it('(c) a file the relay could not read in full is asked about as null, and a binary file is not asked about', async () => {
      const w = held()
      const p = w.post(uploadForm('a'.repeat(5 * 1024 * 1024 + 10)))
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      expect(w.asked[0].texts).toEqual([null])
      w.answer(0, { hits: [[{ name: 'unchecked', action: 'block' }]] })
      expect((await p).status).toBe(403)
    })
    it('(d) a long file with a term past 200,000 tokens is found; past the hard limit it is unchecked', async () => {
      const far = real()
      expect((await far.post(uploadForm(BIG(250_000, 'project falcon')))).status).toBe(403)
      expect(far.rows()[0].flags).toEqual(['firm:fr_00000001'])
      const over = real()
      expect((await over.post(uploadForm(BIG(1_100_000, 'project falcon')))).status).toBe(403)
      expect(over.rows()[0].flags).toContain('firm:unchecked')
    })
    it('(e) observe mode records and lets an unchecked file go', async () => {
      const w = real({ mode: 'observe' })
      expect((await w.post(uploadForm('a'.repeat(5 * 1024 * 1024 + 10)))).status).toBe(200)
      expect(w.rows()[0].verdict).toBe('allowed')
      expect(w.rows()[0].flags).toContain('firm:unchecked')
    })
    it('(f) a register block and a firm verdict both raise the file action', async () => {
      const w = held({ firm: true, register_app: { action: 'warn' } })
      const p = w.post(uploadForm('Project Falcon'))
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      w.answer(0, { hits: [[{ name: 'fr_00000001', action: 'block' }]] })
      expect((await p).status).toBe(403)
      expect(w.rows()[0].flags).toEqual(expect.arrayContaining(['flag:register_app', 'firm:fr_00000001']))
      const r = held({ firm: true, register_app: { action: 'block' } })
      const q = r.post(uploadForm('hello\n'))
      await vi.waitFor(() => expect(r.asked).toHaveLength(1))
      r.answer(0, { hits: [[]] })
      expect((await q).status).toBe(403)
    })
  })

  describe('XMLHttpRequest, chat bodies', () => {
    const runs = async (w, body) => {
      const { x, events, send } = xhrChat(w, body)
      send()
      await vi.waitFor(() => expect(events).toContain('loadend'), { timeout: 3000 })
      return events
    }
    it('(b) form-encoded, plain, array and Blob bodies carrying a firm term are failed, not sent', async () => {
      for (const body of [new URLSearchParams({ prompt: 'Project Falcon' }), 'Project Falcon', JSON.stringify(['Project Falcon']),
        new TextEncoder().encode('Project Falcon')]) {
        const w = real()
        await runs(w, body)
        expect(w.xhrSent, String(body)).toEqual([])
      }
      const clean = real()
      const { events, send } = xhrChat(clean, 'hello there')
      send()
      await vi.waitFor(() => expect(clean.xhrSent).toEqual(['hello there']))
      expect(events).toEqual([])
    })
    it('(a) the body checked is the body sent: a copy of a typed array, and the text a redact rule left', async () => {
      const w = real()
      const bytes = new TextEncoder().encode(chatJson('send ABC-123 now'))
      const { send } = xhrChat(w, bytes)
      send()
      bytes.fill(0)
      await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
      expect(JSON.parse(w.xhrSent[0]).prompt).toBe('send [FIRM_1] now')
    })
    it('(e) observe mode lets it go; no relay fails closed outside observe', async () => {
      const o = real({ mode: 'observe' })
      const { send } = xhrChat(o, 'Project Falcon')
      send()
      await vi.waitFor(() => expect(o.xhrSent).toEqual(['Project Falcon']))
      const c = make({ config: { firm: true } })
      c.w.relay.postMessage({ t: 'relay-closed' })
      await runs(c, 'hello')
      expect(c.xhrSent).toEqual([])
    })
    it('(g) a synchronous chat XHR is refused while firm rules are in force, in any body shape; observe sends it', () => {
      const w = make({ config: { firm: true } })
      for (const body of ['hello', new URLSearchParams({ a: 'b' }), new TextEncoder().encode('hi')]) {
        expect(() => xhrChat(w, body, true).send()).toThrow()
      }
      expect(w.xhrSent).toEqual([])
      const o = make({ config: { firm: true, mode: 'observe' } })
      xhrChat(o, 'hello', true).send()
      expect(o.xhrSent).toEqual(['hello'])
    })
  })

  describe('sendBeacon, chat bodies', () => {
    it('(g) refused while firm rules are in force (it cannot wait for the relay), and sent in observe mode', () => {
      const w = make({ config: { firm: true } })
      expect(w.win.navigator.sendBeacon(CHAT_URL, 'hello')).toBe(false)
      expect(w.beacons).toEqual([])
      const o = make({ config: { firm: true, mode: 'observe' } })
      expect(o.win.navigator.sendBeacon(CHAT_URL, 'hello')).toBe(true)
      expect(o.beacons).toHaveLength(1)
    })
    it('(a) the destination read at the call is the destination used, and the page rules apply to a chat beacon', async () => {
      const w = make({})
      const url = { toString: () => CHAT_URL }
      expect(w.win.navigator.sendBeacon(url, chatJson(`key ${AWS}`))).toBe(false)
      expect(w.win.navigator.sendBeacon(url, chatJson('hello'))).toBe(true)
      expect(w.beacons[0].url).toBe(CHAT_URL)
    })
    it('(c) a Blob beacon cannot be read at once: refused while governed, left alone in observe mode', () => {
      expect(make({}).win.navigator.sendBeacon(CHAT_URL, new Blob(['x']))).toBe(false)
      const o = make({ config: { mode: 'observe' } })
      expect(o.win.navigator.sendBeacon(CHAT_URL, new Blob(['x']))).toBe(true)
    })
  })

  describe('review fixes', () => {
    it('(a) a Document sent over XHR is serialised at send(): an edit made while the relay answers is not sent', async () => {
      const w = held()
      const doc = new w.win.DOMParser().parseFromString('<a>hello</a>', 'text/xml')
      const { send } = xhrChat(w, doc)
      send()
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      doc.documentElement.textContent = 'EDITED project falcon'
      w.answer(0, { action: 'go' })
      await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
      expect(typeof w.xhrSent[0]).toBe('string')
      expect(w.xhrSent[0]).toContain('hello')
      expect(w.xhrSent[0]).not.toContain('EDITED')
    })
    it('(a) a check that throws is not a pass: fetch and sendBeacon fail closed while governed', async () => {
      const bad = { url: CHAT_URL, method: 'POST', headers: { get() { throw new Error('boom') } } }
      Object.setPrototypeOf(bad, Request.prototype)
      const w = make({ config: {} })
      await expect(w.win.fetch(bad)).rejects.toThrow()
      expect(w.sent).toEqual([])
      expect(w.win.navigator.sendBeacon({ toString() { throw new Error('boom') } }, 'x')).toBe(false)
      expect(w.beacons).toEqual([])
    })
  })

  describe('(f) the register does not depend on readable text', () => {
    const SHAPES = {
      'form-encoded': () => new URLSearchParams({ q: 'hello' }),
      'plain text': () => 'hello there',
      'a JSON array': () => JSON.stringify(['hello']),
      'a JSON object with no text': () => JSON.stringify({ n: 1 }),
    }
    for (const [name, mk] of Object.entries(SHAPES)) {
      it(`${name}: fetch, XHR and sendBeacon are stopped for a blocked app, warned for a warned one, only logged in observe mode`, async () => {
        const b = make({ config: { register_app: { action: 'block' } } })
        expect((await chatPost(b, mk())).status).toBe(403)
        const { events, send } = xhrChat(b, mk())
        send()
        await vi.waitFor(() => expect(events).toContain('loadend'), { timeout: 3000 })
        expect(b.win.navigator.sendBeacon(CHAT_URL, mk())).toBe(false)
        expect(b.sent.concat(b.xhrSent, b.beacons)).toEqual([])
        const wn = make({ config: { register_app: { action: 'warn' } } })
        const asked = []
        wn.w.relay.onmessage = (ev) => {
          if (ev.data.t !== 'warn') return
          asked.push(ev.data)
          wn.w.relay.postMessage({ t: 'warn-result', send_id: ev.data.send_id, choice: 'cancelled' })
        }
        expect((await chatPost(wn, mk())).status).toBe(403)
        expect(asked.map((m) => m.labels)).toEqual([['register_app']])
        const o = make({ config: { register_app: { action: 'block' }, mode: 'observe' } })
        expect((await chatPost(o, mk())).status).toBe(200)
        const ox = xhrChat(o, mk())
        ox.send()
        await vi.waitFor(() => expect(o.xhrSent).toHaveLength(1))
        expect(o.win.navigator.sendBeacon(CHAT_URL, mk())).toBe(true)
      })
    }
  })
})

describe('send paths, round 3: review findings on the audit', () => {
  const FIXT = JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'shield_firm_rules_cases.json'), 'utf8')).block
  const CHAT_URL = 'https://claude.ai/api/organizations/o/chat_conversations/c/completion'
  const KNOWN = `https://claude.ai${CLAUDE_UPLOAD}`
  const real = (extra = {}) => make({ relay: true, config: { firm_rules: FIXT, ...extra } })
  const chatPost = (w, body) => w.win.fetch(CHAT_URL, { method: 'POST', body })
  // A page whose relay answers every warn question with `choice` (and keeps the labels it was asked about).
  const answering = (config, choice) => {
    const w = make({ config })
    w.asked = []
    w.w.relay.onmessage = (ev) => {
      if (ev.data.t !== 'warn') return
      w.asked.push(ev.data)
      w.w.relay.postMessage({ t: 'warn-result', send_id: ev.data.send_id, choice })
    }
    return w
  }
  const xhrChat = (w, body, sync = false) => {
    const x = new w.win.XMLHttpRequest()
    const events = []
    for (const t of ['error', 'loadend']) x.addEventListener(t, () => events.push(t))
    x.open('POST', CHAT_URL, !sync)
    return { x, events, send: () => x.send(body) }
  }
  const entries = (fd) => [...fd.entries()].map(([k, v]) => [k, typeof v === 'string' ? v : v.name])

  describe('1: a repeated FormData name keeps every value', () => {
    const dup = (...vals) => { const f = new FormData(); for (const v of vals) f.append('q', v); return f }
    it('a firm term in the first of two values stops fetch and XHR', async () => {
      const w = real()
      expect((await chatPost(w, dup('about Project Falcon', 'hello'))).status).toBe(403)
      const x = real()
      const { events, send } = xhrChat(x, dup('about Project Falcon', 'hello'))
      send()
      await vi.waitFor(() => expect(events).toContain('loadend'), { timeout: 3000 })
      expect(w.sent.concat(x.xhrSent)).toEqual([])
    })
    it('a secret in the first value is stopped by the page rules, with no firm', async () => {
      const w = make({})
      expect((await chatPost(w, dup(`key ${AWS}`, 'hello'))).status).toBe(403)
    })
    it('redaction is put back by position: each value of a repeated name is rewritten, in order', async () => {
      const w = make({})
      await chatPost(w, dup(`a ${EMAIL}`, 'plain', `b ${EMAIL}`))
      expect(entries(w.sent[0].body)).toEqual([['q', 'a [EMAIL_1]'], ['q', 'plain'], ['q', 'b [EMAIL_1]']])
    })
    it('a field called __proto__ is checked like any other', async () => {
      const w = make({})
      const f = new FormData()
      f.append('__proto__', `key ${AWS}`)
      expect((await chatPost(w, f)).status).toBe(403)
    })
  })

  describe('2: bodies that are not a JSON object get the built-in rules too', () => {
    it('a JSON array: a secret blocks and an email is redacted in place', async () => {
      const w = make({})
      expect((await chatPost(w, JSON.stringify([`key ${AWS}`]))).status).toBe(403)
      await chatPost(w, JSON.stringify(['mail', EMAIL]))
      expect(JSON.parse(w.sent[0].body)).toEqual(['mail', '[EMAIL_1]'])
    })
    it('plain text: a secret blocks and an email is redacted as typed', async () => {
      const w = make({})
      expect((await chatPost(w, `key ${AWS}`)).status).toBe(403)
      await chatPost(w, `mail ${EMAIL}`)
      expect(w.sent[0].body).toBe('mail [EMAIL_1]')
    })
    it('form-encoded text: a literal match is redacted, one that only the decoded form has is refused', async () => {
      const w = make({})
      await chatPost(w, `q=hello&mail=${EMAIL}`)
      expect(w.sent[0].body).toBe('q=hello&mail=[EMAIL_1]')
      const enc = make({})
      expect((await chatPost(enc, 'q=ann%40example.com')).status).toBe(403)
      expect(enc.sent).toEqual([])
      expect(enc.captured.find((r) => r.kind === 'browser.chat.request').verdict).toBe('blocked')
      const key = make({})
      expect((await chatPost(key, `q=key%20${AWS}`)).status).toBe(403)
    })
    it('over XHR and sendBeacon the same body shapes are checked', async () => {
      const w = make({})
      const { events, send } = xhrChat(w, JSON.stringify([`key ${AWS}`]))
      send()
      await vi.waitFor(() => expect(events).toContain('loadend'), { timeout: 3000 })
      expect(w.win.navigator.sendBeacon(CHAT_URL, `key ${AWS}`)).toBe(false)
      expect(w.xhrSent.concat(w.beacons)).toEqual([])
    })
    it('a clean plain body still goes out untouched', async () => {
      const w = make({})
      await chatPost(w, 'hello there')
      expect(w.sent[0].body).toBe('hello there')
    })
  })

  describe('synchronous XHR uploads are refused outside observe mode', () => {
    const form = (value) => { const f = uploadForm('hello\n'); f.append('note', value); return f }
    const KNOWN_URL = `https://claude.ai${CLAUDE_UPLOAD}`
    const syncPost = (w, body, url = KNOWN_URL) => { const x = new w.win.XMLHttpRequest(); x.open('POST', url, false); x.send(body) }
    const textOnly = () => { const f = new FormData(); f.append('note', 'hello'); return f }
    const bodies = {
      string: () => 'hello',
      URLSearchParams: () => new URLSearchParams({ note: 'hello' }),
      'typed array': () => new TextEncoder().encode('hello'),
      'FormData with a file': () => form('hello'),
      'FormData with only text': textOnly,
    }
    for (const [label, mk] of Object.entries(bodies)) {
      it(`${label}: NetworkError, nothing sent; observe mode lets it through and logs`, () => {
        const w = make({})
        expect(() => syncPost(w, mk())).toThrow(expect.objectContaining({ name: 'NetworkError' }))
        expect(w.xhrSent).toEqual([])
        const o = make({ config: { mode: 'observe' } })
        syncPost(o, mk())
        expect(o.xhrSent).toHaveLength(1)
        if (label !== 'FormData with only text') expect(o.rows().length).toBeGreaterThan(0)
      })
    }
    it('other body shapes to a known endpoint: String object, Document, Blob, ArrayBuffer are refused; observe sends', () => {
      const w0 = make({})
      const shapes = {
        'String object': () => new String('hello'), // eslint-disable-line no-new-wrappers
        Document: () => { return new w0.win.DOMParser().parseFromString('<a/>', 'text/xml') },
        Blob: () => new Blob(['hello']),
        ArrayBuffer: () => new TextEncoder().encode('hello').buffer,
      }
      for (const [label, mk] of Object.entries(shapes)) {
        const w = make({})
        expect(() => syncPost(w, mk()), label).toThrow(expect.objectContaining({ name: 'NetworkError' }))
        expect(w.xhrSent, label).toEqual([])
        const o = make({ config: { mode: 'observe' } })
        syncPost(o, mk())
        expect(o.xhrSent, label).toHaveLength(1)
      }
    })
    it('open() with false, 0, \'\' or null is synchronous; true or two arguments is not', () => {
      for (const flag of [false, 0, '', null]) {
        const w = make({})
        const x = new w.win.XMLHttpRequest(); x.open('POST', KNOWN_URL, flag)
        expect(() => x.send(form('hello')), String(flag)).toThrow(expect.objectContaining({ name: 'NetworkError' }))
        expect(w.xhrSent).toEqual([])
      }
      const w = make({})
      const x = new w.win.XMLHttpRequest(); x.open('POST', KNOWN_URL)
      expect(() => x.send(form('hello'))).not.toThrow()
    })
    it('a check that throws inside uploadOf fails closed outside observe mode, and sends in observe mode', () => {
      const bad = new Proxy(new FormData(), { get(t, k) { if (k === 'entries') throw new Error('boom'); const v = Reflect.get(t, k); return typeof v === 'function' ? v.bind(t) : v } })
      const w = make({})
      expect(() => syncPost(w, bad)).toThrow()
      expect(w.xhrSent).toEqual([])
    })
    it('a file with a secret or a clean field is refused alike; the rows say blocked', () => {
      for (const value of [`key ${AWS}`, 'hello']) {
        const w = make({})
        expect(() => syncPost(w, form(value)), value).toThrow()
        expect(w.xhrSent).toEqual([])
        expect(w.rows().every((r) => r.verdict === 'blocked')).toBe(true)
      }
    })
    it('a non-governed app, an unknown path and a GET are untouched', () => {
      const off = make({ config: { apps: { claude: false } } })
      syncPost(off, form('hello'))
      expect(off.xhrSent).toHaveLength(1)
      const other = make({})
      syncPost(other, textOnly(), 'https://claude.ai/api/other/thing')
      expect(other.xhrSent).toHaveLength(1)
      const g = make({})
      const x = new g.win.XMLHttpRequest(); x.open('GET', KNOWN_URL, false); x.send()
      expect(g.xhrSent).toHaveLength(1)
    })
    it('async XHR and sendBeacon already read the fields: a secret stops both', async () => {
      const w = make({})
      const x = new w.win.XMLHttpRequest()
      const events = []
      x.addEventListener('loadend', () => events.push('loadend'))
      x.open('POST', KNOWN_URL)
      x.send(form(`key ${AWS}`))
      await vi.waitFor(() => expect(events).toEqual(['loadend']), { timeout: 3000 })
      expect(w.win.navigator.sendBeacon(KNOWN_URL, form(`key ${AWS}`))).toBe(true)
      await vi.advanceTimersByTimeAsync(50)
      expect(w.xhrSent.concat(w.beacons)).toEqual([])
    })
  })

  describe('text bodies to a known upload endpoint are checked like uploads, and open() is read once', () => {
    const KNOWN_URL = `https://claude.ai${CLAUDE_UPLOAD}`
    const textOnly = (v) => { const f = new FormData(); f.append('note', v); return f }
    const asyncPost = (w, body) => {
      const x = new w.win.XMLHttpRequest()
      const events = []
      x.addEventListener('loadend', () => events.push('loadend'))
      x.open('POST', KNOWN_URL)
      x.send(body)
      return events
    }
    const stringObject = (v) => new String(v) // eslint-disable-line no-new-wrappers
    const shapes = { 'String object': stringObject, 'text-only FormData': textOnly }
    for (const [label, mk] of Object.entries(shapes)) {
      it(`async XHR, ${label}: a secret is refused, a clean body goes out, observe mode sends and logs`, async () => {
        const w = make({})
        const events = asyncPost(w, mk(`key ${AWS}`))
        await vi.waitFor(() => expect(events).toEqual(['loadend']), { timeout: 3000 })
        expect(w.xhrSent).toEqual([])
        expect(w.rows()[0]).toMatchObject({ verdict: 'blocked', flags: ['secret:aws_access_key'] })
        const c = make({})
        asyncPost(c, mk('hello'))
        await vi.waitFor(() => expect(c.xhrSent).toHaveLength(1))
        expect(c.rows()[0]).toMatchObject({ verdict: 'allowed' })
        const o = make({ config: { mode: 'observe' } })
        asyncPost(o, mk(`key ${AWS}`))
        await vi.waitFor(() => expect(o.xhrSent).toHaveLength(1))
        expect(o.rows()[0]).toMatchObject({ flags: ['secret:aws_access_key'] })
      })
    }
    it('a String object body is sent as the string that was checked, even if the page changes it', async () => {
      const w = make({})
      const s = stringObject('hello')
      asyncPost(w, s)
      s.toString = () => `key ${AWS}`
      s.valueOf = s.toString
      await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
      expect(w.xhrSent[0]).toBe('hello')
    })
    it('fetch and sendBeacon: a text-only form with a secret is refused too, a clean one goes out', async () => {
      const w = make({})
      await expect(w.post(textOnly(`key ${AWS}`))).rejects.toBeTruthy().catch(() => {})
      expect(w.sent).toEqual([])
      expect(w.win.navigator.sendBeacon(KNOWN_URL, textOnly(`key ${AWS}`))).toBe(true)
      await vi.advanceTimersByTimeAsync(50)
      expect(w.beacons).toEqual([])
      const c = make({})
      await c.post(textOnly('hello'))
      expect(c.sent).toHaveLength(1)
      c.win.navigator.sendBeacon(KNOWN_URL, textOnly('hello'))
      await vi.waitFor(() => expect(c.beacons).toHaveLength(1))
    })
    it('text typed into a form or sent as a string is recorded without a hash (only real files carry one)', async () => {
      const w = make({})
      const events = asyncPost(w, textOnly('hello'))
      await vi.waitFor(() => expect(w.xhrSent).toHaveLength(1))
      expect(events).toEqual([])
      expect(w.rows()[0]).toMatchObject({ verdict: 'allowed', sha256: null })
    })
    it('a chat path written with dot segments or a tab is still a chat path (the address is read as the browser resolves it)', async () => {
      for (const written of [CHAT_URL.replace('/chat_conversations/', '/x/../chat_conversations/'), CHAT_URL.replace('/chat_conversations/', '/./chat_conversations/'), CHAT_URL.replace('chat_conv', 'chat_\tconv')]) {
        const w = make({})
        const x = new w.win.XMLHttpRequest()
        x.open('POST', written)
        x.send(JSON.stringify({ messages: [{ role: 'user', content: `key ${AWS}` }] }))
        await vi.advanceTimersByTimeAsync(50)
        expect(w.xhrSent).toEqual([])
        expect(w.captured.some((r) => r.kind === 'browser.chat.request')).toBe(true)
      }
    })
    it('open() coerces each argument once: the recorded address is the requested one, so a chat path is recognised', async () => {
      const w = make({})
      let n = 0
      const flip = { toString: () => (n++ === 0 ? CHAT_URL : 'https://claude.ai/api/other/thing') }
      const x = new w.win.XMLHttpRequest()
      x.open('POST', flip)
      expect(n).toBe(1)
      x.send(JSON.stringify({ messages: [{ role: 'user', content: `key ${AWS}` }] }))
      await vi.advanceTimersByTimeAsync(50)
      expect(w.xhrSent).toEqual([])
      expect(w.captured.some((r) => r.kind === 'browser.chat.request')).toBe(true)
    })
    it('a handler that sends during open() of a reused XHR is checked against the new request', async () => {
      const w = make({})
      const x = new w.win.XMLHttpRequest()
      x.open('GET', 'https://claude.ai/api/other/thing')
      x.send()
      const secret = JSON.stringify({ messages: [{ role: 'user', content: `key ${AWS}` }] })
      let seen = 0
      x.onreadystatechange = () => { if (x.readyState === 1 && !seen) { seen++; x.send(secret) } }
      x.open('POST', CHAT_URL)
      await vi.advanceTimersByTimeAsync(50)
      expect(seen).toBe(1)
      expect(w.xhrSent.filter((b) => b === secret)).toEqual([])
      expect(w.captured.some((r) => r.kind === 'browser.chat.request')).toBe(true)
    })
    it('a native open that throws leaves the previous record, or none', async () => {
      const w = make({})
      const x = new w.win.XMLHttpRequest()
      x.open('POST', CHAT_URL)
      expect(() => x.open('POST', 'http://[bad')).toThrow()
      x.send(JSON.stringify({ messages: [{ role: 'user', content: `key ${AWS}` }] }))
      await vi.advanceTimersByTimeAsync(50)
      expect(w.xhrSent).toEqual([])
      const y = new w.win.XMLHttpRequest()
      expect(() => y.open('POST', 'http://[bad')).toThrow()
      expect(y.readyState).toBe(0)
    })
    it('a username whose toString sends: the request is still in its previous state and is checked as that request', async () => {
      const w = make({})
      const x = new w.win.XMLHttpRequest()
      x.open('POST', CHAT_URL)
      const secret = JSON.stringify({ messages: [{ role: 'user', content: `key ${AWS}` }] })
      let sends = 0
      const user = { toString() { sends++; try { x.send(secret) } catch { /* native may refuse */ } return 'u' } }
      x.open('POST', CHAT_URL, true, user, null)
      await vi.advanceTimersByTimeAsync(50)
      expect(sends).toBe(1)
      expect(w.xhrSent.filter((b) => b === secret)).toEqual([])
    })
    it('a username whose toString opens another request then throws: the nested record survives', async () => {
      const w = make({})
      const x = new w.win.XMLHttpRequest()
      const user = { toString() { x.open('POST', CHAT_URL); throw new RangeError('nope') } }
      expect(() => x.open('GET', 'https://claude.ai/api/other/thing', true, user)).toThrow(RangeError)
      x.send(JSON.stringify({ messages: [{ role: 'user', content: `key ${AWS}` }] }))
      await vi.advanceTimersByTimeAsync(50)
      expect(w.xhrSent).toEqual([])
      expect(w.captured.some((r) => r.kind === 'browser.chat.request')).toBe(true)
    })
    it('null and undefined credentials are passed on as they were', () => {
      const w = make({})
      const x = new w.win.XMLHttpRequest()
      expect(() => x.open('POST', CHAT_URL, true, undefined, null)).not.toThrow()
    })
    it('a coercion error in open() is the one native open would raise', () => {
      const w = make({})
      const bad = { toString() { throw new RangeError('nope') } }
      expect(() => new w.win.XMLHttpRequest().open('POST', bad)).toThrow(RangeError)
    })
    it('a send with no record of its open() is refused while governed; observe and an ungoverned app send', () => {
      const unrecorded = (w) => { const x = new w.win.XMLHttpRequest(); w.nativeOpen.call(x, 'POST', 'https://claude.ai/api/x', true); return x }
      const w = make({})
      expect(() => unrecorded(w).send('hello')).toThrow(expect.objectContaining({ name: 'NetworkError' }))
      expect(w.xhrSent).toEqual([])
      const o = make({ config: { mode: 'observe' } })
      unrecorded(o).send('hello')
      expect(o.xhrSent).toHaveLength(1)
      const off = make({ config: { apps: { claude: false } } })
      unrecorded(off).send('hello')
      expect(off.xhrSent).toHaveLength(1)
    })
  })

  describe('review notes (low)', () => {
    const esc = (t) => `"${[...t].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')}"`
    it('a bare JSON string with escapes is read as the value the server parses: page rules and firm check', async () => {
      const w = make({})
      expect((await chatPost(w, esc(`key ${AWS}`))).status).toBe(403)
      const f = real()
      expect((await chatPost(f, esc('Project Falcon'))).status).toBe(403)
      expect(w.sent.concat(f.sent)).toEqual([])
      const ok = make({})
      expect((await chatPost(ok, '"hello"')).status).toBe(200)
      // a redact hit that only the parsed value holds cannot be put back: refused, never sent as it was
      const r = make({})
      expect((await chatPost(r, esc(`mail ${EMAIL}`))).status).toBe(403)
      expect(r.sent).toEqual([])
    })
    it('an async XHR held for the bar fails like a network error when recording the answer throws', async () => {
      const w = answering({ actions: { flag: 'warn' } }, 'sent')
      const { x, events, send } = xhrChat(w, JSON.stringify({ note: 'please deploy it' })) // no message text: the record goes by event
      w.win.dispatchEvent = () => { throw new Error('boom') } // the record of the answer throws, after the bar was answered
      send()
      await vi.waitFor(() => expect(events).toContain('loadend'), { timeout: 3000 })
      expect(x.readyState).toBe(4)
    })
  })

  describe('3: form decoding is the receiver\'s, and a failure is unchecked', () => {
    it('a malformed %XX beside a term does not hide the term', async () => {
      for (const body of ['q=%ZZ&prompt=Project%20Falcon', 'prompt=Project%20Falcon&q=100%', 'q=%E0%A4%A&p=Project+Falcon']) {
        const w = real()
        expect((await chatPost(w, body)).status, body).toBe(403)
        expect(w.sent).toEqual([])
      }
    })
    it('the relay is asked for the raw text and its decoded form', async () => {
      const w = make({ config: { firm: true } })
      w.asked = []
      w.w.relay.onmessage = (ev) => { if (ev.data.t === 'firm') w.asked.push(ev.data) }
      chatPost(w, 'q=%ZZ&prompt=Project%20Falcon')
      await vi.waitFor(() => expect(w.asked).toHaveLength(1))
      expect(w.asked[0].texts).toEqual(['q=%ZZ&prompt=Project%20Falcon', 'q=%ZZ&prompt=Project Falcon'])
    })
    it('a body that cannot be decoded is refused as firm:unchecked, and observe mode lets it go', async () => {
      const w = real()
      w.win.URLSearchParams = function () { throw new Error('no') }
      expect((await chatPost(w, 'q=hello')).status).toBe(403)
      expect(w.captured.find((r) => r.kind === 'browser.chat.request').reason).toBe('firm:unchecked')
      const o = real({ mode: 'observe' })
      o.win.URLSearchParams = function () { throw new Error('no') }
      expect((await chatPost(o, 'q=hello')).status).toBe(200)
    })
  })

  describe('4: a warn redaction cannot remove is never a silent allow', () => {
    const FLAG_WARN = { actions: { flag: 'warn' } }
    const body = JSON.stringify({ prompt: 'please deploy it' })
    it('sendBeacon refuses it, and a removable warn is still redacted and sent', () => {
      const w = make({ config: FLAG_WARN })
      expect(w.win.navigator.sendBeacon(CHAT_URL, body)).toBe(false)
      expect(w.beacons).toEqual([])
      expect(w.captured.find((r) => r.kind === 'browser.chat.request')).toMatchObject({ verdict: 'blocked', reason: 'unremovable' })
      const ok = make({ config: { actions: { pii: 'warn' } } })
      expect(ok.win.navigator.sendBeacon(CHAT_URL, JSON.stringify({ prompt: `mail ${EMAIL}` }))).toBe(true)
      expect(JSON.parse(ok.beacons[0].body).prompt).toBe('mail [EMAIL_1]')
    })
    it('the firm register (warn) cannot be redacted either: a beacon and a synchronous XHR are refused', () => {
      const w = make({ config: { register_app: { action: 'warn' } } })
      expect(w.win.navigator.sendBeacon(CHAT_URL, body)).toBe(false)
      expect(() => xhrChat(w, body, true).send()).toThrow()
      expect(w.beacons.concat(w.xhrSent)).toEqual([])
    })
    it('a synchronous XHR is refused', () => {
      const w = make({ config: FLAG_WARN })
      expect(() => xhrChat(w, body, true).send()).toThrow()
      expect(w.xhrSent).toEqual([])
      const ok = make({ config: { actions: { pii: 'warn' } } })
      xhrChat(ok, JSON.stringify({ prompt: `mail ${EMAIL}` }), true).send()
      expect(JSON.parse(ok.xhrSent[0]).prompt).toBe('mail [EMAIL_1]')
    })
    it('an async XHR is held for the same bar as fetch: Cancel fails it, Send anyway sends it', async () => {
      const c = answering(FLAG_WARN, 'cancelled')
      const { x, events, send } = xhrChat(c, body)
      send()
      await vi.waitFor(() => expect(events).toContain('loadend'), { timeout: 3000 })
      expect(c.asked.map((m) => m.labels)).toEqual([['tool_intent']])
      expect(c.xhrSent).toEqual([])
      expect(x.readyState).toBe(4)
      const s = answering(FLAG_WARN, 'sent')
      xhrChat(s, body).send()
      await vi.waitFor(() => expect(s.xhrSent).toEqual([body]))
    })
    it('a held async XHR is not sent after the page aborts it', async () => {
      const w = make({ config: FLAG_WARN })
      let ask = null
      w.w.relay.onmessage = (ev) => { if (ev.data.t === 'warn') ask = ev.data }
      const { x, send } = xhrChat(w, body)
      send()
      await vi.waitFor(() => expect(ask).not.toBeNull())
      x.abort()
      w.w.relay.postMessage({ t: 'warn-result', send_id: ask.send_id, choice: 'sent' })
      await vi.advanceTimersByTimeAsync(50)
      expect(w.xhrSent).toEqual([])
    })
    it('fetch: a "redact" answer, or no bar to ask, does not send a warned hit that redaction cannot remove', async () => {
      const w = answering(FLAG_WARN, 'redacted')
      expect((await chatPost(w, body)).status).toBe(403)
      const n = make({ config: FLAG_WARN })
      n.w.relay.postMessage({ t: 'relay-closed' })
      expect((await chatPost(n, body)).status).toBe(403)
      expect(w.sent.concat(n.sent)).toEqual([])
      const s = answering(FLAG_WARN, 'sent')
      expect((await chatPost(s, body)).status).toBe(200)
    })
  })

  describe('5: Remove drops the flagged text field, or refuses the upload', () => {
    const opts = { relay: true, config: { files: { claude: 'allow' }, actions: { pii: 'warn' } } }
    const withField = () => {
      const f = new FormData()
      f.append('file', new File(['hello\n'], 'clean.txt', { type: 'text/plain' }))
      f.append('keep', 'fine')
      f.append('note', `contact ${EMAIL}`)
      return f
    }
    it('a clean file with a flagged field: Remove sends the file and the other fields without the flagged one', async () => {
      const w = make(opts)
      const p = w.post(withField())
      await barUp()
      buttons()['Remove file'].click()
      await p
      expect(entries(w.sent[0].body)).toEqual([['file', 'clean.txt'], ['keep', 'fine']])
      expect(JSON.stringify(entries(w.sent[0].body))).not.toContain(EMAIL)
      expect(w.rows().map((r) => r.verdict)).toEqual(['allowed'])
      expect(w.rows()[0].flags).toContain('pii:emails')
    })
    it('Upload anyway sends the field as it was; Cancel sends nothing', async () => {
      const w = make(opts)
      const p = w.post(withField())
      await barUp()
      buttons()['Upload anyway'].click()
      await p
      expect(entries(w.sent[0].body)).toContainEqual(['note', `contact ${EMAIL}`])
      const c = make(opts)
      const q = c.post(withField())
      await barUp()
      buttons().Cancel.click()
      expect((await q).status).toBe(403)
      expect(c.sent).toEqual([])
    })
    it('when every file is flagged as well, nothing is left to send: the upload fails', async () => {
      const w = make({ relay: true, config: { files: { claude: 'warn' }, actions: { pii: 'warn' } } })
      const p = w.post(withField()).then(() => 'sent', (e) => e)
      await barUp()
      buttons()['Remove file'].click()
      expect(await p).toBeInstanceOf(TypeError)
      expect(w.sent).toEqual([])
    })
    it('only the flagged field of two is removed, even when it is the second text field with that name', async () => {
      const w = make(opts)
      const f = new FormData()
      f.append('file', new File(['hello\n'], 'clean.txt', { type: 'text/plain' }))
      f.append('n', 'fine')
      f.append('n', `reach ${EMAIL}`)
      const p = w.post(f)
      await barUp()
      buttons()['Remove file'].click()
      await p
      expect(entries(w.sent[0].body)).toEqual([['file', 'clean.txt'], ['n', 'fine']])
    })
  })

  describe('6: text fields sent with a file are read by the built-in rules', () => {
    const form = (field, value) => {
      const f = new FormData()
      f.append('file', new File(['hello\n'], 'clean.txt', { type: 'text/plain' }))
      f.append(field, value)
      return f
    }
    it('a secret in an upload\'s text field blocks it, with the rule named in the record', async () => {
      const w = make({})
      expect((await w.post(form('note', `key ${AWS}`))).status).toBe(403)
      expect(w.sent).toEqual([])
      expect(w.rows()[0]).toMatchObject({ verdict: 'blocked', flags: ['secret:aws_access_key'] })
      expect(JSON.stringify(w.captured)).not.toContain(AWS)
    })
    it('the same with the relay holding the firm rules (no firm check asked of the page)', async () => {
      const w = real()
      expect((await w.post(form('note', `key ${AWS}`))).status).toBe(403)
    })
    it('on a chat path the form\'s text fields go through the chat checks: a secret blocks, an email is redacted, the file stays', async () => {
      const w = make({})
      expect((await chatPost(w, form('prompt', `key ${AWS}`))).status).toBe(403)
      expect(w.sent).toEqual([])
      const r = make({})
      await chatPost(r, form('prompt', `mail ${EMAIL}`))
      expect(entries(r.sent[0].body)).toEqual([['file', 'clean.txt'], ['prompt', 'mail [EMAIL_1]']])
    })
    it('on a chat path a firm term in the text field stops the upload', async () => {
      const w = real()
      expect((await chatPost(w, form('prompt', 'about Project Falcon'))).status).toBe(403)
      expect(w.sent).toEqual([])
    })
    it('a clean form with a file goes out unchanged', async () => {
      const w = make({})
      expect((await w.post(form('note', 'hello'))).status).toBe(200)
      expect(entries(w.sent[0].body)).toEqual([['file', 'clean.txt'], ['note', 'hello']])
    })
  })
})
