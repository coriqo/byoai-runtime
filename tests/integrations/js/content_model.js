// Runs content.js in a vm and reports the request row it emits for each body.
// argv: <extension dir> <host> <cases.json: [{url, body, consented}]>. Prints JSON: [row|null].
const fs = require('node:fs'); const path = require('node:path'); const vm = require('node:vm')
const [dir, host, casesFile] = process.argv.slice(2)
const cases = JSON.parse(fs.readFileSync(casesFile, 'utf8'))
;(async () => {
  const et = new EventTarget()
  const ctx = {
    location: { host, origin: 'https://' + host, href: 'https://' + host + '/' },
    navigator: {}, console, setTimeout, clearTimeout, URL, URLSearchParams, Response, Request, Headers,
    MessageChannel, Event, CustomEvent, EventTarget, TextEncoder, TextDecoder, crypto: globalThis.crypto,
    Blob, DOMException, Promise, JSON,
    fetch: async () => new Response('{}', { status: 200 }),
    XMLHttpRequest: class { open () {} send () {} setRequestHeader () {} },
    addEventListener: et.addEventListener.bind(et),
    removeEventListener: et.removeEventListener.bind(et),
    dispatchEvent: et.dispatchEvent.bind(et),
    open: () => null, frames: [],
  }
  ctx.window = ctx; ctx.self = ctx; ctx.parent = ctx; ctx.globalThis = ctx
  vm.createContext(ctx)
  for (const f of ['shield-rules.js', 'shield-sites.js', 'shield-core.js', 'content.js']) {
    vm.runInContext(fs.readFileSync(path.join(dir, f), 'utf8'), ctx, { filename: f })
  }
  const port = []
  const ch = new MessageChannel()
  ch.port1.onmessage = (ev) => port.push(ev.data)
  const events = []
  et.addEventListener('shield-agent-capture', (e) => events.push(e.detail))
  const hand = new Event('message'); Object.assign(hand, { source: vm.runInContext('window', ctx), data: 'shield-agent-port', ports: [ch.port2] })
  et.dispatchEvent(hand)
  const out = []
  for (const c of cases) {
    ch.port1.postMessage({ t: 'config', consented: c.consented, mode: 'redact', apps: null, actions: {} })
    await new Promise((r) => setTimeout(r, 20))
    const before = port.length; const evBefore = events.length
    await ctx.fetch(c.url, { method: 'POST', body: c.body })
    await new Promise((r) => setTimeout(r, 30))
    const cap = port.slice(before).find((m) => m && m.t === 'capture')
    const row = cap ? cap.row : events.slice(evBefore).find((d) => d && d.kind === 'browser.chat.request')
    out.push(row || null)
  }
  ch.port1.close()
  console.log(JSON.stringify(out))
})().catch((e) => { console.error(e); process.exit(2) })
