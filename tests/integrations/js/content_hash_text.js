// Runs the page-world capture (content.js) in a vm and, for each request body,
// reports what went upstream and the text handed over the private port for
// Shield to hash (as background.js POSTs it: JSON.stringify({text})).
// argv: <extension dir> <host> <cases.json: [{url, body, warn?}]>. Prints JSON.
const fs = require('node:fs'); const path = require('node:path'); const vm = require('node:vm')
const [dir, host, casesFile] = process.argv.slice(2)
const cases = JSON.parse(fs.readFileSync(casesFile, 'utf8'))
;(async () => {
  const et = new EventTarget()
  const sent = []
  const ctx = {
    location: { host, origin: 'https://' + host, href: 'https://' + host + '/' },
    navigator: {}, console, setTimeout, clearTimeout, URL, URLSearchParams, Response, Request, Headers,
    MessageChannel, Event, CustomEvent, EventTarget, TextEncoder, TextDecoder, crypto: globalThis.crypto,
    Blob, DOMException, Promise, JSON,
    fetch: async (input, init) => { sent.push(String(init && init.body)); return new Response('{}', { status: 200 }) },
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
  let choice = 'redacted'
  const ch = new MessageChannel()
  ch.port1.onmessage = (ev) => {
    port.push(ev.data)
    if (ev.data && ev.data.t === 'warn') ch.port1.postMessage({ t: 'warn-result', send_id: ev.data.send_id, choice })
  }
  const hand = new Event('message'); Object.assign(hand, { source: vm.runInContext('window', ctx), data: 'shield-agent-port', ports: [ch.port2] })
  et.dispatchEvent(hand)
  const out = []
  for (const c of cases) {
    choice = c.warn || 'redacted'
    ch.port1.postMessage({ t: 'config', consented: true, mode: 'redact', apps: null, actions: c.warn ? { pii: 'warn' } : {} })
    await new Promise((r) => setTimeout(r, 20))
    const before = port.length; const sentBefore = sent.length
    await ctx.fetch(c.url, { method: 'POST', body: c.body })
    await new Promise((r) => setTimeout(r, 30))
    const cap = port.slice(before).find((m) => m && m.t === 'capture')
    out.push({
      upstream: sent.slice(sentBefore)[0] ?? null,
      hmac_body: cap ? JSON.stringify({ text: cap.text }) : null,
      verdict: cap ? cap.row.verdict : null,
    })
  }
  ch.port1.close()
  console.log(JSON.stringify(out))
})().catch((e) => { console.error(e); process.exit(2) })
