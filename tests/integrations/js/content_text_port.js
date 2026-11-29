// Runs the page-world capture (content.js) in a vm as claude.ai and reports
// what crossed the private port and what was dispatched as events.
// argv: <extension dir> <case: allow|block|core_missing|cancel>. Prints JSON.
const fs = require('node:fs'); const path = require('node:path'); const vm = require('node:vm')
const [dir, mode] = process.argv.slice(2)
const TEXT = {
  allow: 'hello there, plain words',
  block: 'my key sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWX please',
  core_missing: 'hello there, plain words',
  cancel: 'write to j.rivers@gmail.com today',
}[mode]
;(async () => {
  const et = new EventTarget()
  const sent = []
  const ctx = {
    location: { host: 'claude.ai', origin: 'https://claude.ai', href: 'https://claude.ai/chat' },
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
  const files = ['shield-rules.js', 'shield-sites.js', ...(mode === 'core_missing' ? [] : ['shield-core.js']), 'content.js']
  for (const f of files) vm.runInContext(fs.readFileSync(path.join(dir, f), 'utf8'), ctx, { filename: f })

  const events = []
  et.addEventListener('shield-agent-capture', (ev) => events.push(ev.detail))
  const port = []
  const ch = new MessageChannel()
  ch.port1.onmessage = (ev) => {
    port.push(ev.data)
    if (ev.data && ev.data.t === 'warn') ch.port1.postMessage({ t: 'warn-result', send_id: ev.data.send_id, choice: 'cancelled' })
  }
  const hand = new Event('message'); Object.assign(hand, { source: vm.runInContext('window', ctx), data: 'shield-agent-port', ports: [ch.port2] })
  et.dispatchEvent(hand)
  ch.port1.postMessage({ t: 'config', consented: true, mode: 'redact', apps: null,
    actions: mode === 'cancel' ? { pii: 'warn' } : {} })
  await new Promise((r) => setTimeout(r, 50))
  let status = null
  try {
    const res = await ctx.fetch('https://claude.ai/api/organizations/o/chat_conversations/c/completion',
      { method: 'POST', body: JSON.stringify({ prompt: TEXT }) })
    status = res.status
  } catch (e) { status = 'threw:' + e.message }
  await new Promise((r) => setTimeout(r, 100))
  ch.port1.close()
  const blob = JSON.stringify({ port, events })
  console.log(JSON.stringify({
    status,
    captures: port.filter((m) => m && m.t === 'capture').map((m) => ({ row: m.row, hasText: typeof m.text === 'string' && m.text.length > 0 })),
    eventRows: events,
    textLeaked: blob.includes(TEXT),
    upstream: sent.length,
  }))
})().catch((e) => { console.error(e); process.exit(2) })
