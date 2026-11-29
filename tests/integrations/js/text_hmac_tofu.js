// Loads background.js in a vm with stub chrome/fetch and asks textHmac() for a hash.
// argv: <extension dir> <case: fresh|pinned|mismatch|badpair>. Prints JSON {mac, hmacCalls, pairHeader}.
const fs = require('node:fs'); const path = require('node:path'); const vm = require('node:vm')
const { webcrypto } = require('node:crypto')
const [dir, mode] = process.argv.slice(2)
;(async () => {
  const kp = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  const pub = Buffer.from(await webcrypto.subtle.exportKey('raw', kp.publicKey)).toString('base64')
  const other = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  const otherPub = Buffer.from(await webcrypto.subtle.exportKey('raw', other.publicKey)).toString('base64')
  const store = (mode === 'pinned' || mode === 'badpair' || mode === 'order') ? { pinned_shield: pub } : mode === 'mismatch' ? { pinned_shield: otherPub } : {}
  if (mode === 'order') {
    store.consent = { version: Number(/SHIELD_CONSENT_VERSION = (\d+)/.exec(fs.readFileSync(path.join(dir, 'consent.js'), 'utf8'))[1]), at: 1 }
  }
  const local = {
    get: (keys, cb) => { const ks = keys == null ? Object.keys(store) : [].concat(keys); const o = {}; for (const k of ks) if (k in store) o[k] = store[k]; if (cb) cb(o); return Promise.resolve(o) },
    set: (o, cb) => { Object.assign(store, o); if (cb) cb(); return Promise.resolve() },
    remove: (ks, cb) => { for (const k of [].concat(ks)) delete store[k]; if (cb) cb(); return Promise.resolve() },
  }
  const noop = () => new Proxy(function () {}, { get: (t, k) => k === 'then' ? undefined : noop(), apply: () => undefined })
  const listeners = []
  const runtime = new Proxy({ id: 'shield-ext', onMessage: { addListener: (fn) => listeners.push(fn) } },
    { get: (t, k) => k in t ? t[k] : noop() })
  const chrome = new Proxy({}, { get: (t, k) => k === 'runtime' ? runtime : k === 'storage' ? { local, session: local, managed: { get: (k2, cb) => { if (cb) cb({}); return Promise.resolve({}) } }, onChanged: noop() } : noop() })
  let hmacCalls = 0
  let pairHeader = null
  const posted = []
  const replies = []
  const SECRET = 'e'.repeat(64)
  const fetch = async (url, init) => {
    url = String(url)
    if (url.includes('/api/identity')) {
      const nonce = new URL(url).searchParams.get('nonce')
      const prefix = ctx.IDENTITY_PREFIX_FOR_TEST
      const sig = Buffer.from(await webcrypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, new TextEncoder().encode(prefix + nonce))).toString('base64')
      return { ok: true, status: 200, json: async () => ({ public_key: pub, sig: 'ed25519:' + sig, device_id: 'd' }) }
    }
    if (url.endsWith('/api/browser/pair')) {
      const { nonce } = JSON.parse(init.body)
      const signer = mode === 'badpair' ? other.privateKey : kp.privateKey
      const sig = Buffer.from(await webcrypto.subtle.sign({ name: 'Ed25519' }, signer,
        new TextEncoder().encode('byoai-shield-browser-pair-v1\n' + nonce + '\n' + SECRET))).toString('base64')
      return { ok: true, status: 200, json: async () => ({ secret: SECRET, public_key: pub, sig: 'ed25519:' + sig }) }
    }
    if (url.endsWith('/api/browser') && mode === 'order') { posted.push(JSON.parse(init.body).rows); return { ok: true, status: 200, json: async () => ({ accepted: 1, sealed_total: 1 }) } }
    if (url.endsWith('/api/browser/hmac') && mode === 'order') await new Promise((r) => setTimeout(r, 300))
    if (url.endsWith('/api/browser/hmac')) { hmacCalls++; pairHeader = init.headers['x-shield-pair'] || null; return { ok: true, status: 200, json: async () => ({ text_hmac: 'hmac-sha256:' + 'a'.repeat(64) }) } }
    return { ok: false, status: 404, json: async () => ({}) }
  }
  const ctx = vm.createContext({ chrome, fetch, crypto: webcrypto, TextEncoder, TextDecoder, URL, AbortSignal, setTimeout, clearTimeout, console, atob, btoa, Uint8Array, Promise, indexedDB: undefined, navigator: {}, self: {} })
  ctx.globalThis = ctx
  ctx.importScripts = (...fs2) => { for (const f of fs2) vm.runInContext(fs.readFileSync(path.join(dir, f), 'utf8'), ctx, { filename: f }) }
  let src = fs.readFileSync(path.join(dir, 'background.js'), 'utf8')
  src += '\nglobalThis.IDENTITY_PREFIX_FOR_TEST = IDENTITY_PREFIX; globalThis.__textHmac = textHmac; globalThis.__PIN = PIN_KEY'
  vm.runInContext(src, ctx, { filename: 'background.js' })
  if (ctx.__PIN !== 'pinned_shield') throw new Error('PIN_KEY changed: update the harness')
  if (mode === 'strip') {
    const take = ctx.__shieldTakeHashText
    const thrower = {}; Object.defineProperty(thrower, 'kind', { enumerable: true, get () { throw new Error('x') } })
    const cases = [null, undefined, 'hash_text', 7, ['hash_text'], thrower,
      { kind: 'browser.chat.reply', hash_text: 'secret words' },
      { kind: 'browser.chat.request', hash_text: 'secret words', chars: 12 },
      { kind: 'browser.chat.attachment', hash_text: { nested: 'secret words' } }]
    const out = cases.map((c) => { const r = take(c); return { row: r.row, text: r.text } })
    console.log(JSON.stringify({ out }))
    return
  }
  if (mode === 'order') {
    const send = (row) => new Promise((resolve) => listeners[0]({ type: 'agent.capture', row },
      { id: 'shield-ext', tab: { url: 'https://claude.ai/chat' } }, (r) => { replies.push(r); resolve(r) }))
    await send({ kind: 'browser.chat.request', app: 'claude', chars: 5, send_id: 'abcdefgh-1', hash_text: 'hello' })
    await send({ kind: 'browser.chat.reply', app: 'claude', chars: 9, send_id: 'abcdefgh-1' })
    await ctx.flush()
    console.log(JSON.stringify({ posted, hmacCalls, storeHasText: JSON.stringify(store).includes('hello') }))
    return
  }
  const mac = await ctx.__textHmac('email j.rivers@gmail.com')
  console.log(JSON.stringify({ mac, hmacCalls, pairHeader }))
})().catch((e) => { console.error(e); process.exit(2) })
