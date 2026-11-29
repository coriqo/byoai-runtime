// Loads background.js in a vm with stub chrome/fetch. argv: <extension dir> <scenario>. Prints JSON.
const fs = require('node:fs'); const path = require('node:path'); const vm = require('node:vm')
const { webcrypto } = require('node:crypto')
const [dir, scenario] = process.argv.slice(2)
;(async () => {
  const subtle = webcrypto.subtle
  const kp = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  const pub = Buffer.from(await subtle.exportKey('raw', kp.publicKey)).toString('hex')
  const ver = Number(/SHIELD_CONSENT_VERSION = (\d+)/.exec(fs.readFileSync(path.join(dir, 'consent.js'), 'utf8'))[1])
  const store = {}
  if (scenario !== 'consent_off') store.consent = { version: ver, at: 1 }
  if (scenario.startsWith('sync')) store.coriqo_browser_device = null
  const local = {
    get: (keys, cb) => { const ks = keys == null ? Object.keys(store) : [].concat(keys); const o = {}; for (const k of ks) if (k in store) o[k] = JSON.parse(JSON.stringify(store[k])); if (cb) cb(o); return Promise.resolve(o) },
    set: (o, cb) => { for (const k of Object.keys(o)) store[k] = JSON.parse(JSON.stringify(o[k])); if (cb) cb(); return Promise.resolve() },
    remove: (ks, cb) => { for (const k of [].concat(ks)) delete store[k]; if (cb) cb(); return Promise.resolve() },
  }
  const noop = () => new Proxy(function () {}, { get: (t, k) => k === 'then' ? undefined : noop(), apply: () => undefined })
  const listeners = []
  const runtime = new Proxy({ id: 'shield-ext', getURL: (p) => 'chrome-extension://shield-ext/' + p, onMessage: { addListener: (fn) => listeners.push(fn) } }, { get: (t, k) => k in t ? t[k] : noop() })
  const chrome = new Proxy({}, { get: (t, k) => k === 'runtime' ? runtime : k === 'storage' ? { local, session: local, managed: { get: (k2, cb) => { if (cb) cb({}); return Promise.resolve({}) } }, onChanged: noop() } : noop() })
  const posts = []
  let failUpload = false
  let serverMode = 'accept'  // accept | reject200 | reject422
  const fetch = async (url, init) => {
    url = String(url)
    if (url.includes('/api/identity')) throw new TypeError('no desktop shield')
    if (url.endsWith('/v1/enroll')) return { ok: true, status: 200, json: async () => ({ device_id: 'dev1', tenant_slug: 'x' }) }
    if (url.endsWith('/v1/shield/policy')) return { status: 200, json: async () => ({ version: 1 }) }
    if (url.endsWith('/v1/shield/events')) {
      if (failUpload) throw new TypeError('offline')
      const b = JSON.parse(init.body); posts.push(b)
      if (serverMode === 'acc422' && b.accounts) return { status: 422, json: async () => ({ detail: 'bad' }) }
      if (serverMode === 'reject422' && b.receipts) return { status: 422, json: async () => ({ detail: 'bad' }) }
      if (b.receipts) {
        const rc = serverMode === 'reject200' ? { status: 'rejected', accepted: 0, reason: 'head_mismatch' } : { status: 'accepted', accepted: b.receipts.length }
        return { status: 200, json: async () => ({ receipts: rc }) }
      }
      return { status: 200, json: async () => ({}) }
    }
    return { ok: false, status: 404, json: async () => ({}) }
  }
  const ctx = vm.createContext({ chrome, fetch, crypto: webcrypto, TextEncoder, TextDecoder, URL, AbortSignal, setTimeout, clearTimeout, console, atob, btoa, Uint8Array, Promise, indexedDB: undefined, navigator: {}, self: {} })
  ctx.globalThis = ctx; ctx.self = ctx
  ctx.importScripts = (...fs2) => { for (const f of fs2) vm.runInContext(fs.readFileSync(path.join(dir, f), 'utf8'), ctx, { filename: f }) }
  vm.runInContext(fs.readFileSync(path.join(dir, 'background.js'), 'utf8'), ctx, { filename: 'background.js' })
  ctx.BrowserKey = {
    sign: async (b) => 'ed25519:' + Buffer.from(await subtle.sign({ name: 'Ed25519' }, kp.privateKey, b)).toString('base64'),
    publicKeyHex: async () => pub,
  }
  const listener = listeners[0]
  const send = (verdict, extra = {}) => new Promise((res) => {
    const row = { kind: 'browser.chat.request', app: 'chatgpt', chars: 42, flags: ['secret:aws_access_key', 'pii:email'], verdict, ...extra }
    listener({ type: 'agent.capture', row }, { id: 'shield-ext', tab: { url: 'https://chatgpt.com/c/1' } }, (r) => res(r))
  })
  const settle = () => ctx.__noteChainDone ? 0 : new Promise((r) => setTimeout(r, 50))
  const out = {}
  if (scenario === 'hooks' || scenario === 'consent_off' || scenario === 'throws') {
    if (scenario === 'throws') ctx.ShieldReceipts.record = async () => { throw new Error('boom') }
    const replies = []
    for (const v of ['blocked', 'redacted(1)', 'warned→sent', 'warned→cancelled', 'allowed']) replies.push(await send(v))
    await settle()
    out.replies = replies
    out.receipts = store.local_receipts || []
    out.queued = replies.filter((r) => r && r.queued).length
  } else if (scenario === 'withdraw') {
    await send('blocked'); await settle()
    store.receipts_acked = 0
    store.coriqo_browser_state = { sent: {}, inflight: { batch_id: 'a'.repeat(16), rows: [], receipts: [{ seq: 0 }], receipt_head: { seq: 0, hash: '0'.repeat(64) } }, receipts_acked: 0 }
    out.before = (store.local_receipts || []).length
    await new Promise((res) => listener({ type: 'agent.setConsent', granted: false }, { id: 'shield-ext', url: 'chrome-extension://shield-ext/welcome.html' }, () => res()))
    out.after = (store.local_receipts || []).length
    out.acked = store.receipts_acked
    out.state = store.coriqo_browser_state
  } else if (scenario === 'resume_share' || scenario === 'redeem') {
    for (const v of ['blocked', 'redacted(1)', 'warned→sent']) await send(v)
    await settle()
    store.account_rows = { claude: { row: { v: 1, app: 'claude', account_kind: 'work', plan_class: 'team', org_match: false, probe_id: 'claude', probe_verified: false }, at: 1 } }
    const page = { id: 'shield-ext', url: 'chrome-extension://shield-ext/popup.html' }
    const ask = (msg) => new Promise((res) => listener(msg, page, (r) => res(r)))
    if (scenario === 'resume_share') {
      store.coriqo_browser_device = { base: 'https://c.example', device_id: 'dev1' }
      store.coriqo_browser_share = { on: false }
      out.reply = await ask({ type: 'agent.browserSetShare', on: true })
    } else {
      out.reply = await ask({ type: 'agent.browserRedeem', base: 'https://c.example', token: 'tok', tenant: 'x', share: true })
    }
    out.rows = store.local_receipts || []
    out.accounts_left = store.account_rows
    out.acked = store.receipts_acked
  } else if (scenario.startsWith('acct')) {
    const row = (app, kind, plan) => ({ v: 1, app, account_kind: kind, plan_class: plan, org_match: false, probe_id: app, probe_verified: true })
    store.account_rows = { claude: { row: row('claude', 'work', 'team'), at: 1 }, chatgpt: { row: row('chatgpt', 'personal', 'free'), at: 1 },
      gemini: { row: { ...row('gemini', 'work', 'paid'), email: 'a@b.c' }, at: 1 } }
    store.coriqo_browser_device = { base: 'https://c.example', device_id: 'dev1' }
    store.coriqo_browser_share = { on: scenario !== 'acct_shareoff' }
    const rec = (i) => ctx.ShieldReceipts.record({ kind: 'block', app: 'chatgpt', rule_ids: ['aws_access_key'], tier: 'secret', chars: i })
    await rec(1)
    if (scenario === 'acct_422') serverMode = 'acc422'
    out.tick1 = await ctx.browserSyncTick({ force: true })
    if (scenario === 'acct_422') { await rec(2); out.tick2 = await ctx.browserSyncTick({ force: true }); serverMode = 'accept' }
    out.posts = posts
    out.stored = store.account_rows
    out.hold = store.coriqo_browser_state && store.coriqo_browser_state.accounts_hold_until
  } else if (scenario.startsWith('sync')) {
    const rec = (i) => ctx.ShieldReceipts.record({ kind: 'block', app: 'chatgpt', rule_ids: ['aws_access_key'], tier: 'secret', chars: i })
    const n = scenario === 'sync_many' ? 130 : 3
    if (scenario === 'sync_reject200') serverMode = 'reject200'
    if (scenario === 'sync_reject422') serverMode = 'reject422'
    for (let i = 0; i < n; i++) await rec(i)
    if (scenario !== 'sync_unlinked') store.coriqo_browser_device = { base: 'https://c.example', device_id: 'dev1' }
    out.tick1 = await ctx.browserSyncTick({ force: true })
    if (scenario === 'sync_fail') {
      failUpload = true
      store.local_receipts.push && 0
      await rec(9)
      out.tickFail = await ctx.browserSyncTick({ force: true })
      out.afterFail = { acked: store.receipts_acked, stored: store.local_receipts.length }
      failUpload = false
      out.tickRetry = await ctx.browserSyncTick({ force: true })
    }
    if (scenario === 'sync_many') out.tick2 = await ctx.browserSyncTick({ force: true })
    if (scenario === 'sync_reject200' || scenario === 'sync_reject422') {
      out.afterReject = { acked: store.receipts_acked, held: !!(store.coriqo_browser_state && store.coriqo_browser_state.receipts_hold_until), stored: store.local_receipts.length }
      serverMode = 'accept'
      out.tick2 = await ctx.browserSyncTick({ force: true })   // held: no receipts go up, counts still do
      out.afterHold = { acked: store.receipts_acked }
    }
    out.posts = posts
    out.stored = store.local_receipts || []
    out.acked = store.receipts_acked
  }
  fs.writeSync(1, JSON.stringify(out) + '\n')
  process.exit(0)
})().catch((e) => { console.error(e); process.exit(1) })
