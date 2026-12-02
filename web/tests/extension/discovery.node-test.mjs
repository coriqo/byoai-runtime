// Runs with node's own runner, no web dependencies installed:
//   node --test web/tests/extension/discovery.node-test.mjs
// (The name keeps vitest's *.test.mjs glob from picking it up.)
// Broad mode (W2-B) in the service worker, with a stubbed chrome: when the
// scripts are registered, and what an agent.aiDiscovered message may write.
// Live behaviour in a real browser is not covered.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { fileURLToPath } from 'node:url'

const EXT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'src', 'byoai', 'browser_extension')
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')
const manifest = JSON.parse(read('manifest.json'))
const CONSENT_VERSION = Number(/SHIELD_CONSENT_VERSION\s*=\s*(\d+)/.exec(read('consent.js'))[1])
const ALL = '<all_urls>'
const plain = (x) => JSON.parse(JSON.stringify(x))

function worker({ consent = true, policyMode, managedMode, granted = [ALL], scripting = true, pinned, fetchImpl, tabs = {} } = {}) {
  const calls = []
  const badge = [] // every chrome.action call, as [method, details]
  const registered = []
  const local = {}
  if (consent) local.consent = { version: CONSENT_VERSION, at: 1 }
  if (policyMode) local.shield_policy = { mode: 'redact', discovery_mode: policyMode }
  if (pinned) local.pinned_shield = pinned
  const managed = managedMode ? { discovery_mode: managedMode } : {}
  const listeners = {}
  const ev = (name) => ({ addListener: (f) => { (listeners[name] ||= []).push(f) } })
  const pick = (src, k) => (typeof k === 'string' ? { [k]: src[k] }
    : Object.fromEntries((Array.isArray(k) ? k : Object.keys(src)).map((x) => [x, src[x]])))
  const chrome = {
    runtime: { id: 'x', getURL: (p = '') => `chrome-extension://x/${p}`, onInstalled: ev('inst'), onStartup: ev('start'), onMessage: ev('msg'),
      onMessageExternal: ev('ext'), getManifest: () => manifest },
    action: {
      setBadgeText: (d) => { badge.push(['text', d]) },
      setBadgeBackgroundColor: (d) => { badge.push(['color', d]) },
      setTitle: (d) => { badge.push(['title', d]) },
    },
    tabs: { create() {}, get: async (id) => { if (!tabs[id]) throw new Error('no tab'); return { id, url: tabs[id] } },
      onActivated: ev('activated'), onUpdated: ev('updated'), onRemoved: ev('tabRemoved') },
    alarms: { onAlarm: ev('alarm'), clear() {}, create() {} },
    storage: {
      local: {
        get: async (k, cb) => { const v = pick(local, k); cb?.(v); return v },
        set: async (o) => { Object.assign(local, o) },
        remove: async (ks) => { for (const k of [].concat(ks)) delete local[k] },
      },
      managed: { get: async (k) => pick(managed, k ?? Object.keys(managed)) },
      session: undefined,
      onChanged: ev('changed'),
    },
    permissions: {
      // As Chrome does: "<all_urls>" makes contains() true for every site.
      contains: async ({ origins }) => origins.every((o) => granted.includes(o) || granted.includes('<all_urls>')),
      getAll: async () => ({ origins: [...granted] }),
      remove: async ({ origins }) => { for (const o of origins) { const i = granted.indexOf(o); if (i >= 0) granted.splice(i, 1) } return true },
      onAdded: ev('added'), onRemoved: ev('removed'),
    },
  }
  if (scripting) {
    chrome.scripting = {
      getRegisteredContentScripts: async () => registered.map((r) => ({ ...r })),
      registerContentScripts: async (defs) => { calls.push(['register', defs.map((d) => d.id)]); registered.push(...defs) },
      updateContentScripts: async (defs) => { calls.push(['update', defs.map((d) => d.id)]) },
      unregisterContentScripts: async ({ ids }) => {
        calls.push(['unregister', ids])
        for (const id of ids) registered.splice(registered.findIndex((r) => r.id === id), 1)
      },
    }
  }
  let uuids = 0
  // Timers are recorded, never run: a queued row must not start a real send in the test process.
  const timers = []
  const ctx = {
    chrome, console, setTimeout: (f, ms) => { timers.push(ms); return timers.length }, clearTimeout: () => {},
    crypto: { randomUUID: () => `u-${++uuids}`, subtle: globalThis.crypto.subtle, getRandomValues: (a) => globalThis.crypto.getRandomValues(a) }, atob, btoa,
    TextEncoder, TextDecoder, URL, fetch: fetchImpl || (async () => ({ ok: false })),
    importScripts: (...fs) => { for (const f of fs) vm.runInContext(read(f), ctx) },
  }
  ctx.globalThis = ctx
  vm.createContext(ctx)
  vm.runInContext(read('background.js') + '\n;globalThis.__syncDiscovery = () => syncDiscovery(); globalThis.__discovered = () => discoveredChain' +
    '; globalThis.__queue = () => queue; globalThis.__refused = (w) => setRefused(w); globalThis.__working = () => setWorking()' +
    '; globalThis.__offline = () => setOffline(); globalThis.__sent = (b, r) => noteDiscoveredSent(b, r === undefined ? { discovered_kept: b.filter((x) => x.kind === \'browser.ai.discovered\').map((x) => x.row_id) } : r); globalThis.__trim = () => trimQueue()' +
    '; globalThis.__flush = () => flush()' +
    '; globalThis.__policy = async (e) => { await restore(); return refreshPolicy(e, { verified: true }) }', ctx)
  const send = async (msg, sender) => {
    for (const f of listeners.msg) f(msg, sender, () => {})
    await ctx.__discovered()
  }
  const ask = (msg, sender) => new Promise((resolve) => { for (const f of listeners.msg) f(msg, sender, resolve) })
  const fire = async (name, ...args) => { for (const f of listeners[name] || []) await f(...args); await new Promise((r) => setTimeout(r, 5)) }
  return { ctx, calls, local, registered, managed, send, ask, granted, badge, fire }
}
const tabSender = (url, extra = {}) => ({ id: 'x', tab: { id: 1, url }, frameId: 0, url, ...extra })
const msg = (signal = 'request_shape', model = null) => ({ type: 'agent.aiDiscovered', shape: signal === 'stream_shape' ? 'sse_delta' : 'chat_messages', model, signal })

test('registers only with broad mode, consent and the <all_urls> permission', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.ctx.__syncDiscovery()
  assert.deepEqual(plain(w.calls), [['register', ['shield-discover-main', 'shield-discover-iso']]])
  assert.deepEqual(plain(w.local.discovery_status), { ...plain(w.local.discovery_status), mode: 'broad', on: true, needs_permission: false, error: null })
  const main = w.registered.find((r) => r.id === 'shield-discover-main')
  assert.deepEqual(plain(main.matches), [ALL])
  assert.equal(main.world, 'MAIN')
  assert.equal(main.runAt, 'document_start')
  // every built-in chat site, and the curated optional ones, are left to the full scripts
  for (const m of manifest.content_scripts[0].matches) assert.ok(main.excludeMatches.includes(m), m)
  assert.ok(main.excludeMatches.includes('https://chat.mistral.ai/*'))
  // a second sync changes nothing
  await w.ctx.__syncDiscovery()
  assert.equal(w.calls.length, 1)
})

for (const [name, opts, needsPermission] of [
  ['the policy default (proxy)', {}, false],
  ['policy off', { policyMode: 'off' }, false],
  ['a managed off over a broad policy', { policyMode: 'broad', managedMode: 'off' }, false],
  ['no consent', { policyMode: 'broad', consent: false }, false],
  ['no permission', { policyMode: 'broad', granted: [] }, true],
]) {
  test(`does not register with ${name}`, async () => {
    const w = worker(opts)
    await w.ctx.__syncDiscovery()
    assert.equal(w.registered.length, 0)
    assert.equal(w.local.discovery_status.on, false)
    assert.equal(w.local.discovery_status.needs_permission, needsPermission)
  })
}

test('a managed broad turns it on with no policy; losing the permission unregisters and forgets', async () => {
  const w = worker({ managedMode: 'broad' })
  await w.ctx.__syncDiscovery()
  assert.equal(w.registered.length, 2)
  await w.send(msg(), tabSender('https://genspark.ai/chat'))
  assert.ok(w.local.ai_discovered['genspark.ai'])
  w.granted.length = 0
  await w.ctx.__syncDiscovery()
  assert.equal(w.registered.length, 0)
  assert.deepEqual(plain(w.calls.at(-1)), ['unregister', ['shield-discover-main', 'shield-discover-iso']])
  // still broad, only the permission is missing: the sites stay listed
  assert.ok(w.local.ai_discovered)
  w.managed.discovery_mode = 'off'
  await w.ctx.__syncDiscovery()
  assert.equal(w.local.ai_discovered, undefined)
})

test('no scripting API is reported, not silent', async () => {
  const w = worker({ policyMode: 'broad', scripting: false })
  await w.ctx.__syncDiscovery()
  assert.match(w.local.discovery_status.error, /scripting/)
})

test('aiDiscovered: the host comes from the tab, never the message', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.send({ ...msg('request_shape', 'gpt-4o'), host: 'evil.example', domain: 'evil.example', text: 'hello' },
    tabSender('https://www.GenSpark.ai/agents/x?q=secret'))
  const map = plain(w.local.ai_discovered)
  assert.deepEqual(Object.keys(map), ['www.genspark.ai'])
  const row = map['www.genspark.ai']
  assert.deepEqual(Object.keys(row).sort(), ['confidence', 'domain', 'first_seen', 'last_seen', 'model', 'signal'])
  assert.equal(row.confidence, 0.9)
  assert.equal(row.model, 'gpt-4o')
  assert.ok(!JSON.stringify(map).includes('secret') && !JSON.stringify(map).includes('hello'))
})

test('aiDiscovered: ignored from non-tab senders, other extensions, sub-frames and non-web tabs', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.send(msg(), { id: 'x', url: 'chrome-extension://x/options.html' })
  await w.send(msg(), tabSender('https://a.example/', { id: 'other' }))
  await w.send(msg(), tabSender('https://a.example/', { frameId: 3 }))
  await w.send(msg(), tabSender('chrome-extension://x/options.html'))
  await w.send(msg(), tabSender('file:///tmp/x.html'))
  await w.send({ ...msg(), signal: 'dom' }, tabSender('https://a.example/'))
  await w.send({ ...msg(), model: 'not a model id' }, tabSender('https://a.example/'))
  assert.equal(w.local.ai_discovered, undefined)
})

test('aiDiscovered: ignored when broad mode or consent is off, and on built-in hosts', async () => {
  for (const opts of [{ policyMode: 'proxy' }, { policyMode: 'broad', consent: false }, { policyMode: 'broad', managedMode: 'off' }]) {
    const w = worker(opts)
    await w.send(msg(), tabSender('https://genspark.ai/'))
    assert.equal(w.local.ai_discovered, undefined, JSON.stringify(opts))
  }
  const w = worker({ policyMode: 'broad' })
  for (const u of ['https://claude.ai/new', 'https://chatgpt.com/', 'https://m365.cloud.microsoft/chat', 'https://chat.mistral.ai/']) {
    await w.send(msg(), tabSender(u))
  }
  assert.equal(w.local.ai_discovered, undefined)
})

test('aiDiscovered: merges signals and caps at 200 hosts', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.send(msg('stream_shape'), tabSender('https://genspark.ai/'))
  await w.send(msg('request_shape'), tabSender('https://genspark.ai/other'))
  const g = w.local.ai_discovered['genspark.ai']
  assert.deepEqual(plain(g.signal), ['stream_shape', 'request_shape'])
  assert.equal(g.confidence, 0.95)
  for (let i = 0; i < 205; i++) await w.send(msg(), tabSender(`https://h${i}.example/`))
  const hosts = Object.keys(w.local.ai_discovered)
  assert.equal(hosts.length, 200)
  assert.ok(!hosts.includes('genspark.ai')) // seen longest ago
  assert.ok(hosts.includes('h204.example'))
})

test('turning capture off removes the list and unregisters', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.ctx.__syncDiscovery()
  await w.send(msg(), tabSender('https://genspark.ai/'))
  assert.ok(w.local.ai_discovered['genspark.ai'])
  const reply = await w.ask({ type: 'agent.setConsent', granted: false }, { id: 'x', url: 'chrome-extension://x/options.html' })
  assert.deepEqual(plain(reply), { ok: true })
  await w.ctx.__syncDiscovery()
  assert.equal(w.local.ai_discovered, undefined)
  assert.equal(w.registered.length, 0)
})

test('discoveryStatus answers only extension pages, with the cleaned list', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.send(msg('request_shape', 'gpt-4o'), tabSender('https://genspark.ai/'))
  assert.deepEqual(plain(await w.ask({ type: 'agent.discoveryStatus' }, tabSender('https://genspark.ai/'))), { error: 'not allowed' })
  const r = await w.ask({ type: 'agent.discoveryStatus' }, { id: 'x', url: 'chrome-extension://x/options.html' })
  assert.equal(r.status.on, true)
  assert.deepEqual(Object.keys(r.discovered), ['genspark.ai'])
})

test('a sighting whose document is not the tab\'s current site is dropped (navigated away)', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.send(msg(), { id: 'x', tab: { id: 1, url: 'https://bank.example/' }, frameId: 0, url: 'https://evil.example/' })
  assert.equal(w.local.ai_discovered, undefined)
  await w.send(msg(), { id: 'x', tab: { id: 1, url: 'https://genspark.ai/b' }, frameId: 0, url: 'https://genspark.ai/a' })
  assert.ok(w.local.ai_discovered['genspark.ai'])
})

test('turning capture off keeps the all-sites permission (unused) and says so for Settings', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.ctx.__syncDiscovery()
  await w.ask({ type: 'agent.setConsent', granted: false }, { id: 'x', url: 'chrome-extension://x/options.html' })
  await w.ctx.__syncDiscovery()
  assert.ok(w.granted.includes('<all_urls>'))
  assert.equal(w.registered.length, 0)
  assert.equal(w.local.discovery_status.holds_permission, true)
})

// ------------------------------------------------ reporting to a paired Shield, the toolbar dot, the admin notice

const discoveredRows = (w) => plain(w.ctx.__queue()).filter((r) => r.kind === 'browser.ai.discovered')

test('with a paired Shield, a sighting queues one contract row per host; one waiting is not queued twice', async () => {
  const w = worker({ policyMode: 'broad', pinned: 'AAAA' })
  await w.ctx.__syncDiscovery()
  await w.send(msg('request_shape', 'gpt-4o'), tabSender('https://www.genspark.ai/agents?q=secret'))
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/other'))
  const rows = discoveredRows(w)
  assert.equal(rows.length, 1)
  const { sent_at: sentAt, row_id: rowId, spotted_day: spottedDay, ...row } = rows[0]
  assert.ok(sentAt && rowId)
  assert.match(spottedDay, /^\d{4}-\d{2}-\d{2}$/) // local only: flush strips it
  assert.deepEqual(row, { kind: 'browser.ai.discovered', v: 1, domain: 'www.genspark.ai', signal: ['request_shape'], confidence: 0.9,
    first_seen: row.first_seen, model: 'gpt-4o' })
  assert.ok(!JSON.stringify(rows).includes('secret') && !JSON.stringify(rows).includes('last_seen'))
  assert.equal(w.local.ai_discovered_reported, undefined) // not reported until Shield accepts it
  // another host the same day gets its own row
  await w.send(msg(), tabSender('https://chat.other-ai.com/'))
  assert.equal(discoveredRows(w).length, 2)
})

test('a host is reported for the day only after Shield accepted its row; a lost row is queued again', async () => {
  const w = worker({ policyMode: 'broad', pinned: 'AAAA' })
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  // lost before delivery (dropped, or the send failed for good): the next sighting queues it again
  w.ctx.__queue().length = 0
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  assert.equal(discoveredRows(w).length, 1)
  // accepted by Shield: no more rows for that host today
  await w.ctx.__sent(plain(w.ctx.__queue()))
  assert.deepEqual(Object.keys(w.local.ai_discovered_reported), ['www.genspark.ai'])
  w.ctx.__queue().length = 0
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  assert.equal(discoveredRows(w).length, 0)
})

test('flush marks the hosts only after a successful POST', () => {
  const src = read('background.js')
  const flush = src.slice(src.indexOf('async function flush()'), src.indexOf('\n}\n', src.indexOf('async function flush()')))
  assert.ok(flush.indexOf("if (!res.ok) throw") < flush.indexOf('noteDiscoveredSent(batch'))
  assert.ok(!/DISC\.REPORTED_KEY\]: DISC\.markReported/.test(src.slice(src.indexOf('async function reportDiscovered'), src.indexOf('async function noteDiscoveredSent'))))
})

test('on queue overflow a spotted-site row goes first (audit rows outrank it), and the next sighting queues it again', async () => {
  const w = worker({ policyMode: 'broad', pinned: 'AAAA' })
  const q = w.ctx.__queue()
  q.push({ kind: 'browser.health.paused', app: 'claude', minutes: 60 })
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  for (let i = 0; i < 49; i++) q.push({ kind: 'browser.chat.request', app: 'claude', chars: i })
  w.ctx.__trim()
  assert.equal(q.length, 50)
  assert.equal(discoveredRows(w).length, 0)
  assert.equal(q.filter((r) => r.kind === 'browser.chat.request').length, 49)
  assert.equal(q[0].kind, 'browser.health.paused')
  // not reported (Shield never accepted it), so the host's next sighting queues it again
  assert.equal(w.local.ai_discovered_reported, undefined)
  q.splice(1, 10) // the queue drained a little
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  assert.equal(discoveredRows(w).length, 1)
})

test('no paired Shield, broad mode off or capture off: nothing is queued', async () => {
  for (const opts of [{ policyMode: 'broad' }, { policyMode: 'proxy', pinned: 'AAAA' }, { policyMode: 'broad', pinned: 'AAAA', consent: false }]) {
    const w = worker(opts)
    await w.send(msg(), tabSender('https://www.genspark.ai/'))
    assert.deepEqual(discoveredRows(w), [], JSON.stringify(opts))
  }
})

test('turning capture off forgets which hosts were reported', async () => {
  const w = worker({ policyMode: 'broad', pinned: 'AAAA' })
  await w.ctx.__syncDiscovery()
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  await w.ctx.__sent(plain(w.ctx.__queue()))
  assert.ok(w.local.ai_discovered_reported)
  await w.ask({ type: 'agent.setConsent', granted: false }, { id: 'x', url: 'chrome-extension://x/options.html' })
  assert.equal(w.local.ai_discovered_reported, undefined)
})

const tabBadge = (w, tabId) => w.badge.filter(([, d]) => d.tabId === tabId)

test('a sighting puts an amber dot on that tab only', async () => {
  const w = worker({ policyMode: 'broad' })
  await w.ctx.__syncDiscovery()
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  const mine = plain(tabBadge(w, 1))
  assert.deepEqual(mine.find(([k]) => k === 'text'), ['text', { tabId: 1, text: ' ' }])
  assert.deepEqual(mine.find(([k]) => k === 'color'), ['color', { tabId: 1, color: '#d97706' }])
  assert.ok(mine.find(([k]) => k === 'title')[1].title.includes('www.genspark.ai'))
})

test('switching to or loading a spotted site shows the dot; other sites get none', async () => {
  const w = worker({ policyMode: 'broad', tabs: { 7: 'https://www.genspark.ai/x', 8: 'https://news.example.com/' } })
  await w.ctx.__syncDiscovery()
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  w.badge.length = 0
  await w.fire('activated', { tabId: 7 })
  await w.fire('activated', { tabId: 8 })
  await w.fire('updated', 9, { status: 'complete' }, { id: 9, url: 'https://www.genspark.ai/y' })
  assert.deepEqual(plain(tabBadge(w, 7).find(([k]) => k === 'text')), ['text', { tabId: 7, text: ' ' }])
  assert.deepEqual(tabBadge(w, 8), [])
  assert.ok(tabBadge(w, 9).length)
})

test('the record warning wins over the dot, and the dot comes back after it clears', async () => {
  const w = worker({ policyMode: 'broad', tabs: { 1: 'https://www.genspark.ai/' } })
  await w.ctx.__syncDiscovery()
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  w.badge.length = 0
  w.ctx.__refused('shorter')
  assert.deepEqual(plain(tabBadge(w, 1).find(([k]) => k === 'text')), ['text', { tabId: 1, text: '!' }])
  w.badge.length = 0
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  assert.deepEqual(tabBadge(w, 1), []) // no dot while the warning shows
  w.ctx.__working()
  await new Promise((r) => setTimeout(r, 5))
  assert.deepEqual(plain(tabBadge(w, 1).find(([k]) => k === 'text')), ['text', { tabId: 1, text: ' ' }])
})

test('the policy nudge is stored cleaned; an invalid one is dropped', async () => {
  const nudge = { target_app: 'claude', url: 'https://claude.ai/new', message: 'Use the approved assistant.' }
  for (const [given, want] of [[nudge, nudge], [{ ...nudge, url: 'http://claude.ai' }, null], [undefined, null]]) {
    const w = worker({ fetchImpl: async () => ({ ok: true, json: async () => ({ mode: 'redact', nudge: given }) }) })
    await w.ctx.__policy('http://127.0.0.1:17831/api/browser')
    assert.deepEqual(plain(w.local.shield_policy.nudge), want)
  }
})

for (const [name, warn] of [['offline "-"', (w) => w.ctx.__offline()], ['record "!"', (w) => w.ctx.__refused('mismatch')]]) {
  test(`the ${name} badge wins over the dot on every tab; the dot returns only when calm`, async () => {
    const w = worker({ policyMode: 'broad', tabs: { 1: 'https://www.genspark.ai/', 7: 'https://www.genspark.ai/x' } })
    await w.ctx.__syncDiscovery()
    await w.send(msg(), tabSender('https://www.genspark.ai/'))
    w.badge.length = 0
    warn(w)
    const text = plain(w.badge.find(([k, d]) => k === 'text' && d.tabId == null))[1].text
    assert.ok(text === '-' || text === '!')
    assert.deepEqual(plain(tabBadge(w, 1).find(([k]) => k === 'text')), ['text', { tabId: 1, text }])
    await new Promise((r) => setTimeout(r, 5))
    w.badge.length = 0
    // no dot while it shows: not on a new sighting, not on switching to another spotted tab
    await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
    await w.fire('activated', { tabId: 7 })
    assert.ok(!w.badge.some(([k, d]) => k === 'text' && d.text === ' '))
    // a second warning in a row keeps it so
    w.ctx.__offline()
    await new Promise((r) => setTimeout(r, 5))
    assert.ok(!w.badge.some(([k, d]) => k === 'text' && d.text === ' '))
    w.badge.length = 0
    w.ctx.__working()
    await new Promise((r) => setTimeout(r, 5))
    assert.deepEqual(plain(tabBadge(w, 1).find(([k]) => k === 'text')), ['text', { tabId: 1, text: ' ' }])
  })
}

// A paired Shield that proves its key, and a POST to /api/browser the test answers when it chooses.
async function shieldStub() {
  const { publicKey, privateKey } = await globalThis.crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  const pub = Buffer.from(await globalThis.crypto.subtle.exportKey('raw', publicKey)).toString('base64')
  const posts = []
  const fetchImpl = async (url, init) => {
    const u = new URL(url)
    if (u.pathname === '/api/identity') {
      const sig = await globalThis.crypto.subtle.sign({ name: 'Ed25519' }, privateKey, new TextEncoder().encode('byoai-shield-identity:' + u.searchParams.get('nonce')))
      return { ok: true, status: 200, json: async () => ({ public_key: pub, sig: 'ed25519:' + Buffer.from(sig).toString('base64'), device_id: 'd' }) }
    }
    if (u.pathname === '/api/browser' && init?.method === 'POST') {
      let answer
      const p = new Promise((r) => { answer = r })
      posts.push({ rows: JSON.parse(init.body).rows, answer })
      return p
    }
    return { ok: false, status: 404, json: async () => ({}) }
  }
  return { pub, posts, fetchImpl }
}
const until = async (f) => { for (let i = 0; i < 200 && !f(); i++) await new Promise((r) => setTimeout(r, 2)) }

test('a row in a batch being sent is not queued again; accepted, the host is done for the day', async () => {
  const sh = await shieldStub()
  const w = worker({ policyMode: 'broad', pinned: sh.pub, fetchImpl: sh.fetchImpl })
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  const sending = w.ctx.__flush()
  await until(() => sh.posts.length)
  assert.equal(sh.posts[0].rows.filter((r) => r.kind === 'browser.ai.discovered').length, 1)
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  assert.equal(discoveredRows(w).length, 0) // the slow POST still holds it
  sh.posts[0].answer({ ok: true, status: 200, json: async () => ({ accepted: 1, sealed_total: 1, discovered_kept: sh.posts[0].rows.filter((r) => r.kind === 'browser.ai.discovered').map((r) => r.row_id) }) })
  await sending
  await w.ctx.__discovered()
  assert.deepEqual(Object.keys(w.local.ai_discovered_reported), ['www.genspark.ai'])
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  assert.equal(discoveredRows(w).length, 0)
})

test('a failed send puts the row back once; it is not reported, and not queued twice', async () => {
  const sh = await shieldStub()
  const w = worker({ policyMode: 'broad', pinned: sh.pub, fetchImpl: sh.fetchImpl })
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  const sending = w.ctx.__flush()
  await until(() => sh.posts.length)
  sh.posts[0].answer({ ok: false, status: 500, json: async () => ({}) })
  await sending
  assert.equal(discoveredRows(w).length, 1)
  assert.equal(w.local.ai_discovered_reported, undefined)
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  assert.equal(discoveredRows(w).length, 1)
})

test('a failed send that overflows the queue drops through trimQueue (spotted-site row first, pause row kept)', async () => {
  const sh = await shieldStub()
  const w = worker({ policyMode: 'broad', pinned: sh.pub, fetchImpl: sh.fetchImpl })
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  const q = w.ctx.__queue()
  q.push({ kind: 'browser.health.paused', app: 'claude', minutes: 60 })
  for (let i = 0; i < 48; i++) q.push({ kind: 'browser.chat.request', app: 'claude', chars: i })
  const sending = w.ctx.__flush()
  await until(() => sh.posts.length)
  // more rows arrive while the batch is out, then the send fails
  for (let i = 0; i < 10; i++) w.ctx.__queue().push({ kind: 'browser.chat.request', app: 'claude', chars: 100 + i })
  sh.posts[0].answer({ ok: false, status: 500, json: async () => ({}) })
  await sending
  const after = w.ctx.__queue()
  assert.equal(after.length, 50)
  assert.equal(discoveredRows(w).length, 0)
  assert.equal(after.filter((r) => r.kind === 'browser.health.paused').length, 1)
  assert.equal(after.filter((r) => r.kind === 'browser.chat.request').length, 49) // the oldest chat row went second
})

test('once Shield returned 2xx, a step after it that throws never puts the batch back', async () => {
  const sh = await shieldStub()
  const w = worker({ policyMode: 'broad', pinned: sh.pub, fetchImpl: sh.fetchImpl })
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  w.ctx.__queue().push({ kind: 'browser.chat.request', app: 'claude', chars: 3 })
  w.ctx.noteWitness = () => { throw new Error('witness store broke') }
  const sending = w.ctx.__flush()
  await until(() => sh.posts.length)
  sh.posts[0].answer({ ok: true, status: 200, json: async () => { throw new Error('bad json') } })
  await sending
  await w.ctx.__discovered()
  assert.equal(w.ctx.__queue().length, 0)
  assert.equal(sh.posts.length, 1)
  // an unreadable reply confirms nothing: not reported, and Shield gets no spotted-site rows for a day
  assert.equal(w.local.ai_discovered_reported, undefined)
  assert.ok(w.local.ai_discovered_shield_off.until > Date.now())
})

test('Shield says it skipped the rows (its policy is not broad): not reported, none sent to it for a day', async () => {
  const sh = await shieldStub()
  const w = worker({ policyMode: 'broad', pinned: sh.pub, fetchImpl: sh.fetchImpl })
  await w.ctx.__syncDiscovery()
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  const sending = w.ctx.__flush()
  await until(() => sh.posts.length)
  sh.posts[0].answer({ ok: true, status: 200, json: async () => ({ accepted: 0, sealed_total: 0, skipped: { 'browser.ai.discovered': 1 } }) })
  await sending
  await w.ctx.__discovered()
  assert.equal(w.local.ai_discovered_reported, undefined)
  assert.ok(w.local.ai_discovered_shield_off.until > Date.now())
  // no resend loop: later sightings, of this host or another, queue nothing for Shield today
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  await w.send(msg(), tabSender('https://chat.other-ai.com/'))
  assert.equal(discoveredRows(w).length, 0)
  // and nothing claims they were reported
  const D = w.ctx.SHIELD_DISCOVERY
  assert.equal(D.reportRoute(w.local), null)
  assert.equal(D.reportRoute(w.local, undefined, Date.now() + 25 * 3600 * 1000), 'shield') // asked again the next day
})

test('only hosts Shield names in discovered_kept are reported; an older Shield (no list) pauses them for a day', async () => {
  const two = async () => {
    const w = worker({ policyMode: 'broad', pinned: 'AAAA' })
    await w.ctx.__syncDiscovery()
    await w.send(msg(), tabSender('https://www.genspark.ai/'))
    await w.send(msg(), tabSender('https://chat.other-ai.com/'))
    return w
  }
  // partly kept (the other row was dropped, past a cap or by cleaning): only the named host is reported
  let w = await two()
  const q1 = plain(w.ctx.__queue())
  await w.ctx.__sent(q1, { accepted: 1, sealed_total: 1, discovered_kept: [q1.find((r) => r.domain === 'www.genspark.ai').row_id, 'not-in-this-batch'] })
  assert.deepEqual(Object.keys(w.local.ai_discovered_reported), ['www.genspark.ai'])
  assert.equal(w.local.ai_discovered_shield_off, undefined)
  w.ctx.__queue().length = 0
  await w.send(msg('stream_shape'), tabSender('https://chat.other-ai.com/'))
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  assert.deepEqual(discoveredRows(w).map((r) => r.domain), ['chat.other-ai.com'])
  // an older Shield: a 2xx without discovered_kept confirms nothing
  w = await two()
  await w.ctx.__sent(plain(w.ctx.__queue()), { accepted: 2, sealed_total: 9 })
  assert.equal(w.local.ai_discovered_reported, undefined)
  assert.ok(w.local.ai_discovered_shield_off.until > Date.now())
  assert.equal(w.ctx.SHIELD_DISCOVERY.reportRoute(w.local), null)
  w.ctx.__queue().length = 0
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  assert.equal(discoveredRows(w).length, 0)
})

test('the day marked is the day the row was spotted: delivered after midnight, today\'s sighting is still sent', async () => {
  const sh = await shieldStub()
  const w = worker({ policyMode: 'broad', pinned: sh.pub, fetchImpl: sh.fetchImpl })
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  const [row] = discoveredRows(w)
  w.ctx.__queue()[0].spotted_day = '2000-01-01' // spotted "yesterday", still waiting at midnight
  const sending = w.ctx.__flush()
  await until(() => sh.posts.length)
  assert.ok(!('spotted_day' in sh.posts[0].rows[0])) // never sent: Shield would refuse the row
  sh.posts[0].answer({ ok: true, status: 200, json: async () => ({ accepted: 1, sealed_total: 1, discovered_kept: [row.row_id] }) })
  await sending
  await w.ctx.__discovered()
  assert.deepEqual(plain(w.local.ai_discovered_reported), { 'www.genspark.ai': '2000-01-01' })
  await w.send(msg('stream_shape'), tabSender('https://www.genspark.ai/'))
  assert.equal(discoveredRows(w).length, 1)
  assert.equal(discoveredRows(w)[0].spotted_day, w.ctx.SHIELD_DISCOVERY.localDay(Date.now()))
})

test('a row named by domain but not by row_id is not confirmed', async () => {
  const w = worker({ policyMode: 'broad', pinned: 'AAAA' })
  await w.send(msg(), tabSender('https://www.genspark.ai/'))
  await w.ctx.__sent(plain(w.ctx.__queue()), { accepted: 1, sealed_total: 1, discovered_kept: ['www.genspark.ai'] })
  assert.equal(w.local.ai_discovered_reported, undefined)
})
