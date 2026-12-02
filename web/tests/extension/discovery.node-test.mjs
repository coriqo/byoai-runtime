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

function worker({ consent = true, policyMode, managedMode, granted = [ALL], scripting = true } = {}) {
  const calls = []
  const registered = []
  const local = {}
  if (consent) local.consent = { version: CONSENT_VERSION, at: 1 }
  if (policyMode) local.shield_policy = { mode: 'redact', discovery_mode: policyMode }
  const managed = managedMode ? { discovery_mode: managedMode } : {}
  const listeners = {}
  const ev = (name) => ({ addListener: (f) => { (listeners[name] ||= []).push(f) } })
  const pick = (src, k) => (typeof k === 'string' ? { [k]: src[k] }
    : Object.fromEntries((Array.isArray(k) ? k : Object.keys(src)).map((x) => [x, src[x]])))
  const chrome = {
    runtime: { id: 'x', getURL: (p = '') => `chrome-extension://x/${p}`, onInstalled: ev('inst'), onStartup: ev('start'), onMessage: ev('msg'),
      onMessageExternal: ev('ext'), getManifest: () => manifest },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    tabs: { create() {} },
    alarms: { onAlarm: ev('alarm'), clear() {}, create() {} },
    storage: {
      local: {
        get: async (k) => pick(local, k),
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
  const ctx = {
    chrome, console, setTimeout, clearTimeout, crypto: { randomUUID: () => 'u', subtle: globalThis.crypto.subtle }, atob, btoa,
    TextEncoder, TextDecoder, URL, fetch: async () => ({ ok: false }),
    importScripts: (...fs) => { for (const f of fs) vm.runInContext(read(f), ctx) },
  }
  ctx.globalThis = ctx
  vm.createContext(ctx)
  vm.runInContext(read('background.js') + '\n;globalThis.__syncDiscovery = () => syncDiscovery(); globalThis.__discovered = () => discoveredChain', ctx)
  const send = async (msg, sender) => {
    for (const f of listeners.msg) f(msg, sender, () => {})
    await ctx.__discovered()
  }
  const ask = (msg, sender) => new Promise((resolve) => { for (const f of listeners.msg) f(msg, sender, resolve) })
  return { ctx, calls, local, registered, managed, send, ask, granted }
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
