/**
 * Test stand-ins for the relay's MessageChannel: synchronous port pairs, and
 * the single "here is your port" message the relay posts to the page.
 */
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { REPO } from './env.mjs'

/** The consent version the shipped extension expects, read from consent.js so a bump there doesn't break the harnesses. */
export const CONSENT_VERSION = Number(
  /SHIELD_CONSENT_VERSION\s*=\s*(\d+)/.exec(readFileSync(path.join(REPO, 'src', 'byoai', 'browser_extension', 'consent.js'), 'utf8'))[1],
)

export function fakeChannel(sink) {
  // content.js sends network chat rows over the port as {t:'capture', row, text}; a
  // `sink` array collects those rows the way the old shield-agent-capture event did.
  const mk = () => ({ onmessage: null, peer: null, close() {}, postMessage(d) {
    if (sink && d?.t === 'capture') {
      sink.push(structuredClone(d.row))
      sink.texts?.push(d.text) // only for a harness that opts in by giving the sink a texts array
    }
    this.peer.onmessage?.({ data: structuredClone(d) })
  } })
  const port1 = mk()
  const port2 = mk()
  port1.peer = port2
  port2.peer = port1
  return { port1, port2 }
}

/** Deliver `port` to the page the way the relay does. Returns the event, for hiding checks. */
export function postPort(win, EventCtor, port, mark = 'shield-agent-port') {
  const ev = new EventCtor('message', { cancelable: true })
  Object.defineProperties(ev, { data: { value: mark }, source: { value: win }, ports: { value: [port] } })
  win.dispatchEvent(ev)
  return ev
}

/** Act as the relay for a page without one: open the channel, send `config`. Returns the relay's end. `sink` collects capture rows. */
export function connectPage(win, EventCtor, config, sink) {
  const ch = fakeChannel(sink)
  postPort(win, EventCtor, ch.port2)
  if (config) ch.port1.postMessage({ t: 'config', ...config })
  return ch.port1
}

/**
 * The service worker's side of content-script storage (storage-gate.js), for a harness whose fake
 * `chrome` has storage.local: 'cs.storage.get' / 'cs.storage.set' messages are answered through the
 * real allowlist, and `chrome.__localChanged(changes)` passes a local change on as the worker does.
 * Content scripts never read chrome.storage.local themselves (the worker closes it to them).
 */
const GATE = (() => {
  const m = { exports: {} }
  new Function('module', 'globalThis', readFileSync(path.join(REPO, 'src', 'byoai', 'browser_extension', 'storage-gate.js'), 'utf8'))(m, {})
  return m.exports
})()
export { GATE as STORAGE_GATE }

export function viaWorker(chrome) {
  const local = chrome.storage.local
  const asPromise = (fn, arg) => new Promise((resolve) => {
    const r = fn.call(local, arg, resolve)
    if (r && typeof r.then === 'function') r.then(resolve)
  })
  const worker = { get: (k) => asPromise(local.get, k), set: (o) => (local.set ? asPromise(local.set, o) : Promise.resolve()) }
  const send = chrome.runtime.sendMessage
  chrome.runtime.sendMessage = (msg, cb) => {
    // A read answers as soon as the fake storage does (synchronously for a callback fake), like the old direct read.
    if (msg && msg.type === 'cs.storage.get') {
      const keys = GATE.readKeys(msg)
      const r = local.get(keys, (got) => cb?.(GATE.answer(msg, got)))
      if (r && typeof r.then === 'function') r.then((got) => cb?.(GATE.answer(msg, got)))
      return undefined
    }
    if (msg && msg.type === 'cs.storage.set') {
      const p = GATE.handle(msg, worker)
      p.then((r) => cb?.(r))
      return p
    }
    return send(msg, cb)
  }
  const onMsg = []
  const had = chrome.runtime.onMessage?.addListener
  chrome.runtime.id ??= 'shield-test'
  chrome.runtime.onMessage = { addListener: (f) => { onMsg.push(f); had?.(f) } }
  chrome.__localChanged = (changes) => {
    const mine = GATE.filterChanges(changes)
    if (mine) for (const f of onMsg) f({ type: 'cs.storage.changed', changes: mine }, { id: chrome.runtime.id })
  }
  return chrome
}
