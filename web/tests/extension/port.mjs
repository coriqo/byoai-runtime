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
