/**
 * Content scripts and chrome.storage.local (service worker side).
 *
 * chrome.storage.local holds the Coriqo sign-in (`coriqo_session`, with its refresh token). The worker
 * sets its access level to TRUSTED_CONTEXTS, so content scripts, which run inside AI sites, cannot read
 * it at all. What they do need they ask the worker for ('cs.storage.get' / 'cs.storage.set'), and the
 * worker answers with only the keys on that script's allowlist below. Changes to those keys reach them
 * as 'cs.storage.changed' messages, filtered the same way. A token key is on no list.
 */
;(function (root) {
  // Per content script ("scope"): the keys it may read.
  const READ = {
    relay: ['consent', 'shield_policy', 'paused_apps', 'coriqo_link', 'account_rows', 'nudge_dismissed'],
    reader: ['shield_policy'],
    discover: ['consent', 'discovery_status', 'ai_discovered', 'shield_policy', 'discovered_nudge_dismissed'],
  }
  // Per scope: the keys it may write (a dismissed notice, { app or host: 'YYYY-MM-DD' }).
  const WRITE = {
    relay: ['nudge_dismissed'],
    discover: ['discovered_nudge_dismissed'],
  }
  // Never handed out or written, whatever a list says.
  const SECRET = /session|token|secret|pair|key/i
  const READABLE = [...new Set(Object.values(READ).flat())]

  // The link record is only "is this computer linked": a content script gets true, never its fields.
  const shape = (k, v) => (k === 'coriqo_link' ? (v ? true : null) : v)

  const allowedRead = (scope) => (Object.prototype.hasOwnProperty.call(READ, scope) ? READ[scope] : [])
  const allowedWrite = (scope) => (Object.prototype.hasOwnProperty.call(WRITE, scope) ? WRITE[scope] : [])

  const isDayMap = (v) => !!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length <= 500
    && Object.entries(v).every(([k, d]) => typeof k === 'string' && k.length <= 253 && typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d))

  // The keys a 'cs.storage.get' may read, and its answer from what storage returned for them.
  function readKeys(msg) {
    const allow = allowedRead(msg?.scope)
    return (Array.isArray(msg?.keys) ? msg.keys : allow).filter((k) => allow.includes(k) && !SECRET.test(k))
  }
  function answer(msg, got) {
    const values = {}
    for (const k of readKeys(msg)) if (got && k in got) values[k] = shape(k, got[k])
    return { values }
  }

  // msg: { type: 'cs.storage.get', scope, keys } or { type: 'cs.storage.set', scope, values }.
  // local: an object with get/set like chrome.storage.local. Resolves to the reply.
  async function handle(msg, local) {
    if (msg?.type === 'cs.storage.get') {
      const want = readKeys(msg)
      return answer(msg, want.length ? await local.get(want) : {})
    }
    if (msg?.type === 'cs.storage.set') {
      const allow = allowedWrite(msg.scope)
      const v = msg.values
      if (!v || typeof v !== 'object' || Array.isArray(v)) return { error: 'not allowed' }
      const keys = Object.keys(v)
      if (!keys.length || keys.some((k) => !allow.includes(k) || SECRET.test(k) || !isDayMap(v[k]))) return { error: 'not allowed' }
      await local.set(Object.fromEntries(keys.map((k) => [k, v[k]])))
      return { ok: true }
    }
    return null
  }

  // chrome.storage.onChanged (area 'local') → what content scripts may see, or null when none of it is theirs.
  function filterChanges(changes) {
    const out = {}
    for (const k of READABLE) {
      if (!changes || !(k in changes) || SECRET.test(k)) continue
      out[k] = { newValue: shape(k, changes[k].newValue) }
    }
    return Object.keys(out).length ? out : null
  }

  const api = { READ, WRITE, handle, readKeys, answer, filterChanges }
  if (typeof module === 'object' && module.exports) module.exports = api
  else root.ShieldStorageGate = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
