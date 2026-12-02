/**
 * Broad mode (W2-B): spotting AI chat sites Shield does not know, by the shape
 * of the page's own network traffic. The pure logic, with no chrome.* calls, so
 * it runs the same in the service worker (importScripts), the Settings page and
 * node tests.
 *
 * Off by default and admin-only: it runs only when the managed setting
 * `discovery_mode` is "broad", or, with that setting unset, when the paired
 * Shield's policy says `discovery_mode: "broad"`. There is no switch for the
 * person. It also needs capture consent and the optional "<all_urls>" host
 * permission, which Chrome only grants from a click on the Settings page.
 *
 * What is kept, per host, in chrome.storage.local `ai_discovered`: the host
 * name, which signals were seen, a confidence, first and last seen times and a
 * short model id if the request named one. Never text, a URL path or a body.
 * It stays on this device: nothing here is sent anywhere.
 */
(function (root) {
  'use strict'

  const ALL_URLS = '<all_urls>'
  const STORE_KEY = 'ai_discovered'
  const STATUS_KEY = 'discovery_status'
  const MAX_HOSTS = 200
  const ID_PREFIX = 'shield-discover-'
  const MODES = ['off', 'proxy', 'broad']
  const SIGNALS = ['request_shape', 'stream_shape']
  const SHAPES = ['chat_messages', 'generate_content', 'prompt_completion', 'sse_delta']
  const MODEL = /^[A-Za-z0-9._:/-]{1,64}$/

  const MAIN_JS = ['shield-ai-shapes.js', 'discover-main.js']
  const ISO_JS = ['discovery.js', 'discover-relay.js']

  /**
   * The mode in force. A managed value (the browser's admin policy) wins over
   * Shield's policy; anything that is not one of the three modes is ignored.
   */
  function effectiveMode(managed, policyMode) {
    if (MODES.includes(managed)) return managed
    return MODES.includes(policyMode) ? policyMode : 'proxy'
  }

  /** Hosts named by manifest match patterns such as "https://claude.ai/*". */
  function hostsOfMatches(matches) {
    const out = []
    for (const m of matches || []) {
      const hit = /^[a-z*]+:\/\/([^/]+)\//.exec(String(m))
      if (hit && !hit[1].includes('*') && !out.includes(hit[1])) out.push(hit[1])
    }
    return out
  }

  /** The two scripts (page world + relay), on every page except the ones `exclude` names. Top frame only. */
  function definitions(exclude) {
    const excludeMatches = [...new Set(exclude || [])]
    const base = { matches: [ALL_URLS], excludeMatches, runAt: 'document_start', allFrames: false, persistAcrossSessions: true }
    return [
      { id: `${ID_PREFIX}main`, js: MAIN_JS, world: 'MAIN', ...base },
      { id: `${ID_PREFIX}iso`, js: ISO_JS, ...base },
    ]
  }

  const sig = (d) => JSON.stringify([d.js, d.matches, d.excludeMatches || [], d.world || 'ISOLATED', d.allFrames === true])

  /** What to register, update or unregister so that exactly `wanted` (true/false) holds. */
  function planDiscovery({ want, registered, exclude }) {
    const have = new Map((registered || []).filter((r) => String(r.id).startsWith(ID_PREFIX)).map((r) => [r.id, r]))
    if (!want) return { register: [], update: [], unregister: [...have.keys()] }
    const register = []
    const update = []
    const defs = definitions(exclude)
    for (const def of defs) {
      const cur = have.get(def.id)
      if (!cur) register.push(def)
      else if (sig(cur) !== sig(def)) update.push(def)
    }
    const ids = new Set(defs.map((d) => d.id))
    return { register, update, unregister: [...have.keys()].filter((id) => !ids.has(id)) }
  }

  /** The relay's check on a page message: the tag and nothing but known values. */
  function validMessage(d) {
    if (!d || typeof d !== 'object' || d.__shieldDiscover !== 1) return null
    if (!SIGNALS.includes(d.signal) || !SHAPES.includes(d.shape)) return null
    if (d.model != null && !(typeof d.model === 'string' && MODEL.test(d.model))) return null
    return { shape: d.shape, model: d.model == null ? null : d.model, signal: d.signal }
  }

  /** Request body alone 0.9, a stream alone 0.8, both 0.95. */
  function confidenceFor(signals) {
    const req = signals.includes('request_shape')
    const str = signals.includes('stream_shape')
    return req && str ? 0.95 : req ? 0.9 : str ? 0.8 : 0
  }

  /** The host a tab is on, for http(s) pages only; null for anything else. */
  function hostOfTabUrl(url) {
    try {
      const u = new URL(String(url))
      if (u.protocol !== 'https:' && u.protocol !== 'http:') return null
      return u.hostname.toLowerCase().replace(/\.$/, '') || null
    } catch { return null }
  }

  /** A stored map, cleaned: only well-formed entries survive (pages read it too). */
  function cleanMap(raw) {
    const out = {}
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out
    for (const [host, e] of Object.entries(raw)) {
      if (!e || typeof e !== 'object' || e.domain !== host) continue
      if (!Array.isArray(e.signal) || !e.signal.length || !e.signal.every((s) => SIGNALS.includes(s))) continue
      if (!Number.isInteger(e.first_seen) || !Number.isInteger(e.last_seen)) continue
      const row = { domain: host, signal: [...new Set(e.signal)], confidence: confidenceFor(e.signal), first_seen: e.first_seen, last_seen: e.last_seen }
      if (typeof e.model === 'string' && MODEL.test(e.model)) row.model = e.model
      out[host] = row
    }
    return out
  }

  /**
   * Add one sighting to the map and return the new map (the input is not
   * changed). `toDiscovered` is shield-ai-shapes.js's row builder, which checks
   * the host, the signals, the confidence, the time and the model again.
   * Returns null if the sighting is not valid. At most MAX_HOSTS hosts are
   * kept; past that the ones seen longest ago are dropped.
   */
  function mergeSighting(map, { host, signal, model, now }, toDiscovered) {
    if (!SIGNALS.includes(signal)) return null
    const cur = cleanMap(map)
    const prev = cur[host]
    const signals = prev ? [...new Set([...prev.signal, signal])] : [signal]
    const keptModel = model != null ? model : prev?.model
    const row = toDiscovered({ host, signals, confidence: confidenceFor(signals), now: prev ? prev.first_seen : now,
      model: keptModel == null ? null : keptModel })
    if (!row || row.domain !== host) return null
    const entry = { domain: row.domain, signal: row.signal, confidence: row.confidence, first_seen: row.first_seen, last_seen: now }
    if (row.model) entry.model = row.model
    cur[host] = entry
    const hosts = Object.keys(cur)
    if (hosts.length > MAX_HOSTS) {
      hosts.sort((a, b) => cur[a].last_seen - cur[b].last_seen)
      for (const h of hosts.slice(0, hosts.length - MAX_HOSTS)) delete cur[h]
    }
    return cur
  }

  /** The popup's line for a discovered host. */
  const popupLine = (host) => `${host} looks like an AI tool (seen by its network traffic). Shield doesn't check it yet.`

  const api = { ALL_URLS, STORE_KEY, STATUS_KEY, MAX_HOSTS, ID_PREFIX, MAIN_JS, ISO_JS, effectiveMode, hostsOfMatches, definitions,
    planDiscovery, validMessage, confidenceFor, hostOfTabUrl, cleanMap, mergeSighting, popupLine }
  root.SHIELD_DISCOVERY = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
