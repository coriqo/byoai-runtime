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
 *
 * Reported (host-level facts only, see wireRow) in exactly two cases, both
 * while broad mode is on: to a paired Shield as a `browser.ai.discovered` row,
 * at most once per host per local day; or, for a browser connected to Coriqo
 * on its own with daily counts shared, in that upload's `ai_discovered` field.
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
  // The shared wire contract (tests/fixtures/coriqo_contract/browser.ai.discovered.json): a bare DNS name of two or
  // more labels, signals from a fixed set, and a model id from a closed charset (no "/").
  const WIRE_HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/
  const WIRE_SIGNALS = ['request_shape', 'stream_shape', 'dom']
  const WIRE_MODEL = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/
  const REPORTED_KEY = 'ai_discovered_reported' // { host: 'YYYY-MM-DD' }: the local day Shield accepted a row for it
  // { until }: the paired Shield answered that it skips these rows (its own policy is not broad); none sent to it till then.
  const SHIELD_OFF_KEY = 'ai_discovered_shield_off'
  // What the popup and the activity page read to say whether spotted sites are reported, and where to.
  const REPORT_KEYS = [STATUS_KEY, 'pinned_shield', SHIELD_OFF_KEY, 'coriqo_browser_device', 'coriqo_browser_share', 'coriqo_browser_state']
  const BADGE_TEXT = ' ' // a blank badge: Chrome draws it as a small dot in the badge colour
  const BADGE_COLOR = '#d97706'

  const MAIN_JS = ['shield-ai-shapes.js', 'discover-main.js']
  // work-scope.js and shield-nudge.js: the admin's optional notice on a spotted site (see discover-relay.js).
  const ISO_JS = ['discovery.js', 'work-scope.js', 'shield-nudge.js', 'discover-relay.js']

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

  /** The popup's line for a discovered host; `reported` adds that the organisation is told about it. */
  const popupLine = (host, reported) => `${host} looks like an AI tool (seen by its network traffic). Shield doesn't check it yet.` +
    (reported ? ' Reported to your organisation as an unregistered AI tool.' : '')

  /** The local calendar day of a time, "YYYY-MM-DD". */
  function localDay(ms) {
    const d = new Date(ms)
    const p = (n) => String(n).padStart(2, '0')
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
  }

  /**
   * The contract row for one stored entry, {v, domain, signal, confidence, first_seen, model?}, or null when it does
   * not fit the contract. A model id the contract cannot carry (one with a "/") is left out, not the row.
   * Never last_seen, text, a path or a URL.
   */
  function wireRow(e) {
    if (!e || typeof e !== 'object' || typeof e.domain !== 'string' || !WIRE_HOST.test(e.domain)) return null
    if (!Array.isArray(e.signal) || !e.signal.length || !e.signal.every((s) => WIRE_SIGNALS.includes(s))) return null
    const c = e.confidence
    if (typeof c !== 'number' || !Number.isFinite(c) || c < 0 || c > 1) return null
    if (!Number.isSafeInteger(e.first_seen) || e.first_seen < 0) return null
    const row = { v: 1, domain: e.domain, signal: [...new Set(e.signal)], confidence: c, first_seen: e.first_seen }
    if (typeof e.model === 'string' && WIRE_MODEL.test(e.model)) row.model = e.model
    return row
  }

  /** Every stored entry as a contract row, most recently seen first, at most `max`. */
  function wireRows(map, max = MAX_HOSTS) {
    const clean = cleanMap(map)
    return Object.values(clean).sort((a, b) => b.last_seen - a.last_seen).map(wireRow).filter(Boolean).slice(0, max)
  }

  /**
   * Where spotted sites go, from the stored keys in REPORT_KEYS and the managed `coriqo_browser_sync`:
   * 'shield' with a paired Shield (null while that Shield said it skips them: a browser with a Shield never uploads to
   * Coriqo itself), 'coriqo' for a browser connected to Coriqo on its own with daily counts shared (the same rule as
   * browser-sync.js sharePolicy), else null. Always null unless broad mode is on.
   */
  function reportRoute(store, managedSync, now = Date.now()) {
    const s = store && typeof store === 'object' ? store : {}
    if (!s[STATUS_KEY] || s[STATUS_KEY].mode !== 'broad') return null
    if (s.pinned_shield) {
      const off = s[SHIELD_OFF_KEY]
      return off && Number.isFinite(off.until) && off.until > now ? null : 'shield'
    }
    const dev = s.coriqo_browser_device
    if (!dev || typeof dev !== 'object' || !dev.device_id) return null
    if (s.coriqo_browser_state && s.coriqo_browser_state.stopped) return null
    if (managedSync === 'off') return null
    if (managedSync !== 'daily' && s.coriqo_browser_share && s.coriqo_browser_share.on === false) return null
    return 'coriqo'
  }

  /** Should a row for `host` be queued to Shield now? Once per host per local day. */
  const shouldReport = (reported, host, day) => !(reported && typeof reported === 'object' && reported[host] === day)

  /**
   * The reported-day map after Shield kept a row of `host` spotted on local day `day`, as seen on `today` (default:
   * the same day). Only entries for `today` and the newly marked one are kept, and a host's day never moves back, so a
   * row from yesterday delivered after midnight marks yesterday and leaves today's sighting still to send.
   */
  function markReported(reported, host, day, today = day) {
    const out = {}
    if (reported && typeof reported === 'object') for (const [h, d] of Object.entries(reported)) if (d === today) out[h] = d
    if (!(typeof out[host] === 'string' && out[host] >= day)) out[host] = day
    return out
  }

  /**
   * The toolbar badge for a tab: a small amber dot on a spotted site while broad mode is on, else null.
   * `warning` (the record warning, "!") always wins, so it is null then too.
   */
  function badgeFor({ host, map, status, warning }) {
    if (warning || !host || !status || status.mode !== 'broad') return null
    if (!cleanMap(map)[host]) return null
    return { text: BADGE_TEXT, color: BADGE_COLOR, title: `Shield spotted ${host} as an AI tool by its traffic. Shield doesn't check it yet; nothing is blocked.` }
  }

  const SIGNAL_WORDS = { request_shape: 'its requests', stream_shape: 'its reply stream', dom: 'the page' }

  /**
   * What the activity page shows: the spotted sites, most recently seen first, with the signals in plain words, and
   * the line under them. `route` is reportRoute's answer. Pure, so the page and the tests share it.
   */
  function spottedView({ map, status, route }) {
    const rows = Object.values(cleanMap(map)).sort((a, b) => b.last_seen - a.last_seen).map((d) => ({
      host: d.domain, first_seen: d.first_seen, last_seen: d.last_seen, model: d.model || null,
      signals: `Seen by ${d.signal.map((s) => SIGNAL_WORDS[s] || s).join(' and ')}`,
    }))
    const broad = !!(status && status.mode === 'broad')
    let note
    if (!broad) note = 'Spotting unknown AI tools is off. Your administrator can turn it on (broad mode); there is no switch for it here.'
    else if (!status.on) note = status.error || 'Spotting is on but waiting: allow it with the switch on the Settings page, and keep capture on.'
    else if (!rows.length) note = 'No unknown AI tools spotted yet. Sites appear here when their traffic looks like a chat with an AI model.'
    else note = route ? 'These sites are reported to your organisation as unregistered AI tools: the site name, how it was spotted, when, and a model name. Never text or page addresses.'
      : 'Kept on this computer only. Nothing is blocked on these sites.'
    return { count: broad ? rows.length : 0, rows: broad ? rows : [], reported: broad && !!route && rows.length > 0, note }
  }

  const api = { ALL_URLS, STORE_KEY, STATUS_KEY, REPORTED_KEY, SHIELD_OFF_KEY, REPORT_KEYS, MAX_HOSTS, ID_PREFIX, MAIN_JS, ISO_JS, BADGE_TEXT, BADGE_COLOR,
    effectiveMode, hostsOfMatches, definitions, planDiscovery, validMessage, confidenceFor, hostOfTabUrl, cleanMap, mergeSighting,
    popupLine, localDay, wireRow, wireRows, reportRoute, shouldReport, markReported, badgeFor, spottedView }
  root.SHIELD_DISCOVERY = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
