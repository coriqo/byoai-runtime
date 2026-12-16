/**
 * The extension's own record of what it did, so it shows its value with no
 * desktop app installed. Counts only: per app, per day, how many messages were
 * checked, how many secrets were stopped, how many personal details were
 * replaced and how many warnings were shown, plus how often each rule matched
 * (by rule name, e.g. "email"). Never message text, never the values that were
 * replaced, never a URL: the app is one of a fixed list of names.
 *
 * Kept in chrome.storage.local under `local_counts`, for the last KEEP_DAYS
 * days; older days are dropped on every write. The service worker writes it
 * (only with consent), the popup reads it, and turning capture off removes it.
 *
 * Shape: { v: 1, days: { 'YYYY-MM-DD': { <app>: { checked, secrets, personal,
 *   warned, rules: { <rule name>: n } } } } }
 */
(function () {
  'use strict'
  const KEY = 'local_counts'
  const KEEP_DAYS = 30
  const MAX_RULES = 40 // per app per day; the shipped ruleset has fewer
  const APP_OF_HOST = {
    'claude.ai': 'claude',
    'chatgpt.com': 'chatgpt',
    'chat.openai.com': 'chatgpt',
    'gemini.google.com': 'gemini',
    'copilot.microsoft.com': 'copilot',
    'copilot.com': 'copilot',
    'copilot.cloud.microsoft': 'copilot',
    'm365.cloud.microsoft': 'copilot',
  }
  const APP_NAMES = { claude: 'Claude', chatgpt: 'ChatGPT', gemini: 'Gemini', copilot: 'Copilot' }
  const RULE = /^[a-z0-9_]{1,40}$/
  const FIELDS = ['checked', 'secrets', 'personal', 'warned']

  const pad = (n) => String(n).padStart(2, '0')
  // The person's own calendar day, so "today" matches theirs.
  const dayKey = (ms) => { const d = new Date(ms); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` }
  const daysBack = (now, n) => Array.from({ length: n }, (_, i) => {
    const d = new Date(now); d.setHours(12, 0, 0, 0); d.setDate(d.getDate() - i); return dayKey(d.getTime())
  })

  /*
   * What one capture row adds to the counts, or null when it adds nothing.
   * Reads only the text-free facts the row already carries for Shield: its
   * kind, length, rule flags ("tier:name"), redacted rule names and verdict.
   */
  function factsOf(row, host) {
    const app = APP_OF_HOST[host]
    if (!app || !row || row.kind !== 'browser.chat.request') return null
    if (typeof row.chars !== 'number') return null // not read, so not checked
    const verdict = typeof row.verdict === 'string' ? row.verdict : ''
    const flags = Array.isArray(row.flags) ? row.flags.filter((f) => typeof f === 'string') : []
    const redactions = new Set(Array.isArray(row.redactions) ? row.redactions.filter((r) => typeof r === 'string') : [])
    const stopped = verdict === 'blocked' || verdict === 'warned→cancelled'
    const tiers = {}
    const rules = []
    for (const f of flags) {
      const [tier, name] = f.split(':')
      if ((tier !== 'secret' && tier !== 'pii') || !RULE.test(name || '')) continue
      tiers[name] = tier
      rules.push(name)
    }
    let secrets = 0
    let personal = 0
    for (const name of new Set(rules)) {
      // A secret counts as stopped when the message did not go, or went with it replaced.
      if (tiers[name] === 'secret' && (stopped || redactions.has(name))) secrets++
      if (tiers[name] === 'pii' && !stopped && redactions.has(name)) personal++
    }
    return { app, checked: 1, secrets, personal, warned: verdict.startsWith('warned') ? 1 : 0, rules: [...new Set(rules)] }
  }

  // Keep only well-formed recent days; anything else in storage is dropped.
  function prune(stats, now) {
    const keep = new Set(daysBack(now, KEEP_DAYS))
    const days = {}
    const src = stats && typeof stats === 'object' && stats.days && typeof stats.days === 'object' ? stats.days : {}
    for (const day of Object.keys(src)) {
      if (!keep.has(day) || !src[day] || typeof src[day] !== 'object') continue
      const apps = {}
      for (const app of Object.keys(src[day])) {
        if (!APP_NAMES[app]) continue
        const c = src[day][app] || {}
        const out = { rules: {} }
        for (const f of FIELDS) out[f] = Number.isInteger(c[f]) && c[f] > 0 ? c[f] : 0
        for (const [r, n] of Object.entries(c.rules || {}).slice(0, MAX_RULES)) {
          if (RULE.test(r) && Number.isInteger(n) && n > 0) out.rules[r] = n
        }
        apps[app] = out
      }
      days[day] = apps
    }
    return { v: 1, days }
  }

  function add(stats, facts, now) {
    const out = prune(stats, now)
    if (!facts) return out
    const day = dayKey(now)
    const apps = (out.days[day] ||= {})
    const c = (apps[facts.app] ||= { checked: 0, secrets: 0, personal: 0, warned: 0, rules: {} })
    for (const f of FIELDS) c[f] += facts[f] || 0
    for (const r of facts.rules) {
      if (r in c.rules || Object.keys(c.rules).length < MAX_RULES) c.rules[r] = (c.rules[r] || 0) + 1
    }
    return out
  }

  // Totals over the last `days` days (1 = today), and which apps had any.
  function summarize(stats, now, days) {
    const clean = prune(stats, now)
    const total = { checked: 0, secrets: 0, personal: 0, warned: 0, apps: [] }
    const seen = new Set()
    for (const day of daysBack(now, days)) {
      for (const [app, c] of Object.entries(clean.days[day] || {})) {
        for (const f of FIELDS) total[f] += c[f]
        if (c.checked) seen.add(app)
      }
    }
    total.apps = Object.keys(APP_NAMES).filter((a) => seen.has(a)).map((a) => APP_NAMES[a])
    return total
  }

  // One entry per day over the last `days` days, oldest first, for the dashboard's chart.
  function series(stats, now, days) {
    const clean = prune(stats, now)
    return daysBack(now, days).reverse().map((day) => {
      const row = { day, checked: 0, secrets: 0, personal: 0, warned: 0 }
      for (const c of Object.values(clean.days[day] || {})) for (const f of FIELDS) row[f] += c[f]
      return row
    })
  }

  // Totals per app over the last `days` days, in the fixed app order, apps with nothing left out.
  function byApp(stats, now, days) {
    const clean = prune(stats, now)
    const out = {}
    for (const day of daysBack(now, days)) {
      for (const [app, c] of Object.entries(clean.days[day] || {})) {
        const t = (out[app] ||= { app, name: APP_NAMES[app], checked: 0, secrets: 0, personal: 0, warned: 0 })
        for (const f of FIELDS) t[f] += c[f]
      }
    }
    return Object.keys(APP_NAMES).filter((a) => out[a] && out[a].checked).map((a) => out[a])
  }

  // How often each rule matched over the last `days` days, most first (ties by name).
  function topRules(stats, now, days) {
    const clean = prune(stats, now)
    const n = {}
    for (const day of daysBack(now, days)) {
      for (const c of Object.values(clean.days[day] || {})) {
        for (const [r, k] of Object.entries(c.rules)) n[r] = (n[r] || 0) + k
      }
    }
    return Object.entries(n).map(([rule, count]) => ({ rule, count }))
      .sort((a, b) => b.count - a.count || a.rule.localeCompare(b.rule))
  }

  /*
   * The activity log behind the dashboard's Timeline: one entry per checked
   * message, the newest LOG_MAX within KEEP_DAYS, in chrome.storage.local under
   * LOG_KEY. Facts only, as for the counts: when, which app, how long, what was
   * found (rule names and their tier) and what happened. Never text, never a
   * replaced value, never a URL. Removed with the counts when capture is turned off.
   */
  const LOG_KEY = 'local_log'
  const LOG_MAX = 200
  const OUTCOMES = new Set(['stopped', 'replaced', 'warned', 'checked'])

  // `records` (ShieldRegister.scopeFor) is what is kept for this app: the retention in force and, for an app with a
  // signed records decision, its name and who set it. The entry stores the values it was made under.
  function logEntry(row, facts, now, records) {
    if (!facts || !row) return null
    const verdict = typeof row.verdict === 'string' ? row.verdict : ''
    const stopped = verdict === 'blocked' || verdict === 'warned→cancelled'
    const rules = []
    for (const f of Array.isArray(row.flags) ? row.flags : []) {
      if (typeof f !== 'string') continue
      const [tier, name] = f.split(':')
      if ((tier === 'secret' || tier === 'pii') && RULE.test(name || '') && !rules.some((r) => r.rule === name)) rules.push({ rule: name, tier })
    }
    const outcome = stopped ? 'stopped' : facts.personal || facts.secrets ? 'replaced' : facts.warned ? 'warned' : 'checked'
    const chars = Number.isInteger(row.chars) && row.chars >= 0 ? row.chars : 0
    const entry = { at: now, app: facts.app, chars, outcome, rules: rules.slice(0, 12) }
    return records ? withRecords(entry, records) : entry
  }

  const RETENTION = [7, 30, 90, 365]
  function withRecords(entry, r) {
    const days = RETENTION.includes(r.retention_days) ? r.retention_days : KEEP_DAYS
    entry.records = { keep_text: false, retention_days: days }
    if (r.scope) { entry.records.scope = String(r.scope).slice(0, 256); entry.records.set_by = String(r.set_by || '').slice(0, 100) }
    return entry
  }

  // Well-formed entries from the last KEEP_DAYS days, oldest first, at most LOG_MAX.
  // `daysFor(app)` (optional) is the retention the CURRENT signed policy sets for that app: an entry is kept for the
  // shorter of the days it was stored under and that, so a decision shortened later takes effect on old entries
  // and a stored value can never be used to outlive the policy.
  function cleanLog(log, now, daysFor) {
    const src = log && Array.isArray(log.entries) ? log.entries : []
    const out = []
    for (const e of src) {
      // An entry made under a records decision is kept for the days that decision set, not the default.
      let days = e && e.records && RETENTION.includes(e.records.retention_days) ? e.records.retention_days : KEEP_DAYS
      const current = e && typeof daysFor === 'function' ? daysFor(e.app) : null
      if (RETENTION.includes(current)) days = Math.min(days, current)
      const since = now - days * 24 * 3600 * 1000
      if (!e || !Number.isFinite(e.at) || e.at < since || e.at > now + 60000 || !APP_NAMES[e.app] || !OUTCOMES.has(e.outcome)) continue
      const rules = (Array.isArray(e.rules) ? e.rules : [])
        .filter((r) => r && RULE.test(r.rule || '') && (r.tier === 'secret' || r.tier === 'pii')).slice(0, 12)
        .map((r) => ({ rule: r.rule, tier: r.tier }))
      const kept = { at: e.at, app: e.app, chars: Number.isInteger(e.chars) && e.chars >= 0 ? e.chars : 0, outcome: e.outcome, rules }
      out.push(e.records ? withRecords(kept, e.records) : kept)
    }
    return { v: 1, entries: out.slice(-LOG_MAX) }
  }

  function appendLog(log, entry, now, daysFor) {
    const clean = cleanLog(log, now, daysFor)
    if (entry) clean.entries.push(entry)
    return cleanLog(clean, now, daysFor)
  }

  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`
  const list = (names) => names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`

  // One calm sentence for the popup about the last 7 days.
  function weekLine(week, today) {
    if (!week.checked) return 'Nothing checked yet. Send a message on one of the apps below and Shield checks it in the page.'
    const parts = []
    if (week.secrets) parts.push(`${plural(week.secrets, 'secret', 'secrets')} stopped`)
    if (week.personal) parts.push(`${plural(week.personal, 'personal detail', 'personal details')} replaced`)
    if (!parts.length) parts.push(`${plural(week.checked, 'message', 'messages')} checked, nothing to stop`)
    else parts.push(`${plural(week.checked, 'message', 'messages')} checked`)
    const head = `This week: ${list(parts)} on ${list(week.apps)}.`
    return today.checked ? `${head} Today: ${plural(today.checked, 'message', 'messages')} checked.` : head
  }

  // Toolbar badge: what Shield caught today (secrets stopped + details replaced), '' when none.
  function badgeCount(stats, now) {
    const t = summarize(stats, now, 1)
    const n = t.secrets + t.personal
    return n <= 0 ? '' : n > 99 ? '99+' : String(n)
  }

  // The newest log entry for one app, or null. Used for "your last message here".
  function lastFor(log, app, now) {
    const entries = cleanLog(log, now).entries
    for (let i = entries.length - 1; i >= 0; i--) if (entries[i].app === app) return entries[i]
    return null
  }

  // What happened to one logged message, in plain words. Rule names only, never text.
  function outcomeLine(entry) {
    if (!entry) return ''
    const shown = entry.rules.slice(0, 3).map((r) => r.rule.replace(/_/g, ' '))
    const extra = entry.rules.length - shown.length
    const names = extra > 0 ? shown.join(', ') : list(shown)
    const more = extra > 0 ? ` and ${extra} more` : ''
    if (entry.outcome === 'stopped') return names ? `stopped before sending: ${names}${more}.` : 'stopped before sending.'
    if (entry.outcome === 'replaced') return names ? `${names}${more} replaced before sending.` : 'personal details replaced before sending.'
    if (entry.outcome === 'warned') return names ? `you were warned about ${names}${more}.` : 'you were warned before sending.'
    return 'checked, nothing to change.'
  }

  /*
   * Is a desktop Shield expected on this computer? Yes when one was paired (a
   * pinned key), when someone saved their own address for it, or when an
   * administrator set its port. `managed` is true, false, or null for "could not
   * tell", which counts as expected: only a known never-set-up install is calm.
   * The badge (background.js) and the popup both ask this one question.
   */
  function shieldExpected({ pin, customEndpoint, managed }) {
    return !!pin || !!customEndpoint || managed !== false
  }

  /*
   * The popup state for what the probe found. A Shield that answers keeps every
   * existing state. One that proved itself but then failed its record check
   * keeps the existing "isn't running" warning. One that does not answer at all
   * is 'protecting' when none was ever expected, else 'away'.
   */
  function standaloneState({ state, verifyFailed = false, ...expect }) {
    if (state !== 'unreachable' || verifyFailed) return state
    return shieldExpected(expect) ? 'away' : 'protecting'
  }

  const api = { shieldExpected, standaloneState, KEY, KEEP_DAYS, APP_OF_HOST, APP_NAMES, dayKey, factsOf, prune, add, summarize, weekLine,
    series, byApp, topRules, LOG_KEY, LOG_MAX, logEntry, cleanLog, appendLog, lastFor, outcomeLine, badgeCount }
  globalThis.ShieldStats = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})()
