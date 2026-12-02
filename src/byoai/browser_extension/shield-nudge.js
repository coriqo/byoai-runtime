// Approved-app nudge: when the policy asks for it and the stored account row says this app is signed in
// with a personal account, the page shows one non-blocking line. Pure functions, no chrome.* calls, so
// they run in the content script and in node tests. `unknown` never nudges. Nothing here reads or sends a
// message, and nothing is recorded.
(function (root) {
  'use strict'
  var KEY = 'nudge_dismissed' // { app: 'YYYY-MM-DD' } the local day it was dismissed
  var HOSTS = {
    'claude.ai': 'claude', 'chatgpt.com': 'chatgpt', 'chat.openai.com': 'chatgpt', 'gemini.google.com': 'gemini',
    'copilot.microsoft.com': 'copilot', 'copilot.com': 'copilot', 'copilot.cloud.microsoft': 'copilot', 'm365.cloud.microsoft': 'copilot',
  }
  var LABEL = { claude: 'Claude', chatgpt: 'ChatGPT', gemini: 'Gemini', copilot: 'Copilot' }
  var own = function (o, k) { return !!o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k) }

  function appOfHost(host) { return own(HOSTS, host) ? HOSTS[host] : null }

  function dayOf(date) {
    var d = date instanceof Date ? date : new Date()
    var p = function (n) { return (n < 10 ? '0' : '') + n }
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate())
  }

  // Returns {app, text} to show, or null. `rows` is the stored account_rows object.
  function decide(o) {
    try {
      if (!o || o.consented !== true) return null
      var app = appOfHost(o.host)
      if (!app) return null
      var W = o.work || (typeof module !== 'undefined' && module.exports ? require('./work-scope.js') : root.SHIELD_WORK_SCOPE)
      var action = W.cleanOnPersonal(o.policy && o.policy.on_personal_account)[app]
      if (action !== 'warn' && action !== 'block') return null // log (or nothing) stays silent
      var S = o.store || (typeof module !== 'undefined' && module.exports ? require('./shield-account-store.js') : root.ShieldAccountStore)
      var entry = own(o.rows, app) ? o.rows[app] : null
      var row = entry ? S.validate(entry.row) : null
      if (!row || row.app !== app || row.account_kind !== 'personal') return null
      if (own(o.dismissed, app) && o.dismissed[app] === o.today) return null
      return { app: app, text: 'This looks like a personal account; your organisation uses a work account for ' + LABEL[app] + '.' }
    } catch (e) { return null }
  }

  // The map to store after a dismissal: today's entry for this app, older days dropped.
  function dismiss(map, app, today) {
    var out = {}
    if (map && typeof map === 'object') {
      Object.keys(map).forEach(function (a) { if (own(LABEL, a) && map[a] === today) out[a] = today })
    }
    if (LABEL[app]) out[app] = today
    return out
  }

  // The admin's notice on a site broad mode spotted (discovery.js): shown only while broad mode is on, only on a host in
  // the spotted list, only when a valid `nudge` is set (the managed one wins over the Shield policy's), and not again
  // that local day once dismissed. Returns {host, text, url, target_app} or null. Never blocks; nothing is recorded.
  var DISCOVERED_KEY = 'discovered_nudge_dismissed' // { host: 'YYYY-MM-DD' }
  function decideDiscovered(o) {
    try {
      if (!o || o.consented !== true || typeof o.host !== 'string' || !o.host) return null
      if (!o.status || o.status.mode !== 'broad') return null
      var D = o.disc || (typeof module !== 'undefined' && module.exports ? require('./discovery.js') : root.SHIELD_DISCOVERY)
      if (!D.cleanMap(o.discovered)[o.host]) return null
      var W = o.work || (typeof module !== 'undefined' && module.exports ? require('./work-scope.js') : root.SHIELD_WORK_SCOPE)
      var n = W.cleanNudge(o.managedNudge) || W.cleanNudge(o.policy && o.policy.nudge)
      if (!n) return null
      if (own(o.dismissed, o.host) && o.dismissed[o.host] === o.today) return null
      return { host: o.host, text: n.message, url: n.url, target_app: n.target_app }
    } catch (e) { return null }
  }

  // The map to store after dismissing the notice on `host`: today's entries only.
  function dismissDiscovered(map, host, today) {
    var out = {}
    if (map && typeof map === 'object') {
      Object.keys(map).forEach(function (h) { if (map[h] === today) out[h] = today })
    }
    if (typeof host === 'string' && host) out[host] = today
    return out
  }

  var api = { KEY: KEY, DISCOVERED_KEY: DISCOVERED_KEY, appOfHost: appOfHost, dayOf: dayOf, decide: decide, dismiss: dismiss,
    decideDiscovered: decideDiscovered, dismissDiscovered: dismissDiscovered }
  if (typeof module !== 'undefined' && module.exports) module.exports = api
  else root.ShieldNudge = api
})(typeof self !== 'undefined' ? self : globalThis)
