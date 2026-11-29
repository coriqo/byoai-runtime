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

  var api = { KEY: KEY, appOfHost: appOfHost, dayOf: dayOf, decide: decide, dismiss: dismiss }
  if (typeof module !== 'undefined' && module.exports) module.exports = api
  else root.ShieldNudge = api
})(typeof self !== 'undefined' ? self : globalThis)
