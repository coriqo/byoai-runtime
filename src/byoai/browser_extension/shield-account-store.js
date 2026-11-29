// Keeps the latest reduced account row per app. Accepts only the exact 7-key shape the reader produces;
// anything else is dropped. Holds no email, domain, org id or cookie: the row never carried them.
(function (root) {
  'use strict'
  var KEY = 'account_rows'
  var APPS = ['claude', 'chatgpt', 'gemini', 'copilot']
  var KINDS = ['work', 'personal', 'unknown']
  var PLANS = ['enterprise', 'team', 'free', 'paid', 'unknown']
  var KEYS = ['v', 'app', 'account_kind', 'plan_class', 'org_match', 'probe_id', 'probe_verified']

  function validate(row) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) return null
    var own = Object.keys(row)
    if (own.length !== KEYS.length || !KEYS.every(function (k) { return Object.prototype.hasOwnProperty.call(row, k) })) return null
    if (row.v !== 1 || APPS.indexOf(row.app) < 0 || row.probe_id !== row.app) return null
    if (KINDS.indexOf(row.account_kind) < 0 || PLANS.indexOf(row.plan_class) < 0) return null
    if (row.org_match !== true && row.org_match !== false) return null
    if (row.probe_verified !== true && row.probe_verified !== false) return null
    return { v: 1, app: row.app, account_kind: row.account_kind, plan_class: row.plan_class, org_match: row.org_match, probe_id: row.probe_id, probe_verified: row.probe_verified }
  }

  // The app a tab's address belongs to must be the app the row names, so one site cannot file a row for another.
  function hostApp(url) {
    try {
      var S = typeof module !== 'undefined' && module.exports ? require('./shield-stats.js') : root.ShieldStats
      var app = S.APP_OF_HOST[new URL(url).hostname]
      return Object.prototype.hasOwnProperty.call(S.APP_OF_HOST, new URL(url).hostname) ? app : null
    } catch (e) { return null }
  }

  function put(store, row, tabUrl, now) {
    var r = validate(row)
    if (!r || hostApp(tabUrl) !== r.app) return null
    var out = {}
    var cur = store && typeof store === 'object' ? store : {}
    APPS.forEach(function (a) { if (cur[a] && validate(cur[a].row)) out[a] = cur[a] })
    out[r.app] = { row: r, at: now }
    return out
  }

  var api = { KEY: KEY, validate: validate, hostApp: hostApp, put: put }
  if (typeof module !== 'undefined' && module.exports) module.exports = api
  else root.ShieldAccountStore = api
})(typeof self !== 'undefined' ? self : globalThis)
