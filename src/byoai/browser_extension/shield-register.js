// The firm's AI tool register in the browser (FINRA P-4b). The signed managed policy may carry
// `register_apps`: {"<app name>": {action: 'warn'|'block', reason, decided_by}}. Pure functions, no chrome.* calls,
// so they run in the service worker, the content script and node tests. A page about an app on the register gets
// a warning card (reason and the decider's name) or, for `block`, a stopped send. Only the action reaches the page
// world; no message text is read here and no record carries more than the rule name `register_app`.
(function (root) {
  'use strict'
  var MAX_ENTRIES = 500
  var NAME_MAX = 256
  var REASON_MAX = 200
  var DECIDER_MAX = 100
  var LABEL = { claude: 'Claude', chatgpt: 'ChatGPT', gemini: 'Gemini', copilot: 'Copilot' }
  var own = function (o, k) { return !!o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k) }
  var text = function (v, n) { return typeof v === 'string' ? v.split(/\s+/).filter(Boolean).join(' ').slice(0, n) : '' }

  // Letters and digits only, lower case: "Claude.ai" and "claude ai" are one name (same as the Python side).
  function normalise(name) {
    try {
      var m = String(name).normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}]+/gu)
      return m ? m.join('') : ''
    } catch (e) { return '' }
  }

  // The block as the extension keeps it: well-formed entries only, unknown action read as warn, text cut to its
  // limit, at most 500 entries (first 500 by name). null when nothing is left.
  function clean(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
    var out = {}
    var n = 0
    var names = Object.keys(raw).filter(function (k) { return k.length >= 1 && k.length <= NAME_MAX && normalise(k) }).sort()
    for (var i = 0; i < names.length && n < MAX_ENTRIES; i++) {
      var e = raw[names[i]]
      if (!e || typeof e !== 'object') continue
      out[names[i]] = { action: e.action === 'block' ? 'block' : 'warn', reason: text(e.reason, REASON_MAX),
        decided_by: text(e.decided_by, DECIDER_MAX) }
      n++
    }
    return n ? out : null
  }

  // What a host can be called in the register (same rule as host_names in shield_register_apps.py): the host, without
  // www., each parent domain of two or more labels, and the registrable domain's name. Never a lone subdomain label.
  var SECOND = { co: 1, com: 1, org: 1, net: 1, gov: 1, edu: 1, ac: 1 }
  function hostNames(host) {
    var l = String(host).toLowerCase().replace(/^\.+|\.+$/g, '').split('.').filter(Boolean)
    if (l.length < 2) return [String(host)]
    if (l[0] === 'www') l = l.slice(1)
    var out = []
    for (var i = 0; i < l.length - 1; i++) out.push(l.slice(i).join('.'))
    out.push(l.length >= 3 && SECOND[l[l.length - 2]] && l[l.length - 1].length === 2 ? l[l.length - 3] : l[l.length - 2])
    return out
  }

  // The entry for the first of `names` (app id, label, host) the block lists; a block beats a warn.
  function match(block, names) {
    var b = clean(block)
    if (!b) return null
    var want = {}
    ;(names || []).forEach(function (x) {
      if (typeof x !== 'string' || !x) return
      ;(x.indexOf('.') >= 0 ? hostNames(x) : [x]).forEach(function (y) { var k = normalise(y); if (k) want[k] = true })
    })
    var hit = null
    Object.keys(b).forEach(function (k) {
      if (!want[normalise(k)]) return
      if (!hit || (b[k].action === 'block' && hit.entry.action !== 'block')) hit = { name: k, entry: b[k] }
    })
    return hit
  }

  // What to show on a page: {action, name, reason, decided_by, title, text} or null. `app` is the Shield app id
  // (claude, chatgpt, ...) or '' for an admin-added site; `host` is the page's host.
  function decide(o) {
    try {
      if (!o || o.consented !== true || !o.policy) return null
      var hit = match(o.policy.register_apps, [o.app, own(LABEL, o.app) ? LABEL[o.app] : '', o.host])
      if (!hit) return null
      var by = hit.entry.decided_by || 'a Coriqo approver'
      var block = hit.entry.action === 'block'
      return {
        action: hit.entry.action, name: hit.name, reason: hit.entry.reason, decided_by: by,
        title: block ? hit.name + ' is blocked by your firm' : hit.name + ' needs care at your firm',
        text: (hit.entry.reason ? hit.entry.reason + ' ' : '') + 'Decided by ' + by + '.' + (block ? ' Messages to it are stopped here.' : ''),
      }
    } catch (e) { return null }
  }

  // ---- Records decisions (FINRA P-6): the signed policy's `scope_records`
  // {"<app name>": {keep_text: bool, retention_days: 7|30|90|365, set_by}} replaces the retention for records about
  // that app. Matched exactly as the register is. An unreadable entry is dropped (the default applies).
  var RETENTION = [7, 30, 90, 365]
  var DEFAULT_DAYS = 30
  var UNNAMED = 'a Coriqo approver'

  function cleanScope(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
    var out = {}
    var n = 0
    var names = Object.keys(raw).filter(function (k) { return k.length >= 1 && k.length <= NAME_MAX && normalise(k) }).sort()
    for (var i = 0; i < names.length && n < MAX_ENTRIES; i++) {
      var e = raw[names[i]]
      if (!e || typeof e !== 'object' || typeof e.keep_text !== 'boolean' || RETENTION.indexOf(e.retention_days) < 0) continue
      out[names[i]] = { keep_text: e.keep_text, retention_days: e.retention_days, set_by: text(e.set_by, DECIDER_MAX) || UNNAMED }
      n++
    }
    return n ? out : null
  }

  // The names a record about `app` (a Shield app id) on `host` can be listed under.
  function appNames(app, host) {
    return [app, own(LABEL, app) ? LABEL[app] : '', host]
  }

  // What is kept for this app: {keep_text, retention_days, scope, set_by}. The stricter entry wins when two names
  // normalise alike (no text beats text, then the shorter retention). With no entry: the default (no text, 30 days).
  function scopeFor(block, names) {
    var b = cleanScope(block)
    var want = {}
    ;(names || []).forEach(function (x) {
      if (typeof x !== 'string' || !x) return
      ;(x.indexOf('.') >= 0 ? hostNames(x) : [x]).forEach(function (y) { var k = normalise(y); if (k) want[k] = true })
    })
    var hit = null
    if (b) Object.keys(b).forEach(function (k) {
      if (!want[normalise(k)]) return
      var e = b[k]
      if (!hit || e.keep_text < hit.e.keep_text || (e.keep_text === hit.e.keep_text && e.retention_days < hit.e.retention_days)) hit = { k: k, e: e }
    })
    // The extension never stores page text, so what it keeps is `keep_text: false` whatever the decision allows to
    // be kept elsewhere; `scope_keep_text` says what the decision allowed.
    return hit
      ? { keep_text: false, scope_keep_text: hit.e.keep_text, retention_days: hit.e.retention_days, scope: hit.k, set_by: hit.e.set_by }
      : { keep_text: false, scope_keep_text: false, retention_days: DEFAULT_DAYS, scope: null, set_by: null }
  }

  // ---- Blocked apps (ESP-5): the signed policy's `blocked_apps`, a sorted list of app names (each a key of the same
  // policy's `apps`) a workspace administrator blocked. Shield (the Mac) has already cleaned it; this is the same rule
  // again, so a garbage value from anywhere blocks nothing. `apps: {name: false}` still means "not checked"; a blocked
  // app is refused whatever it says. null when nothing is left (absent and [] are both "no block").
  var BLOCKED_MAX = 50
  var BLOCKED_NAME_MAX = 64
  function cleanBlocked(raw, apps) {
    if (!Array.isArray(raw) || !apps || typeof apps !== 'object' || Array.isArray(apps)) return null
    var seen = {}
    var out = []
    raw.forEach(function (n) {
      if (typeof n === 'string' && n.length >= 1 && n.length <= BLOCKED_NAME_MAX && own(apps, n) && !seen[n]) { seen[n] = true; out.push(n) }
    })
    out.sort()
    return out.length ? out.slice(0, BLOCKED_MAX) : null
  }

  // The card for a blocked app, or null: {title, text}. `app` is the Shield app id (claude, chatgpt, ...).
  function blockedCard(policy, app) {
    try {
      var b = policy && cleanBlocked(policy.blocked_apps, policy.apps)
      if (!b || typeof app !== 'string' || b.indexOf(app) < 0) return null
      var name = own(LABEL, app) ? LABEL[app] : app
      return { name: name, title: name + ' is blocked by your workspace administrator',
        text: 'Messages to it are stopped in this browser. Ask your administrator if you need access.' }
    } catch (e) { return null }
  }

  // ---- Register exception: the signed policy's `register_exception` {observe_allowed: true, reason} says the firm
  // lets computers run in observe mode although the register lists apps. It is not locked and a device may ignore it,
  // so the only things read from it are a notice and one question: is the register enforced (no exception) or not.
  var EXCEPTION_REASON_MAX = 500
  function cleanException(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
    if (raw.observe_allowed !== true) return null
    return { reason: text(raw.reason, EXCEPTION_REASON_MAX) }
  }
  function exceptionNotice(policy) {
    var e = cleanException(policy && policy.register_exception)
    if (!e) return null
    return { title: 'Tool register is not enforced on computers in observe mode',
      text: e.reason ? 'Reason recorded by your administrator: ' + e.reason : 'Your administrator has not recorded a reason.' }
  }
  // Locked: this page's app is on the register and no exception is signed. Then it is governed whatever `apps` says
  // (a signed policy already switches every app on; this is the same rule again, so a local edit cannot weaken it).
  function registerLocked(policy, registered) {
    return !!registered && !cleanException(policy && policy.register_exception)
  }

  // The same answer for a surface with no page (the popup, the worker): this app is on the register and no exception is
  // signed. A pause is refused there and ignored on the page.
  function registerLockedFor(policy, app, host) {
    try { return registerLocked(policy, decide({ consented: true, policy: policy, app: app || '', host: host || '' })) } catch (e) { return false }
  }

  var api = { registerLockedFor: registerLockedFor, cleanException: cleanException, exceptionNotice: exceptionNotice, registerLocked: registerLocked, cleanBlocked: cleanBlocked, blockedCard: blockedCard, cleanScope: cleanScope, appNames: appNames, scopeFor: scopeFor, RETENTION: RETENTION, MAX_ENTRIES: MAX_ENTRIES, normalise: normalise, hostNames: hostNames, clean: clean, match: match, decide: decide }
  if (typeof module !== 'undefined' && module.exports) module.exports = api
  else root.ShieldRegister = api
})(typeof self !== 'undefined' ? self : globalThis)
