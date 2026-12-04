// Reads the signed-in account on a covered AI site (isolated world only) and
// hands shield-accounts.js classify() the raw values inside one call. Only the
// reduced row leaves, via chrome.runtime.sendMessage({type:'account.row', row}).
// Nothing here logs, stores or sends the email, its domain, the org id or any
// cookie value. Never throws; never blocks the page.
(function (root) {
  'use strict'
  var TIMEOUT_MS = 5000
  var MAX_BODY = 256 * 1024

  function timeout(ms) {
    return new Promise(function (_, rej) { setTimeout(function () { rej(new Error('t')) }, ms) })
  }

  // "a.b[0].c" -> value or undefined. Strings only come out.
  function pick(obj, path) {
    try {
      var parts = String(path).replace(/\[(\d+)\]/g, '.$1').split('.')
      var cur = obj
      for (var i = 0; i < parts.length; i++) {
        if (cur === null || typeof cur !== 'object') return undefined
        if (parts[i] === '__proto__' || parts[i] === 'constructor' || parts[i] === 'prototype') return undefined
        cur = cur[parts[i]]
      }
      return typeof cur === 'string' ? cur : undefined
    } catch (e) { return undefined }
  }

  function sameOriginPath(path) {
    try {
      if (typeof path !== 'string' || path.charAt(0) !== '/' || path.charAt(1) === '/' || path.indexOf('\\') >= 0) return null
      var u = new URL(path, location.origin)
      return u.origin === location.origin ? u.pathname + u.search : null
    } catch (e) { return null }
  }

  async function readPageJson(src) {
    var path = sameOriginPath(src.path)
    if (!path) return {}
    var ctl = typeof AbortController === 'function' ? new AbortController() : null
    try {
      var res = await Promise.race([
        fetch(path, { credentials: 'same-origin', redirect: 'error', signal: ctl && ctl.signal }),
        timeout(TIMEOUT_MS)
      ])
      if (!res || !res.ok) return {}
      var len = Number(res.headers && res.headers.get && res.headers.get('content-length'))
      if (len > MAX_BODY) { if (ctl) ctl.abort(); return {} }
      var text = await Promise.race([res.text(), timeout(TIMEOUT_MS)])
      if (typeof text !== 'string' || text.length > MAX_BODY) return {}
      var json = JSON.parse(text)
      return {
        email: src.email ? pick(json, src.email) : undefined,
        plan: src.plan ? pick(json, src.plan) : undefined,
        org_id: src.org ? pick(json, src.org) : undefined
      }
    } catch (e) {
      try { if (ctl) ctl.abort() } catch (e2) {}
      return {}
    }
  }

  var EMAIL = /[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/

  // One selector, one attribute (or the text). A value holding an email is the
  // email; anything else is the plan label.
  function readDom(src) {
    try {
      var el = document.querySelector(src.selector)
      if (!el) return {}
      var v = src.attr ? el.getAttribute(src.attr) : el.textContent
      if (typeof v !== 'string' || v.length > 500) return {}
      var m = EMAIL.exec(v)
      return m ? { email: m[0] } : { plan: v.trim() }
    } catch (e) { return {} }
  }

  // Only whether a cookie of that name exists. Names are cut out; values are never kept.
  function readCookieFlag(src) {
    try {
      var names = String(document.cookie || '').split(';').map(function (c) { return c.split('=')[0].trim() })
      var has = typeof src.name === 'string' && names.indexOf(src.name) >= 0
      var plan = has ? src.present_plan : src.absent_plan
      return typeof plan === 'string' ? { plan: plan } : {}
    } catch (e) { return {} }
  }

  function readPolicy() {
    return new Promise(function (resolve) {
      try {
        // Through the worker, which answers with this script's allowlisted keys only (storage-gate.js).
        chrome.runtime.sendMessage({ type: 'cs.storage.get', scope: 'reader', keys: ['shield_policy'] }, function (r) {
          void chrome.runtime.lastError
          var v = (r && r.values) || {}
          resolve(v.shield_policy && typeof v.shield_policy === 'object' ? v.shield_policy : {})
        })
      } catch (e) { resolve({}) }
    })
  }

  // The shipped probes arrive as a content script (account-probes.js) in this same isolated world.
  async function loadProbes() {
    var j = root.__shieldAccountProbes
    return Array.isArray(j && j.probes) ? j.probes : []
  }

  // One read. Raw values exist only in this function's scope.
  async function readOnce() {
    try {
      var acc = root.__shieldAccounts
      if (!acc) return null
      var policy = await readPolicy()
      var probe = acc.resolveProbe(location.hostname, await loadProbes(), policy)
      if (!probe) return null
      var src = probe.source
      var observed = src.kind === 'page_json' ? await readPageJson(src)
        : src.kind === 'dom' ? readDom(src)
        : src.kind === 'cookie_flag' ? readCookieFlag(src) : {}
      var row = acc.classify(probe, observed, policy)
      observed = null
      return row
    } catch (e) { return null }
  }

  var lastHost = null
  async function run() {
    try {
      var host = location.hostname
      if (host === lastHost) return
      lastHost = host
      var row = await readOnce()
      if (row) chrome.runtime.sendMessage({ type: 'account.row', row: row }, function () { void chrome.runtime.lastError })
    } catch (e) {}
  }

  function start() {
    try {
      var go = function () { setTimeout(run, 1500) }
      if (document.readyState === 'complete') go()
      else window.addEventListener('load', go, { once: true })
      window.addEventListener('popstate', function () { setTimeout(run, 500) })
    } catch (e) {}
  }

  var api = { run: run, readOnce: readOnce, pick: pick, _reset: function () { lastHost = null } }
  if (typeof module !== 'undefined' && module.exports) module.exports = api
  else start()
})(typeof window !== 'undefined' ? window : globalThis)
