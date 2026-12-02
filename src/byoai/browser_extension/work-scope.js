/**
 * Work-scope policy keys (work_domains, work_tenant_ids, discovery_mode,
 * on_personal_account, nudge):
 * pure validation with no chrome.* calls, so it runs in the service worker
 * (importScripts) and in node tests. The rules match the Shield server's
 * (shield_work_scope.py); invalid entries are dropped, never fixed up, and
 * nothing here throws.
 */
(function (root) {
  'use strict'

  const MAX_ITEMS = 1000
  const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
  const TENANT = /^[a-z0-9._:-]{1,128}$/

  function validDomain(v) {
    if (typeof v !== 'string' || v.length < 1 || v.length > 253) return false
    const labels = v.split('.')
    if (labels.length < 2 || !labels.every((l) => LABEL.test(l))) return false
    return !/^[0-9]+$/.test(labels[labels.length - 1])
  }
  const validTenant = (v) => typeof v === 'string' && TENANT.test(v)

  function clean(raw, ok) {
    if (!Array.isArray(raw)) return []
    const out = []
    const seen = new Set()
    for (const v of raw.slice(0, MAX_ITEMS)) {
      if (ok(v) && !seen.has(v)) { seen.add(v); out.push(v) }
    }
    return out
  }

  const APPS = ['claude', 'chatgpt', 'gemini', 'copilot']
  const ACTIONS = ['log', 'warn', 'block']
  function cleanOnPersonal(raw) {
    const out = {}
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out
    for (const app of APPS) {
      if (Object.prototype.hasOwnProperty.call(raw, app) && ACTIONS.includes(raw[app])) out[app] = raw[app]
    }
    return out
  }

  /*
   * nudge: {target_app, url, message}, exactly those three keys (the shared wire contract's policy key). target_app
   * is a short id, url an https address of at most 300 printable ASCII characters, message 1 to 200 characters with
   * no control characters (counted in code points, as Python does). Anything else is null: dropped, never fixed up.
   */
  const NUDGE_APP = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/
  const NUDGE_URL = /^https:\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?([/?#][\x21-\x7e]*)?$/
  const NUDGE_CONTROL = /[\x00-\x1f\x7f]/
  function cleanNudge(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
    const keys = Object.keys(raw).sort()
    if (keys.join(',') !== 'message,target_app,url') return null
    const { target_app: app, url, message } = raw
    if (typeof app !== 'string' || !NUDGE_APP.test(app)) return null
    if (typeof url !== 'string' || url.length > 300 || !NUDGE_URL.test(url)) return null
    if (typeof message !== 'string' || NUDGE_CONTROL.test(message)) return null
    const n = [...message].length
    if (n < 1 || n > 200) return null
    return { target_app: app, url, message }
  }

  const api = {
    MAX_ITEMS,
    cleanNudge,
    cleanDomains: (raw) => clean(raw, validDomain),
    cleanOnPersonal,
    cleanTenantIds: (raw) => clean(raw, validTenant),
    cleanDiscoveryMode: (raw) => (raw === 'off' || raw === 'proxy' || raw === 'broad' ? raw : 'proxy'),
  }
  root.SHIELD_WORK_SCOPE = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
