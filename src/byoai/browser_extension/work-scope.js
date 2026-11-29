/**
 * Work-scope policy keys (work_domains, work_tenant_ids, discovery_mode,
 * on_personal_account):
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

  const api = {
    MAX_ITEMS,
    cleanDomains: (raw) => clean(raw, validDomain),
    cleanOnPersonal,
    cleanTenantIds: (raw) => clean(raw, validTenant),
    cleanDiscoveryMode: (raw) => (raw === 'off' || raw === 'proxy' || raw === 'broad' ? raw : 'proxy'),
  }
  root.SHIELD_WORK_SCOPE = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
