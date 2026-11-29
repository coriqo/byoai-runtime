// Account check: is the signed-in account on an AI site work, personal or
// unknown? Probes are data (account-probes.json plus policy.account_probes).
// Only reduced fields are returned; the email, its domain and the org id
// are read, compared and dropped here.
(function (root) {
  'use strict'
  var KINDS = ['page_json', 'dom', 'cookie_flag']
  var CLASSES = ['enterprise', 'team', 'free', 'paid', 'unknown']
  var CONSUMER = ['gmail.com', 'outlook.com', 'hotmail.com', 'yahoo.com', 'icloud.com', 'proton.me', 'aol.com']
  var DEFAULT_CLASSES = { enterprise: 'enterprise', team: 'team', business: 'team', free: 'free', plus: 'paid', pro: 'paid', paid: 'paid' }
  var HOST = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/
  var MAX_PROBES = 64, MAX_HOSTS = 16, MAX_PLANS = 32, MAX_STR = 200

  function str(x, n) { return typeof x === 'string' && x.length > 0 && x.length <= (n || MAX_STR) }
  function own(o) { return o && typeof o === 'object' && !Array.isArray(o) }

  // Returns a clean copy of a probe, or null. Never throws.
  function validateProbe(p, base) {
    try {
      if (!own(p) || !str(p.id, 64) || !Array.isArray(p.hosts) || !p.hosts.length || p.hosts.length > MAX_HOSTS) return null
      var hosts = []
      for (var i = 0; i < p.hosts.length; i++) {
        var h = p.hosts[i]
        if (typeof h !== 'string' || h.length > 253 || !HOST.test(h)) return null
        hosts.push(h)
      }
      if (!own(p.source) || KINDS.indexOf(p.source.kind) < 0) return null
      var source = {}
      var sk = Object.keys(p.source)
      if (sk.length > 8) return null
      for (var j = 0; j < sk.length; j++) {
        if (!str(p.source[sk[j]], 300)) return null
        source[sk[j]] = p.source[sk[j]]
      }
      if (!own(p.plans)) return null
      var pk = Object.keys(p.plans)
      if (pk.length > MAX_PLANS) return null
      var plans = {}
      for (var k = 0; k < pk.length; k++) {
        if (!str(pk[k], 64) || (p.plans[pk[k]] !== 'work' && p.plans[pk[k]] !== 'personal')) return null
        plans[pk[k].toLowerCase()] = p.plans[pk[k]]
      }
      var out = { id: p.id, hosts: hosts, source: source, plans: plans, plan_classes: {}, verified: false }
      if (base) {
        out.verified = p.verified === true
        if (own(p.plan_classes)) {
          Object.keys(p.plan_classes).slice(0, MAX_PLANS).forEach(function (l) {
            if (CLASSES.indexOf(p.plan_classes[l]) >= 0) out.plan_classes[l.toLowerCase()] = p.plan_classes[l]
          })
        }
      }
      return out
    } catch (e) { return null }
  }

  function list(x, n) { return Array.isArray(x) ? x.slice(0, n) : [] }

  // Probes this module built from the shipped list. classify() trusts verified/plan_classes only on these objects,
  // so a raw policy probe handed to it directly cannot claim to be verified.
  var shipped = typeof WeakSet === 'function' ? new WeakSet() : null

  function validProbes(policy, baseProbes) {
    var out = [], seen = {}
    var add = function (arr, base) {
      list(arr, MAX_PROBES).forEach(function (p) {
        var v = validateProbe(p, base)
        if (v && !seen[v.id]) { seen[v.id] = 1; out.push(v); if (base && shipped) shipped.add(v) }
      })
    }
    add(baseProbes, true)
    add(policy && policy.account_probes, false)
    return out
  }

  // The probe for a host: built-in first, then validated policy extras.
  function resolveProbe(host, baseProbes, policy) {
    try {
      var h = String(host || '').toLowerCase()
      var all = validProbes(policy, baseProbes)
      for (var i = 0; i < all.length; i++) if (all[i].hosts.indexOf(h) >= 0) return all[i]
    } catch (e) {}
    return null
  }

  function domainOf(email) {
    if (typeof email !== 'string') return ''
    var at = email.lastIndexOf('@')
    return at < 0 ? '' : email.slice(at + 1).trim().toLowerCase()
  }

  function inList(arr, v) { return v !== '' && list(arr, 1000).some(function (x) { return typeof x === 'string' && x.toLowerCase() === v }) }

  function classify(probe, observed, policy) {
    var out = { v: 1, app: 'unknown', account_kind: 'unknown', plan_class: 'unknown', org_match: false, probe_id: 'unknown', probe_verified: false }
    try {
      var p = validateProbe(probe, !!(shipped && probe && typeof probe === 'object' && shipped.has(probe)))
      if (!p) return out
      out.app = p.id
      out.probe_id = p.id
      out.probe_verified = p.verified === true
      var o = own(observed) ? observed : {}
      var pol = own(policy) ? policy : {}
      var plan = typeof o.plan === 'string' ? o.plan.trim().toLowerCase() : ''
      var cls = plan && Object.prototype.hasOwnProperty.call(p.plan_classes, plan) ? p.plan_classes[plan]
        : plan && Object.prototype.hasOwnProperty.call(DEFAULT_CLASSES, plan) ? DEFAULT_CLASSES[plan] : 'unknown'
      out.plan_class = cls
      var org = typeof o.org_id === 'string' ? o.org_id.trim().toLowerCase() : ''
      var dom = domainOf(o.email)
      var planKind = plan && Object.prototype.hasOwnProperty.call(p.plans, plan) ? p.plans[plan] : ''
      // A work-type plan only says "work" for OUR organisation. When the policy lists tenant ids and the page shows a
      // different one, the account belongs to someone else's workspace, so the plan alone proves nothing.
      var foreignOrg = org !== '' && list(pol.work_tenant_ids, 1000).length > 0 && !inList(pol.work_tenant_ids, org)
      // With no tenant list we cannot tell whose workspace it is. If the policy lists work domains and the email is
      // on a different one, a work-type plan is someone else's workspace too, so it does not count by itself.
      var foreignEmail = dom !== '' && list(pol.work_domains, 1000).length > 0 && !inList(pol.work_domains, dom)
      if (inList(pol.work_tenant_ids, org)) { out.account_kind = 'work'; out.org_match = true }
      else if (planKind === 'work') { if (!foreignOrg && !foreignEmail) out.account_kind = 'work' } // else: a work plan in a workspace that is not ours is unknown, never personal and never work
      else if (inList(pol.work_domains, dom)) out.account_kind = 'work'
      else if (CONSUMER.indexOf(dom) >= 0) out.account_kind = 'personal'
    } catch (e) {}
    return out
  }

  var api = { classify: classify, validateProbe: validateProbe, resolveProbe: resolveProbe, validProbes: validProbes }
  if (typeof module !== 'undefined' && module.exports) module.exports = api
  else root.__shieldAccounts = api
})(typeof window !== 'undefined' ? window : globalThis)
