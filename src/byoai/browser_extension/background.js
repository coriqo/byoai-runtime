/**
 * Coriqo Shield — browser capture service worker.
 *
 * Buffers rows from the content scripts and ships them to the local Shield
 * server's /api/browser endpoint, which runs the SAME shared ruleset and
 * seals the interaction into the same Merkle chain as the desktop proxy and
 * the MCP gateway.
 *
 * MV3 kills the worker ~30s after it goes idle, and with it any timer it
 * scheduled and any in-memory state. That turns "queued for 50 rows"
 * silently into "lost on the next coffee break" — think a 4-hour server
 * outage while the worker restarted 400 times — a misleading failure mode.
 * Mitigation, being honest about blind spots: the queue and the fields of
 * a pending retry live in chrome.storage.session (cleared with the browser
 * session, ~RAM semantics), and chrome.alarms drives a re-flush so a
 * worker restart still delivers — within the same cap: if the server
 * stays off, old rows are dropped, never stored forever.
 */
const ENDPOINT_KEY = 'endpoint'

const DEFAULT_ENDPOINT = 'http://127.0.0.1:17831/api/browser'
// Earlier builds defaulted to :8300, which Consul and others also use. A saved
// copy of that old default is treated as "never customised" and follows the
// new default; any other saved endpoint is the user's choice and is kept.
const LEGACY_DEFAULT_ENDPOINT = 'http://127.0.0.1:8300/api/browser'
const resolveEndpoint = (saved) =>
  !saved || saved === LEGACY_DEFAULT_ENDPOINT ? DEFAULT_ENDPOINT : saved

const PIN_KEY = 'pinned_shield'
const LAST_CAPTURE_KEY = 'last_capture'
const WITNESS_KEY = 'witness'
const ROLLBACK_KEY = 'rollback'
// The user's agreement to capture, given on the welcome page. Nothing is
// queued, sent or counted until it exists; withdrawing it removes it again.
const CONSENT_KEY = 'consent'
importScripts('consent.js', 'managed-settings.js', 'coriqo-link.js', 'link-job.js')
importScripts('storage-gate.js')
// Content scripts run inside AI sites: they get no direct access to chrome.storage.local, which holds the
// Coriqo sign-in. What they need comes through 'cs.storage.*' messages, allowlisted in storage-gate.js.
globalThis.CoriqoLink.closeStorageToContentScripts(chrome)
const CONSENT_VERSION = globalThis.SHIELD_CONSENT_VERSION
const isGranted = (value) => value?.version === CONSENT_VERSION
// A synchronous copy of the stored choice. Every gate reads this right before it
// queues, counts or sends, with no await in between, so a withdrawal (which flips
// it first) cannot slip behind a check that already passed.
let consentOn = false
const hasConsent = async () => { await restore(); return consentOn }
importScripts('extra-sites.js', 'shield-optional.js', 'shield-stats.js')
importScripts('site-profiles.js', 'site-grants.js')
importScripts('work-scope.js', 'shield-register.js')
importScripts('shield-ai-shapes.js', 'discovery.js')
importScripts('browser-key.js', 'shield-receipts.js', 'browser-sync.js', 'shield-account-store.js', 'rekor-anchor.js')
// The shipped ruleset is written for the page world (it sets window.__shieldRules). The worker reads
// only each rule's name and tier from it, for the daily counts' "tier:rule" keys.
globalThis.window = globalThis
importScripts('shield-rules.js')
delete globalThis.window
const RULE_TIERS = globalThis.BrowserSync.tierMap(globalThis.__shieldRules)
const STATS = globalThis.ShieldStats
const EXTRA = globalThis.SHIELD_EXTRA_SITES
const WORK = globalThis.SHIELD_WORK_SCOPE
const DISC = globalThis.SHIELD_DISCOVERY
const EXTRA_STATUS_KEY = 'extra_sites_status'
const TODAY_KEY = 'today'
// app -> when Shield last saw chat traffic it does not recognise (the canary).
const HEALTH_KEY = 'health_unmatched'
// Shield's mode and per-app toggles, as the paired Shield reported them. The
// page-world capture reads it (through content-relay.js) to decide whether to
// replace personal details; with none saved yet, it redacts.
const POLICY_KEY = 'shield_policy'
const MODES = ['observe', 'redact', 'block']
const ACTIONS = ['block', 'warn', 'redact', 'log']
const FILE_ACTIONS = ['allow', 'warn', 'block']
const POLICY_APPS = ['claude', 'chatgpt', 'gemini', 'copilot']
const IDENTITY_PREFIX = 'byoai-shield-identity:'
// /api/browser/pair: Shield signs prefix + nonce + "\n" + secret with its device key.
const PAIR_PREFIX = 'byoai-shield-browser-pair-v1\n'
// { key: the pinned public key it was issued under, secret } — sent only to that Shield.
const PAIR_KEY = 'shield_browser_pair'

const b64bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))

/*
 * A port is not exclusive: another process on this Mac can listen on Shield's
 * address before Shield does and answer "ok" to anything. So before rows are
 * sent, Shield must prove it holds the device key this extension paired with:
 * it signs a fresh nonce, and the signature is checked against the public key
 * pinned on first contact. First contact is trust-on-first-use; after that, a
 * different server is refused until the user chooses to trust it.
 * Returns 'ok' | 'paired' | 'mismatch' | 'unverifiable' | 'unreachable'.
 */
async function checkServer(endpoint, { trustCurrent = false } = {}) {
  let identity
  try {
    const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)),
      (b) => b.toString(16).padStart(2, '0')).join('')
    const base = endpoint.replace(/\/api\/browser$/, '')
    const res = await fetch(`${base}/api/identity?nonce=${nonce}`, { cache: 'no-store' })
    if (res.status === 404) return { state: 'unverifiable' }
    if (!res.ok) return { state: 'unreachable' }
    identity = await res.json()
    const key = await crypto.subtle.importKey(
      'raw', b64bytes(identity.public_key), { name: 'Ed25519' }, false, ['verify'])
    const sig = b64bytes(String(identity.sig).replace(/^ed25519:/, ''))
    const signed = new TextEncoder().encode(IDENTITY_PREFIX + nonce)
    if (!(await crypto.subtle.verify({ name: 'Ed25519' }, key, sig, signed))) {
      return { state: 'mismatch' }
    }
  } catch (err) {
    return { state: err instanceof TypeError && !identity ? 'unreachable' : 'unverifiable' }
  }
  const saved = (await chrome.storage.local.get(PIN_KEY))[PIN_KEY]
  if (!saved || trustCurrent) {
    await chrome.storage.local.set({ [PIN_KEY]: identity.public_key })
    // A different Shield has its own count. Cleared inside the witness queue so a
    // check already waiting for the old Shield cannot write after it.
    await serially(async () => {
      await chrome.storage.local.remove([WITNESS_KEY, ROLLBACK_KEY])
      rolledBack = false
    })
    return { state: 'paired', deviceId: identity.device_id }
  }
  return { state: saved === identity.public_key ? 'ok' : 'mismatch', deviceId: identity.device_id }
}

/*
 * Save Shield's current mode and app toggles. Only from a Shield that just
 * proved it holds the paired key: anything else on the port could otherwise
 * switch redaction off by answering "observe". Nothing about the user is
 * sent to ask; a failure keeps what was saved before.
 */
let policyAskedAt = 0
async function refreshPolicy(endpoint, { verified = false } = {}) {
  if (!consentOn) return
  policyAskedAt = Date.now()
  try {
    if (!verified) {
      const check = await checkServer(endpoint)
      if (check.state !== 'ok' && check.state !== 'paired') return
    }
    const res = await fetch(`${endpoint.replace(/\/api\/browser$/, '')}/api/policy`, { cache: 'no-store' })
    if (!res.ok) return
    const p = await res.json()
    // Shield's word on this computer's monitoring seat (managed.monitoring), for the popup's line.
    noteMonitoring(p?.managed?.monitoring)
    const apps = {}
    for (const app of POLICY_APPS) if (typeof p?.apps?.[app] === 'boolean') apps[app] = p.apps[app]
    const actions = {}
    for (const tier of ['secret', 'pii', 'flag']) {
      if (ACTIONS.includes(p?.actions?.[tier])) actions[tier] = p.actions[tier]
    }
    const files = {}
    for (const app of POLICY_APPS) if (FILE_ACTIONS.includes(p?.files?.[app])) files[app] = p.files[app]
    if (!consentOn) return // withdrawn while asking
    // Admin-added sites: only curated hosts survive, at most MAX_SITES.
    const extra_sites = EXTRA.cleanExtraSites(p?.extra_sites, globalThis.SHIELD_OPTIONAL_SITES)
    // Extra selectors and send paths for the covered apps: they only add to the built-in ones.
    const site_profiles = globalThis.ShieldSiteProfiles.clean(p?.site_profiles)
    const scopeRecords = globalThis.ShieldRegister.cleanScope(p?.scope_records)
    await chrome.storage.local.set({
      [POLICY_KEY]: { mode: MODES.includes(p?.mode) ? p.mode : 'redact', apps, actions, files, extra_sites, site_profiles,
        work_domains: WORK.cleanDomains(p?.work_domains), work_tenant_ids: WORK.cleanTenantIds(p?.work_tenant_ids),
        discovery_mode: WORK.cleanDiscoveryMode(p?.discovery_mode), on_personal_account: WORK.cleanOnPersonal(p?.on_personal_account),
        nudge: WORK.cleanNudge(p?.nudge), firm_rules: cleanFirmRules(p?.firm_rules),
        register_apps: globalThis.ShieldRegister.clean(p?.register_apps),
        // Not locked: only a notice that the register is not enforced in observe mode (absent: no notice).
        // Read only from Shield's `managed` block, which is built from the signed document; a top-level key (the
        // local file's) is never read, so nothing local can relax the register lock on the device gates.
        register_exception: globalThis.ShieldRegister.cleanException(p?.managed?.register_exception ? { observe_allowed: true, reason: p.managed.register_exception.reason } : null),
        // An administrator's block (ESP-5): app names, cleaned against the same policy's apps. Absent or garbage: none,
        // so a newer answer without the field lifts a block this browser held.
        blocked_apps: globalThis.ShieldRegister.cleanBlocked(p?.blocked_apps, p?.apps),
        // Records decisions per app (FINRA P-6): the retention of the activity log entries about that app.
        scope_records: scopeRecords, at: Date.now() },
    })
    await pruneLogToPolicy(scopeRecords)
    syncExtraSites(extra_sites)
    const dm = WORK.cleanDiscoveryMode(p?.discovery_mode)
    if (dm !== lastPolicyDiscoveryMode) { lastPolicyDiscoveryMode = dm; syncDiscovery() }
  } catch { /* unreachable: keep what was saved */ }
}

/*
 * The firm's sensitive-terms block from a signed policy, kept only when it has the shape the rule engine reads
 * (shield-core.js checks each rule again). Anything else is dropped: no block means no firm rules.
 */
function cleanFirmRules(b) {
  if (!b || typeof b !== 'object' || b.version !== 1 || b.hash !== 'hmac-sha256' || typeof b.key !== 'string' || !Array.isArray(b.rules)) return null
  return b.rules.length <= 1000 ? b : null
}

/*
 * Admin-added sites. Shield policy (already verified above) lists curated
 * hosts; each one that this browser has been allowed to run on gets the same
 * scripts the manifest injects, registered at runtime. A host the user has not
 * allowed yet is not touched: the popup says which one and offers the button.
 * Every outcome is written to `extra_sites_status` so nothing fails silently.
 */
let extraChain = Promise.resolve()
function syncExtraSites(wanted) {
  return (extraChain = extraChain.then(() => doSyncExtraSites(wanted), () => doSyncExtraSites(wanted)))
}
async function doSyncExtraSites(wantedIn) {
  const status = { at: Date.now(), errors: {}, off: null }
  try {
    const wanted = consentOn ? (wantedIn || []) : []
    if (!chrome.scripting?.registerContentScripts) {
      status.off = wanted.length ? 'This browser has no scripting API, so admin-added sites cannot be checked.' : null
      return
    }
    const granted = new Set()
    for (const site of wanted) {
      try {
        if (await grantedExactly(EXTRA.originOf(site.host))) granted.add(site.host)
      } catch (e) { status.errors[site.host] = String(e?.message || e) }
    }
    const registered = (await chrome.scripting.getRegisteredContentScripts())
      .filter((r) => r.id.startsWith('shield-extra-'))
    const plan = EXTRA.planExtraSites({ wanted, registered, granted })
    // Unregister first: a removed site stops being checked as soon as policy says so.
    if (plan.unregister.length) await chrome.scripting.unregisterContentScripts({ ids: plan.unregister })
    if (plan.update.length) await chrome.scripting.updateContentScripts(plan.update)
    if (plan.register.length) await chrome.scripting.registerContentScripts(plan.register)
    for (const host of plan.needsPermission) status.errors[host] = status.errors[host] || 'needs permission'
  } catch (e) {
    status.off = `Admin-added sites could not be set up: ${String(e?.message || e)}`
  } finally {
    try { await chrome.storage.local.set({ [EXTRA_STATUS_KEY]: status }) } catch { /* nothing to report to */ }
  }
}
const syncExtraFromStore = async () => {
  await restore()
  const kept = (await chrome.storage.local.get(POLICY_KEY))[POLICY_KEY]
  return syncExtraSites(kept?.extra_sites || [])
}
chrome.permissions?.onAdded?.addListener(() => { syncExtraFromStore(); syncDiscovery() })
chrome.permissions?.onRemoved?.addListener((removed) => {
  // A site taken away drops its noted click at once, before anything re-checks.
  const SG = globalThis.ShieldSiteGrants
  const drop = removed?.origins?.includes('<all_urls>') ? SG.forgetFolded() : SG.forget(removed?.origins)
  drop.finally(() => { syncExtraFromStore(); syncDiscovery() })
})

/*
 * Broad mode (discovery.js): spotting AI chat sites Shield does not know by the
 * shape of their own traffic. Admin-only: the managed `discovery_mode`, or with
 * that unset Shield's policy `discovery_mode`, must say "broad"; capture consent
 * must be on; and the person must have allowed "<all_urls>" from the Settings
 * page. Anything else unregisters the scripts and forgets the sites seen.
 * Every outcome is written to `discovery_status`.
 */
async function managedDiscovery() {
  try { return (await chrome.storage.managed.get(['discovery_mode']))?.discovery_mode } catch { return undefined }
}
async function discoveryMode() {
  const kept = (await chrome.storage.local.get(POLICY_KEY))[POLICY_KEY]
  return DISC.effectiveMode(await managedDiscovery(), kept?.discovery_mode)
}
// Pages the extension already covers (manifest content scripts and the curated optional sites) are never watched here.
function coveredMatches() {
  const out = []
  try {
    for (const cs of chrome.runtime.getManifest?.()?.content_scripts || []) out.push(...(cs.matches || []))
  } catch { /* none */ }
  for (const site of globalThis.SHIELD_OPTIONAL_SITES || []) out.push(EXTRA.originOf(site.host))
  return [...new Set(out)]
}
const coveredHosts = () => new Set(DISC.hostsOfMatches(coveredMatches()))
const grantedExactly = (origin) => globalThis.ShieldSiteGrants.granted(origin)
let lastPolicyDiscoveryMode = null // set by refreshPolicy; startup and events sync anyway
let discoveryChain = Promise.resolve()
function syncDiscovery() {
  return (discoveryChain = discoveryChain.then(doSyncDiscovery, doSyncDiscovery))
}
async function doSyncDiscovery() {
  const status = { at: Date.now(), mode: 'proxy', on: false, needs_permission: false, holds_permission: false, error: null }
  try {
    await restore()
    status.mode = await discoveryMode()
    const want = consentOn && status.mode === 'broad'
    let granted = false
    if (want) {
      try { granted = !!(await chrome.permissions.contains({ origins: [DISC.ALL_URLS] })) } catch (e) { status.error = String(e?.message || e) }
      status.needs_permission = !granted
    }
    if (!want) await chrome.storage.local.remove([DISC.STORE_KEY, DISC.REPORTED_KEY, DISC.SHIELD_OFF_KEY]) // kept only while broad mode is on
    // Not removed here: Chrome could take per-site grants with it. Settings
    // offers "Remove access" while it is held and broad mode is off.
    try { status.holds_permission = (await chrome.permissions.getAll())?.origins?.includes(DISC.ALL_URLS) === true } catch { /* unknown */ }
    if (!chrome.scripting?.registerContentScripts) {
      if (want) status.error = 'This browser has no scripting API, so unknown AI sites cannot be spotted.'
      return
    }
    const registered = await chrome.scripting.getRegisteredContentScripts()
    const plan = DISC.planDiscovery({ want: want && granted, registered, exclude: coveredMatches() })
    if (plan.unregister.length) await chrome.scripting.unregisterContentScripts({ ids: plan.unregister })
    if (plan.update.length) await chrome.scripting.updateContentScripts(plan.update)
    if (plan.register.length) await chrome.scripting.registerContentScripts(plan.register)
    status.on = want && granted
  } catch (e) {
    status.on = false
    status.error = `Spotting unknown AI sites could not be set up: ${String(e?.message || e)}`
  } finally {
    try { await chrome.storage.local.set({ [DISC.STATUS_KEY]: status }) } catch { /* nothing to report to */ }
  }
}

/*
 * One sighting from discover-relay.js. The site is the tab's, never anything
 * in the message; the message only says which signal and, if the request named
 * one, a short model id. Kept on this device; with a paired Shield, one
 * `browser.ai.discovered` row per host per local day is queued to it
 * (reportDiscovered), and the tab's badge gets the amber dot.
 */
function sameHost(a, b) {
  try { return new URL(a).hostname === new URL(b).hostname } catch { return false }
}
let discoveredChain = Promise.resolve()
function noteDiscovered(tabUrl, msg, tabId) {
  const job = () => recordDiscovered(tabUrl, msg, tabId)
  return (discoveredChain = discoveredChain.then(job, job))
}
async function recordDiscovered(tabUrl, msg, tabId) {
  try {
    await restore()
    if (!consentOn) return
    const host = DISC.hostOfTabUrl(tabUrl)
    if (!host || coveredHosts().has(host)) return
    const m = DISC.validMessage({ __shieldDiscover: 1, shape: msg?.shape, model: msg?.model, signal: msg?.signal })
    if (!m) return
    if ((await discoveryMode()) !== 'broad') return
    const kept = (await chrome.storage.local.get(DISC.STORE_KEY))[DISC.STORE_KEY]
    const next = DISC.mergeSighting(kept, { host, signal: m.signal, model: m.model, now: Date.now() },
      globalThis.__shieldAiShapes.toDiscovered)
    if (!next || !consentOn) return // withdrawn while reading: write nothing back
    await chrome.storage.local.set({ [DISC.STORE_KEY]: next })
    await reportDiscovered(next[host])
    if (tabId != null) await badgeDiscovered(tabId, tabUrl)
  } catch { /* a lost sighting is seen again on the next visit */ }
}

/*
 * A spotted site, to the paired Shield: the contract row (host, signals,
 * confidence, first seen, model id; never last_seen, text or a URL), queued
 * like any other row. Only with a paired Shield (a pinned key). A host counts
 * as reported for the day only once Shield accepted a batch holding its row
 * (noteDiscoveredSent); until then a row already waiting in the queue is not
 * queued twice, and a row that was lost (trimmed, or the send failed for good)
 * is queued again on the next sighting. Runs inside the discovered chain.
 */
async function reportDiscovered(entry) {
  const row = DISC.wireRow(entry)
  if (!row || !consentOn) return
  const kept = await chrome.storage.local.get([PIN_KEY, DISC.REPORTED_KEY])
  if (!kept[PIN_KEY]) return
  const day = DISC.localDay(Date.now())
  if (!DISC.shouldReport(kept[DISC.REPORTED_KEY], row.domain, day)) return
  // Shield said it does not keep these (its own policy is not broad): none are sent to it for a day.
  const off = (await chrome.storage.local.get(DISC.SHIELD_OFF_KEY))[DISC.SHIELD_OFF_KEY]
  if (Number.isFinite(off?.until) && off.until > Date.now()) return
  await restore()
  // Waiting in the queue, or in the batch being sent right now, for the same day: not queued twice.
  const pending = (r) => r.kind === 'browser.ai.discovered' && r.domain === row.domain && r[SPOTTED_DAY] === day
  if (!consentOn || queue.some(pending) || inflightRows().some(pending)) return
  // The local day it was spotted stays on the queued row (never sent: flush strips it, wireOf), so a row delivered after
  // midnight marks the day it belongs to.
  queue.push({ kind: 'browser.ai.discovered', ...row, sent_at: new Date().toISOString(), row_id: crypto.randomUUID(), [SPOTTED_DAY]: day })
  trimQueue()
  persist()
  scheduleFlush()
}

/*
 * The amber dot on the toolbar badge for a tab on a spotted site (discovery.js
 * badgeFor). Per tab, so it never replaces the badge on other tabs; Chrome
 * clears a tab's own badge when it navigates. Every warning badge ("!" and the
 * offline "-") wins: no dot while one shows, warnBadge puts the warning on the
 * dotted tabs too, and the dots come back only once the badge is calm again.
 */
const amberTabs = new Set()
// The global warning badge in force ({text, color, title}), or null while the badge is calm.
let badgeWarning = null
function warnBadge(w) {
  badgeWarning = w
  chrome.action.setBadgeText({ text: w.text })
  chrome.action.setBadgeBackgroundColor({ color: w.color })
  chrome.action.setTitle({ title: w.title })
  // A tab's own badge would hide the warning there: the amber dots give way to it.
  for (const tabId of amberTabs) {
    chrome.action.setBadgeText({ tabId, text: w.text })
    chrome.action.setBadgeBackgroundColor({ tabId, color: w.color })
    chrome.action.setTitle?.({ tabId, title: w.title })
  }
}
// The badge is calm again: the spotted-site tabs get their dot back.
function calmBadge() {
  if (!badgeWarning) return
  badgeWarning = null
  refreshAmberTabs()
}
async function badgeDiscovered(tabId, url) {
  if (!Number.isInteger(tabId) || tabId < 0) return
  try {
    await restore()
    const host = DISC.hostOfTabUrl(url)
    const got = await chrome.storage.local.get([DISC.STORE_KEY, DISC.STATUS_KEY])
    const b = consentOn ? DISC.badgeFor({ host, map: got[DISC.STORE_KEY], status: got[DISC.STATUS_KEY], warning: rolledBack || !!badgeWarning }) : null
    if (b) {
      amberTabs.add(tabId)
      chrome.action.setBadgeText({ tabId, text: b.text })
      chrome.action.setBadgeBackgroundColor({ tabId, color: b.color })
      chrome.action.setTitle?.({ tabId, title: b.title })
    } else if (!(rolledBack || badgeWarning) && amberTabs.delete(tabId)) {
      // No longer a spotted site (the list was cleared): back to the badge every tab shows.
      chrome.action.setBadgeText({ tabId, text: null })
      chrome.action.setTitle?.({ tabId, title: null })
    }
  } catch { /* the badge is a hint, not a dependency */ }
}
async function refreshAmberTabs() {
  for (const tabId of [...amberTabs]) {
    try {
      const tab = await chrome.tabs.get(tabId)
      await badgeDiscovered(tabId, tab?.url)
    } catch { amberTabs.delete(tabId) } // closed
  }
}
chrome.tabs?.onActivated?.addListener?.(({ tabId }) => {
  chrome.tabs.get?.(tabId).then((tab) => badgeDiscovered(tabId, tab?.url), () => {})
})
chrome.tabs?.onUpdated?.addListener?.((tabId, info, tab) => {
  if (info?.url || info?.status === 'complete') badgeDiscovered(tabId, tab?.url || info?.url)
})
chrome.tabs?.onRemoved?.addListener?.((tabId) => { amberTabs.delete(tabId) })

// A content script shares the extension's id but runs for a web page and reports
// that page's URL; only our own pages (the popup) report an extension URL.
const isExtensionPage = (sender) =>
  sender.id === chrome.runtime.id && String(sender.url || '').startsWith(chrome.runtime.getURL(''))

let witnessChain = Promise.resolve()
// The witness and the rollback flag are read, compared and written here and
// nowhere else. The popup asks through messages, and every request runs one
// after another, so an Accept cannot land between a check's read and write.
const serially = (fn) => (witnessChain = witnessChain.then(fn, fn))

/*
 * Shield's record lives in files the user's own account can edit. The browser
 * profile is a second place, so the extension remembers the highest count of
 * sealed entries Shield has reported (a single number, never content). If
 * Shield later reports fewer, its record was deleted or rolled back, and the
 * popup says so. Re-pairing with a different Shield starts a fresh witness.
 * Returns the {was, now} of a shorter record (and keeps it flagged), else null.
 */
function noteWitness(total) {
  return serially(async () => {
    // Once a shorter record has been seen the warning stays until the user
    // accepts it (which clears ROLLBACK_KEY). It must not fade just because a
    // later batch reports a count that has caught up again.
    const store = await chrome.storage.local.get([WITNESS_KEY, ROLLBACK_KEY])
    if (store[ROLLBACK_KEY]) { rolledBack = true; return store[ROLLBACK_KEY] }
    if (!Number.isInteger(total)) return null
    const seen = store[WITNESS_KEY]?.total ?? 0
    if (total < seen) {
      const shorter = { was: seen, now: total }
      await chrome.storage.local.set({ [ROLLBACK_KEY]: shorter })
      rolledBack = true
      return shorter
    }
    if (total > seen) await chrome.storage.local.set({ [WITNESS_KEY]: { total } })
    return null
  })
}

function acceptRecord(total) {
  return serially(async () => {
    await chrome.storage.local.set({ [WITNESS_KEY]: { total } })
    await chrome.storage.local.remove(ROLLBACK_KEY)
    rolledBack = false
    setOfflineIfQueued()
  })
}

// Even length-only facts are personal data once they accumulate over time
// (a length timeline is still a usage pattern). A queue without a cap keeps
// them indefinitely when the server is off — days or weeks — which turns a
// temporary blind spot into a stored record nobody asked for. 50 rows ≈ the
// send rate of a normal day; anything older is dropped, not retried forever.
const MAX_QUEUED = 50

const QUEUE_KEY = 'queue'
const RETRY_AT_KEY = 'retry_at'

let queue = []
let timer = null
let restoring = null

const WATCHED_HOST = ['claude.ai', 'chatgpt.com', 'chat.openai.com', 'gemini.google.com', 'copilot.microsoft.com', 'copilot.com', 'copilot.cloud.microsoft', 'm365.cloud.microsoft']

/*
 * Badge on the Shield-covered surfaces: while a Shield page (claude.ai,
 * chatgpt.com) is open, the toolbar shows a check — "this page is watched".
 * Cheap, honest signal; per-tab state lives in the SW's memory.
 * Badge = flow of rows. Green "OK" = page watched; number = rows queued
 * (waiting on the local server); "-" = Shield offline (flush failed).
 */
const WATCHED_BADGE = 'OK'
const OFFLINE_BADGE = '-'

// A watched page tells us it is open (content-relay.js), which needs no
// "tabs" permission. Chrome clears a tab's own badge when it navigates away.
async function markPageWatched(tabId) {
  if (!tabId) return
  if (await hasConsent()) {
    // Each watched page load re-reads Shield's mode, at most once a minute.
    if (Date.now() - policyAskedAt > 60_000) getEndpoint().then((e) => refreshPolicy(e))
    const n = await caughtToday()
    chrome.action.setBadgeText({ tabId, text: n || WATCHED_BADGE })
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#16a34a' })
    chrome.action.setTitle({ tabId, title: n ? `Shield caught ${n} today on this computer. ${WORKING_TITLE}` : WORKING_TITLE })
  } else {
    chrome.action.setBadgeText({ tabId, text: 'off' })
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#6b7280' })
    chrome.action.setTitle({ tabId, title: 'Shield capture is off. Open this popup to review and turn it on.' })
  }
}

// Today's catches for the badge, unless the person turned the count off in Settings.
async function caughtToday() {
  try {
    const v = await chrome.storage.local.get([STATS.KEY, 'badge_count'])
    return v.badge_count === false ? '' : STATS.badgeCount(v[STATS.KEY], Date.now())
  } catch { return '' }
}

/*
 * Pause on one app: the person turns Shield's checks off there for up to an
 * hour. Refused when an administrator manages the extension (any managed
 * setting); the popup also hides it in a browser linked to a Coriqo workspace. Each pause and each
 * early resume is queued as a browser.health.paused row (app and minutes, 0 =
 * resumed), so it lands in the log and the sealed record like any other fact.
 */
const PAUSE_KEY = 'paused_apps'
// Over the cap, the oldest rows go first, but a pause row is kept: an unchecked hour must not
// vanish from the record because chat rows piled up while Shield was away.
// A spotted-site row goes FIRST, before any audit row: that is safe because a host is marked reported only after
// Shield accepted its row (noteDiscoveredSent), so a dropped row is queued again on the host's next sighting.
function trimQueue() {
  while (queue.length > MAX_QUEUED) {
    let i = queue.findIndex((r) => r.kind === 'browser.ai.discovered')
    if (i < 0) i = queue.findIndex((r) => r.kind !== 'browser.health.paused')
    queue.splice(i < 0 ? 0 : i, 1)
  }
}

// Shield accepted a batch. A spotted-site row counts as reported only when Shield's reply names its row_id in
// `discovered_kept` (it is in the record); its host is then marked for the local day that row was spotted
// (`spotted_day`), never the current day. A reply without that list (an older Shield, which drops the kind) or one
// saying it skipped them (`skipped: {"browser.ai.discovered": n}`: its own policy is not broad) marks nothing and
// pauses these rows to Shield for a day (`ai_discovered_shield_off`), so there is no resend loop and nothing claims
// they were reported. A row not named stays unreported, and its host is queued again on its next sighting.
async function noteDiscoveredSent(batch, reply) {
  const rows = batch.filter((r) => r.kind === 'browser.ai.discovered' && typeof r.domain === 'string')
  if (!rows.length) return
  const skipped = reply && reply.skipped && reply.skipped['browser.ai.discovered']
  const kept = reply && Array.isArray(reply.discovered_kept) ? reply.discovered_kept : null
  if (!kept || (Number.isInteger(skipped) && skipped > 0)) {
    try { if (consentOn) await chrome.storage.local.set({ [DISC.SHIELD_OFF_KEY]: { until: Date.now() + 24 * 60 * 60 * 1000 } }) } catch { /* asked again next sighting */ }
    return
  }
  const confirmed = rows.filter((r) => typeof r.row_id === 'string' && kept.includes(r.row_id))
  if (!confirmed.length) return
  try {
    const today = DISC.localDay(Date.now())
    let reported = (await chrome.storage.local.get(DISC.REPORTED_KEY))[DISC.REPORTED_KEY]
    for (const r of confirmed) {
      const day = typeof r[SPOTTED_DAY] === 'string' ? r[SPOTTED_DAY] : DISC.localDay(Date.parse(r.sent_at) || Date.now())
      reported = DISC.markReported(reported, r.domain, day, today)
    }
    if (consentOn) await chrome.storage.local.set({ [DISC.REPORTED_KEY]: reported })
  } catch { /* sent again on a later sighting, which Shield seals as one more row */ }
}

// The local day a spotted-site row was queued for; kept on the queued row only, never sent.
const SPOTTED_DAY = 'spotted_day'
const wireOf = (r) => {
  if (!r || r.kind !== 'browser.ai.discovered' || !(SPOTTED_DAY in r)) return r
  const { [SPOTTED_DAY]: _day, ...rest } = r
  return rest
}
const PAUSE_MAX_MIN = 60
async function pauseAllowed() {
  let raw = {}
  try { raw = (await chrome.storage.managed?.get(null)) || {} } catch { /* none */ }
  return !Object.keys(raw).length
}
async function pauseState() {
  const now = Date.now()
  const v = await chrome.storage.local.get(PAUSE_KEY).catch(() => ({}))
  const paused = {}
  for (const [app, until] of Object.entries(v[PAUSE_KEY] || {})) if (STATS.APP_NAMES[app] && until > now) paused[app] = until
  return { allowed: await pauseAllowed(), paused }
}
async function pauseApp(app, minutes) {
  if (!STATS.APP_NAMES[app] || !Number.isInteger(minutes) || minutes < 0 || minutes > PAUSE_MAX_MIN) return { error: 'bad request' }
  await restore()
  if (!consentOn) return { error: 'capture is off' }
  if (minutes > 0 && !(await pauseAllowed())) return { error: 'set by your administrator' }
  // An app on the firm's tool register stays checked: the page ignores a pause there, so none is recorded.
  if (minutes > 0 && globalThis.ShieldRegister.registerLockedFor((await chrome.storage.local.get('shield_policy').catch(() => ({}))).shield_policy, app, '')) {
    return { error: "your firm's tool register lists this app" }
  }
  const { paused } = await pauseState()
  if (minutes > 0) paused[app] = Date.now() + minutes * 60_000
  else delete paused[app]
  await chrome.storage.local.set({ [PAUSE_KEY]: paused })
  queue.push({ kind: 'browser.health.paused', app, minutes, sent_at: new Date().toISOString(), row_id: crypto.randomUUID() })
  trimQueue()
  persist()
  scheduleFlush()
  return { ok: true, paused }
}

const WORKING_TITLE = 'Shield on this page: personal details are replaced before sending; app, time and length are noted. No message content leaves.'

function setOffline() {
  badgeGen++
  warnBadge({ text: OFFLINE_BADGE, color: '#dc2626', title: 'Shield is offline on this Mac — start it with byoai-shield. Rows are being dropped after 50 queued.' })
}

function setRefused(why) {
  badgeGen++
  const text = why === 'shorter'
    ? "Shield's record is shorter than it was. Open this popup."
    : why === 'old'
      ? 'Shield is too old to prove it is yours. Update it (pip install -U byoai) and restart it.'
      : "The server on Shield's address isn't your Shield. Nothing is being sent. Open this popup."
  warnBadge({ text: '!', color: '#b42318', title: text })
}

// True while a shorter record is unacknowledged; kept in step with storage so
// no later "all good" badge update can hide it.
let rolledBack = false

function setWorking() {
  badgeGen++
  if (consentOn && rolledBack) { setRefused('shorter'); return }
  calmBadge()
  if (!consentOn) { chrome.action.setBadgeText({ text: '' }); return }
  chrome.action.setBadgeText({ text: WATCHED_BADGE })
  chrome.action.setBadgeBackgroundColor({ color: '#16a34a' })
  chrome.action.setTitle({ title: WORKING_TITLE })
}

function setOfflineIfQueued() {
  if (rolledBack) setRefused('shorter')
  else if (queue.length) setOfflineIfPaired()
  else setWorking()
}

// No desktop Shield is needed for the in-page checks. A browser that never paired
// with one is working as intended, so only a Shield that was paired and now does
// not answer turns the badge to "offline".
// Badge writers bump this; a decision made after an await is dropped if any
// other badge update (a refusal, a rollback warning) happened meanwhile.
let badgeGen = 0
async function setOfflineIfPaired() {
  const gen = ++badgeGen
  let expected = true // when in doubt, say offline: rows are being dropped
  try {
    const store = await chrome.storage.local.get([PIN_KEY, ENDPOINT_KEY])
    // Bounded: a managed-storage read that never settles must not keep the badge green.
    const managed = await Promise.race([
      globalThis.ShieldManaged.readManaged(chrome.storage),
      new Promise((_, reject) => setTimeout(() => reject(new Error('managed read timeout')), 1500)),
    ])
    const saved = store[ENDPOINT_KEY]
    expected = STATS.shieldExpected({ pin: store[PIN_KEY], managed: managed.managed,
      customEndpoint: !!saved && resolveEndpoint(saved) !== DEFAULT_ENDPOINT })
  } catch { /* keep expected */ }
  if (gen !== badgeGen) return
  if (expected) setOffline(); else setWorking()
}

// A Coriqo page (the pay-to-join page) tells us the person finished joining. It carries no data: it
// can only nudge a join this extension started, and only from the Coriqo address in use. The sign-in
// and the connect then run on our own sign-in page, as they would if the person had clicked them.
async function handleJoinMessage(msg, sender) {
  // One at a time: the check-then-set below spans awaits, so a burst would all pass it.
  if (handleJoinMessage.busy) return false
  handleJoinMessage.busy = true
  try { return await handleJoinOnce(msg, sender, globalThis.CoriqoLink) } finally { handleJoinMessage.busy = false }
}
async function handleJoinOnce(msg, sender, L) {
  const store = await chrome.storage.local.get(['coriqo_pending_join', 'coriqo_api_base'])
  let managed = {}
  try { managed = (await chrome.storage.managed.get(['coriqo_link', 'coriqo_api_base'])) || {} } catch { /* none */ }
  const policy = L.linkPolicy(managed)
  if (!policy.enabled) return false // the admin turned linking off: no flag, no tab
  const base = L.resolveBase({ policy, stored: store.coriqo_api_base, devBuild: !chrome.runtime.getManifest().update_url })
  const verdict = L.acceptJoinMessage({ msg, senderOrigin: sender.origin, base, pending: store.coriqo_pending_join })
  if (!verdict.ok) return false
  const was = store.coriqo_pending_join
  // Once Coriqo has named the workspace for this join it cannot be changed by a later message with the same state.
  if (was?.tenant && was.tenant !== verdict.tenant) return false
  // One hand-off at a time: but if the sign-in tab never ran (closed before it loaded), let the page try again after a minute.
  if (was?.accepted === true && Date.now() - (was.accepted_at || 0) < 60_000) return false
  await chrome.storage.local.set({
    coriqo_pending_join: { ...was, accepted: true, accepted_at: Date.now(), connect: verdict.connect, tenant: verdict.tenant },
    // The tab that finished the join, so that tab alone may later ask to be closed (handleJoinClose).
    ...(Number.isInteger(sender.tab?.id) && verdict.connect
      ? { [JOIN_TAB_KEY]: { tab: sender.tab.id, origin: sender.origin, state: msg.state, tenant: verdict.tenant, at: Date.now() } } : {}),
  })
  chrome.tabs.create({ url: chrome.runtime.getURL('login.html?auto=1') })
  return true
}

// Coriqo's join page, once it sees this computer registered, asks for its own tab to be closed: the person's
// work is in their browser, the way a sign-in window closes itself when done. The extension says so in a system
// notification (clicking it opens the dashboard) and closes that one tab. Nothing else can be closed this way:
// the request must come from the very tab that finished the join, see CoriqoLink.acceptJoinClose.
const JOIN_TAB_KEY = 'coriqo_join_tab'
const JOIN_DONE_NOTE = 'coriqo-join-done'
async function handleJoinClose(msg, sender) {
  const L = globalThis.CoriqoLink
  const s = await chrome.storage.local.get([JOIN_TAB_KEY, 'coriqo_link'])
  const v = L.acceptJoinClose({ msg, senderOrigin: sender.origin, senderTabId: sender.tab?.id, record: s[JOIN_TAB_KEY], link: s.coriqo_link })
  if (!v.ok) return { ok: false, retry: v.retry }
  await chrome.storage.local.remove(JOIN_TAB_KEY) // once
  try {
    chrome.notifications?.create(JOIN_DONE_NOTE, {
      type: 'basic', iconUrl: chrome.runtime.getURL('icons/icon128.png'), title: "You're all set",
      message: `This computer is connected to ${L.workspaceName(v.tenant)}. Shield is on and keeps you signed in.`,
    })
  } catch { /* no notification: the extension still shows Connected */ }
  // A moment for the page to answer before its tab goes.
  setTimeout(() => { chrome.tabs.remove(sender.tab.id).catch(() => {}) }, 300)
  return { ok: true }
}
chrome.notifications?.onClicked?.addListener((id) => {
  if (id !== JOIN_DONE_NOTE) return
  chrome.notifications.clear(id)
  chrome.tabs.create({ url: chrome.runtime.getURL('dashboard.html') })
})

chrome.runtime.onMessageExternal.addListener((msg, sender, reply) => {
  if (msg?.type === globalThis.CoriqoLink.JOIN_CLOSE) {
    handleJoinClose(msg, sender).then((r) => reply?.(r), () => reply?.({ ok: false }))
    return true
  }
  handleJoinMessage(msg, sender).then((ok) => reply?.({ ok }), () => reply?.({ ok: false }))
  return true
})

chrome.runtime.onInstalled.addListener((details) => {
  chrome.action.setBadgeText({ text: '' })
  ensureBrowserSyncAlarm()
  ensureRekorAlarm()
  syncExtraFromStore() // an update may have dropped runtime-registered scripts
  syncDiscovery()
  // First install: show exactly what this does and ask, before anything runs.
  // Also for someone upgrading from a build that asked less (before 0.5 it
  // captured without asking; before 0.6 it never rewrote a message): they are
  // now off until they choose, so tell them once.
  const before = String(details?.previousVersion || '').split('.').map(Number)
  const askedLess = details?.reason === 'update' && (before[0] === 0 && before[1] < 6)
  if (details?.reason === 'install' || askedLess) {
    chrome.tabs.create({ url: chrome.runtime.getURL('welcome.html') })
  }
})

// A worker that starts fresh (cold start, after termination, after browser
// restart) resumes from what it persisted — or, finding nothing, honestly
// reports the gap.
chrome.runtime.onStartup.addListener(() => { syncExtraFromStore(); syncDiscovery(); ensureBrowserSyncAlarm(); ensureRekorAlarm() })
restore()

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'managed' && 'discovery_mode' in changes) syncDiscovery()
  if (area !== 'local') return
  // The sending tab's dot is set with each sighting; all dotted tabs are looked at again only when broad mode's
  // status changes or the list is cleared.
  if (DISC.STATUS_KEY in changes || (DISC.STORE_KEY in changes && !changes[DISC.STORE_KEY].newValue)) refreshAmberTabs()
  if (CONSENT_KEY in changes) {
    consentOn = isGranted(changes[CONSENT_KEY].newValue)
    if (!consentOn) chrome.action.setBadgeText({ text: '' })
  }
  if (!(ROLLBACK_KEY in changes)) return
  rolledBack = !!changes[ROLLBACK_KEY].newValue
  if (rolledBack) setRefused('shorter'); else setOfflineIfQueued()
})

function restore() {
  // A failed read leaves the safe defaults (capture off), never a rejected promise.
  return (restoring ??= doRestore().catch(() => {}))
}

async function doRestore() {
  const kept = await chrome.storage.local.get([ROLLBACK_KEY, CONSENT_KEY])
  rolledBack = !!kept[ROLLBACK_KEY]
  consentOn = isGranted(kept[CONSENT_KEY])
  const store = chrome.storage?.session
  if (!store) return // test harness or older Chrome; memory-only mode
  const data = await store.get([QUEUE_KEY, RETRY_AT_KEY])
  // Rows queued by a build from before consent existed are not sent on the
  // strength of a choice the user never made.
  if (Array.isArray(data[QUEUE_KEY]) && consentOn) {
    queue = data[QUEUE_KEY].slice(-MAX_QUEUED)
  } else if (data[QUEUE_KEY]?.length) {
    queue = []
    await store.set({ [QUEUE_KEY]: [] })
  }
  const retry_at = data[RETRY_AT_KEY]
  if (retry_at && Date.now() < retry_at) {
    timer = setTimeout(flush, retry_at - Date.now())
  } else if (retry_at) {
    // A retry was due while the worker was dead — deliver now.
    flush()
  }
  setOfflineIfQueued()
}

async function persist() {
  const store = chrome.storage?.session
  if (!store) return
  const data = { [QUEUE_KEY]: queue }
  if (timer) data[RETRY_AT_KEY] = Date.now() + 10_000
  await store.set(data)
}

// Bumped whenever the account rows are cleared (link, share back on, consent change) so a read already in progress can't put them back.
let accountEpoch = 0
// Bumped whenever the receipt chain is replaced (capture off, a new link), so an anchor
// request already out for the old chain cannot write its result back.
let rekorEpoch = 0

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg?.type === 'cs.join') {
    // Firefox's stand-in for onMessageExternal (join-relay.js): our own script, in a tab's top frame.
    // The origin is the tab's, as the browser reports it, never anything the page wrote.
    if (sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0) { reply?.({ ok: false }); return false }
    let origin = sender.origin
    if (!origin) { try { origin = new URL(sender.url).origin } catch { origin = '' } }
    if (msg.msg?.type === globalThis.CoriqoLink.JOIN_CLOSE) {
      handleJoinClose(msg.msg, { origin, tab: sender.tab }).then((r) => reply?.(r), () => reply?.({ ok: false }))
      return true
    }
    handleJoinMessage(msg.msg, { origin, tab: sender.tab }).then((ok) => reply?.({ ok }), () => reply?.({ ok: false }))
    return true
  }
  if (msg?.type === 'cs.storage.get' || msg?.type === 'cs.storage.set') {
    // Only our own scripts; the answer carries only that script's allowlisted keys (storage-gate.js).
    if (sender.id !== chrome.runtime.id) { reply?.({ error: 'not allowed' }); return false }
    globalThis.ShieldStorageGate.handle(msg, chrome.storage.local).then((r) => reply?.(r), () => reply?.({ error: 'failed' }))
    return true
  }
  if (msg?.type === 'account.row') {
    // Only our own content scripts, only while capture is on; the row is re-validated and tied to the tab's site.
    if (sender.id !== chrome.runtime.id || !sender.tab) { reply?.({ error: 'not allowed' }); return false }
    const row = msg.row
    const epoch = accountEpoch
    restore().then(async () => {
      if (!consentOn) { reply?.({ error: 'capture is off' }); return }
      const AS = globalThis.ShieldAccountStore
      const cur = (await chrome.storage.local.get(AS.KEY))[AS.KEY]
      const next = AS.put(cur, row, sender.tab.url, Date.now())
      if (!next) { reply?.({ error: 'bad row' }); return }
      if (!consentOn || epoch !== accountEpoch) return // withdrawn, relinked or re-shared while reading
      await chrome.storage.local.set({ [AS.KEY]: next })
      reply?.({ ok: true })
    }, () => reply?.({ error: 'failed' }))
    return true
  }
  if (msg?.type === 'agent.capture') {
    // First, for every row whatever its kind or shape: the message text
    // (hash_text) comes off, before anything is checked, counted, queued or
    // persisted. Only Shield's keyed hash may go on the row.
    const { row, text: hashText } = takeHashText(msg.row)
    if (msg && typeof msg === 'object') { try { delete msg.row } catch { /* frozen: nothing kept */ } }
    if (!row) { reply?.({ error: 'no row' }); return false }
    // Only our own content scripts may file capture rows. Another extension
    // or a page can't reach this listener at all, but a compromised page's
    // relay path would — sender.id is our extension's own ID for any
    // listener entry from our content scripts, undefined otherwise.
    if (sender.id !== chrome.runtime.id) {
      reply?.({ error: 'not the Shield capture relay' })
      return false
    }
    const sentAt = new Date().toISOString()
    restore().then(async () => {
      if (!consentOn) { reply?.({ error: 'capture is off' }); return }
      noteCapture(sender.tab?.url, row.kind)
      noteStats(sender.tab?.url, row).then(() => {
        // Only a sent message can change today's count; replies and status rows leave the badge alone.
        if (sender.tab && row.kind === 'browser.chat.request') markPageWatched(sender.tab.id)
      })
      noteReceipt(sender.tab?.url, row)
      noteHealth(row)
      // Queued now, in arrival order (a request before its reply). Its hash is
      // filled in on this same object when Shield answers; flush() waits for
      // that, at most HASH_WAIT_MS, then the row goes without one.
      const entry = { ...row, sent_at: sentAt, row_id: crypto.randomUUID() }
      queue.push(entry)
      trimQueue()
      if (row.kind === 'browser.chat.request' && typeof hashText === 'string' && hashText) {
        const job = textHmac(hashText).then((mac) => {
          if (mac && consentOn) { entry.text_hmac = mac; persist() }
        }, () => {}).finally(() => hashing.delete(job))
        hashing.add(job)
      }
      persist()
      scheduleFlush()
      reply?.({ queued: queue.length })
    }, () => reply?.({ error: 'failed' }))
    return true
  } else if (msg?.type === 'agent.pauseState') {
    pauseState().then((r) => reply?.(r), () => reply?.({ allowed: false, paused: {} }))
    return true
  } else if (msg?.type === 'agent.pauseApp') {
    // Only the popup may pause, never a page; and only on a personal install.
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    pauseApp(msg.app, msg.minutes).then((r) => reply?.(r), () => reply?.({ error: 'failed' }))
    return true
  } else if (msg?.type === 'agent.checkServer') {
    getEndpoint().then(async (endpoint) => {
      // Re-pairing is the user's decision, made in the popup. Anything coming
      // from a web page's tab (content scripts) can ask for a check, never
      // for a change of who is trusted.
      const r = await checkServer(endpoint, { trustCurrent: msg.trustCurrent === true && isExtensionPage(sender) })
      if (r.state === 'ok' || r.state === 'paired') refreshPolicy(endpoint, { verified: true })
      reply?.({ ...r, endpoint })
    }).catch(() => reply?.({ state: 'unreachable' }))
    return true
  } else if (msg?.type === 'agent.pairSecret') {
    // Only the extension's own pages (the sign-in page links this computer): never a content script.
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    currentPairSecret().then((secret) => reply?.({ secret })).catch(() => reply?.({ secret: null }))
    return true
  } else if (msg?.type === 'agent.pageWatched') {
    if (sender.id === chrome.runtime.id && sender.tab) markPageWatched(sender.tab.id)
    return false
  } else if (msg?.type === 'agent.setConsent') {
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    // After restore(), so a late restore cannot overwrite the new choice with the old one. Turning capture off
    // would lift an administrator's blocks and rules, so it is refused where an administrator manages the
    // extension, as a pause is.
    restore().then(async () => {
      if (msg.granted !== true && consentOn && !(await pauseAllowed())) return 'managed'
      consentOn = msg.granted === true          // first, before any other await
      accountEpoch++
      rekorEpoch++
      if (!consentOn) dropEverythingWaiting()
      const done = consentOn
        ? chrome.storage.local.set({ [CONSENT_KEY]: { version: CONSENT_VERSION, at: Date.now() } })
          .then(() => { getEndpoint().then((e) => refreshPolicy(e)); syncDiscovery() })
        : chrome.storage.local.remove([CONSENT_KEY, LAST_CAPTURE_KEY, TODAY_KEY, POLICY_KEY, HEALTH_KEY, STATS.KEY, STATS.LOG_KEY,
          // Unsent receipts go too: "turn it off" removes anything waiting to be sent. The next one starts a new chain.
          globalThis.ShieldReceipts?.KEY, RECEIPT_KEY, globalThis.ShieldAccountStore?.KEY,
          // Their Rekor anchors go with them: they name seqs of the chain that was just removed.
          globalThis.RekorAnchor?.ANCHORS_KEY, globalThis.RekorAnchor?.STATE_KEY,
          // Sites broad mode spotted: kept only while capture (and broad mode) is on.
          DISC.STORE_KEY, DISC.REPORTED_KEY, DISC.SHIELD_OFF_KEY].filter(Boolean))
          .then(async () => {
            // A batch already built for upload holds receipts too; drop it, and what was learned about the last upload.
            const st = (await chrome.storage.local.get(BROWSER_STATE_KEY))[BROWSER_STATE_KEY]
            if (st) await chrome.storage.local.set({ [BROWSER_STATE_KEY]: { ...st, inflight: null, receipts_acked: null, receipts_hold_until: null, receipts_rejected: null, accounts_hold_until: null, anchors_acked_at: null, anchors_hold_until: null } })
          })
          .then(() => syncExtraSites([])) // withdrawn: admin-added sites stop too
          .then(() => syncDiscovery()) // and broad mode's scripts
      return done
    }).then((out) => reply?.(out === 'managed' ? { error: 'set by your administrator' } : { ok: true }), () => reply?.({ error: 'failed' }))
    return true
  } else if (msg?.type === 'agent.getConsent') {
    restore().then(() => reply?.({ granted: consentOn }))
    return true
  } else if (msg?.type === 'agent.noteWitness' || msg?.type === 'agent.acceptRecord') {
    // Only the popup (an extension page) may move the witness; a content
    // script is a web page's neighbour and gets no say in what is trusted.
    if (!isExtensionPage(sender) || !Number.isInteger(msg.total)) {
      reply?.({ error: 'not allowed' })
      return false
    }
    const job = msg.type === 'agent.noteWitness' ? noteWitness(msg.total) : acceptRecord(msg.total)
    job.then((shorter) => reply?.({ shorter: shorter || null }), () => reply?.({ error: 'failed' }))
    return true
  } else if (msg?.type === 'agent.aiDiscovered') {
    // Only our own content scripts in a tab; the site comes from that tab, never from the message.
    // sender.url is the document that sent it; the tab may already have moved
    // on, so both must name the same host or the sighting is dropped.
    if (sender.id === chrome.runtime.id && sender.tab && sender.frameId === 0 &&
        typeof sender.url === 'string' && sameHost(sender.url, sender.tab.url)) noteDiscovered(sender.url, msg, sender.tab.id)
    return false
  } else if (msg?.type === 'agent.discoveryStatus') {
    // The Settings page: set up again (it may have just got the permission), then report.
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    syncDiscovery().then(async () => {
      const got = await chrome.storage.local.get([DISC.STATUS_KEY, DISC.STORE_KEY])
      reply?.({ status: got[DISC.STATUS_KEY] || null, discovered: DISC.cleanMap(got[DISC.STORE_KEY]) })
    }).catch(() => reply?.({ error: 'failed' }))
    return true
  } else if (msg?.type === 'agent.syncExtraSites') {
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    syncExtraFromStore().then(() => reply?.({ ok: true }), () => reply?.({ error: 'failed' }))
    return true
  } else if (msg?.type === 'agent.exportReceipts') {
    // The receipts file for the Settings page: only the extension's own pages.
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    exportReceipts().then((r) => reply?.(r), () => reply?.({ error: 'failed' }))
    return true
  } else if (msg?.type === 'agent.rekorStatus' || msg?.type === 'agent.setRekorAnchor') {
    // The Settings switch for Rekor anchoring: only the extension's own pages.
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    handleRekor(msg).then((r) => reply?.(r), () => reply?.({ error: 'failed' }))
    return true
  } else if (msg?.type === 'agent.linkComputer') {
    // Link this computer to Coriqo here, not in the page, so it finishes after the sign-in page closes.
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    linkComputer(msg).then((r) => reply?.(r), () => reply?.({ ok: false, code: 'fail', text: "Couldn't connect. Check your connection and try again." }))
    return true
  } else if (typeof msg?.type === 'string' && msg.type.startsWith('agent.browser')) {
    // This browser's own Coriqo link: only the extension's pages may ask, never a content script.
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    handleBrowserLink(msg).then((r) => reply?.(r), (e) => reply?.({ error: String(e?.message || 'failed') }))
    return true
  } else if (msg?.type === 'agent.getEndpoint') {
    Promise.all([getEndpoint(), globalThis.ShieldManaged.readManaged(chrome.storage)]).then(([endpoint, managed]) =>
      reply?.({ endpoint, managed: managed.managed, managedBy: managed.managedBy }))
  } else if (msg?.type === 'agent.setEndpoint') {
    // Only the extension's own pages: a content script must not point the extension away from a running Shield.
    if (!isExtensionPage(sender)) { reply?.({ error: 'not allowed' }); return false }
    // The batcher carries Shield metadata; redirecting it anywhere but the
    // local Shield server would exfiltrate that record off the machine.
    // Same local-only rule the server enforces on inbound requests.
    globalThis.ShieldManaged.readManaged(chrome.storage).then((managed) => {
      // An administrator set the port: it is not the person's to change.
      if (managed.managed) { reply?.({ error: 'set by your administrator' }); return }
      if (isLocalEndpoint(msg.endpoint)) {
        chrome.storage.local.set({ [ENDPOINT_KEY]: msg.endpoint }, () => reply?.({ ok: true }))
      } else {
        reply?.({ error: 'endpoint must be a localhost Shield server' })
      }
    })
  }
  return true // async reply
})

// Withdrawing means nothing waiting is sent later, and nothing is retried.
function dropEverythingWaiting() {
  queue = []
  chrome.alarms?.clear('shield-retry')
  clearTimeout(timer); timer = null
  persist()
  chrome.action.setBadgeText({ text: '' })
}

// One timestamp per app, overwritten on every send: enough for the popup to
// say "last message noted 3 min ago" and to show when capture has gone quiet,
// and nothing that grows into a usage history.
// Sends from several tabs land here together; each one reads the counter,
// adds to it and writes it back, so they run one at a time or one overwrites
// the other.
let noteChain = Promise.resolve()
function noteCapture(url, kind) {
  noteChain = noteChain.then(() => recordCapture(url, kind))
  return noteChain
}

async function recordCapture(url, kind) {
  try {
    const host = new URL(url).host
    if (!WATCHED_HOST.includes(host)) return
    const store = await chrome.storage.local.get([LAST_CAPTURE_KEY, TODAY_KEY])
    if (!consentOn) return // withdrawn while we were reading: write nothing back
    const seen = store[LAST_CAPTURE_KEY] || {}
    const day = new Date().toDateString()
    const today = store[TODAY_KEY]?.day === day ? store[TODAY_KEY].n : 0
    await chrome.storage.local.set({
      [LAST_CAPTURE_KEY]: { ...seen, [host]: Date.now() },
      // Messages only (a request row), not the status row that follows each one.
      [TODAY_KEY]: { day, n: today + (kind === 'browser.chat.request' ? 1 : 0) },
    })
  } catch { /* the badge and queue matter more than this note */ }
}

// The extension's own counts (shield-stats.js): numbers per app per day, from the
// same text-free facts the row carries, kept whether or not a Shield answers.
// Same queue as noteCapture, so sends from several tabs do not overwrite each other.
function noteStats(url, row) {
  noteChain = noteChain.then(() => recordStats(url, row))
  return noteChain
}

// How long the activity log keeps an entry about `app` under the signed records decisions (the default when none
// names it). The app is matched by id, label and every host it is known by, the stricter entry winning.
function retentionFor(scopeRecords) {
  return (app) => {
    const hosts = Object.keys(STATS.APP_OF_HOST).filter((h) => STATS.APP_OF_HOST[h] === app)
    return globalThis.ShieldRegister.scopeFor(scopeRecords, [...globalThis.ShieldRegister.appNames(app, ''), ...hosts]).retention_days
  }
}

// A records decision shortened or removed applies to entries already logged: prune when a policy is stored.
async function pruneLogToPolicy(scopeRecords) {
  try {
    const got = await chrome.storage.local.get([STATS.LOG_KEY])
    if (!got[STATS.LOG_KEY] || !consentOn) return
    await chrome.storage.local.set({ [STATS.LOG_KEY]: STATS.cleanLog(got[STATS.LOG_KEY], Date.now(), retentionFor(scopeRecords)) })
  } catch { /* the next message prunes it */ }
}

async function recordStats(url, row) {
  try {
    const host = new URL(url).host
    const facts = STATS.factsOf(row, host)
    if (!facts) return
    const store = await chrome.storage.local.get([STATS.KEY, STATS.LOG_KEY, POLICY_KEY])
    // An app Shield is set not to check is not counted as checked.
    if (store[POLICY_KEY]?.apps?.[facts.app] === false) return
    if (!consentOn) return // withdrawn while we were reading: write nothing back
    const now = Date.now()
    const records = globalThis.ShieldRegister.scopeFor(store[POLICY_KEY]?.scope_records, globalThis.ShieldRegister.appNames(facts.app, host))
    await chrome.storage.local.set({
      [STATS.KEY]: STATS.add(store[STATS.KEY], facts, now),
      [STATS.LOG_KEY]: STATS.appendLog(store[STATS.LOG_KEY], STATS.logEntry(row, facts, now, records), now,
        retentionFor(store[POLICY_KEY]?.scope_records)),
    })
  } catch { /* a note, not a dependency */ }
}

// A signed receipt for each block / redact / warn outcome (shield-receipts.js). Same queue as the counts.
// Only names, a tier and a length go in; a failure here never touches the send.
const RECEIPT_KEY = 'receipts_acked'
function receiptKind(verdict) {
  if (verdict === 'blocked') return 'block'
  if (verdict === 'warned\u2192cancelled') return 'warn_cancelled'
  if (verdict === 'warned\u2192sent') return 'warn_sent'
  if (verdict === 'warned\u2192redacted' || /^redacted\(\d+\)$/.test(verdict)) return 'redact'
  return null
}
// Every ShieldReceipts call goes through these deps: the write re-checks consent at the last moment, so a withdrawal
// that lands in between cannot be undone, and the cap logic can see what Coriqo already holds.
function receiptDeps() {
  return {
    set: async (rows) => { if (consentOn) await chrome.storage.local.set({ [globalThis.ShieldReceipts.KEY]: rows }) },
    acked: async () => (await chrome.storage.local.get(RECEIPT_KEY))[RECEIPT_KEY],
  }
}
function noteReceipt(url, row) {
  noteChain = noteChain.then(() => recordReceipt(url, row))
  return noteChain
}
async function recordReceipt(url, row) {
  try {
    if (!consentOn || row?.kind !== 'browser.chat.request') return
    const kind = receiptKind(typeof row.verdict === 'string' ? row.verdict : '')
    if (!kind) return
    let app = 'unknown'
    try { app = STATS.APP_OF_HOST[new URL(url).host] || 'unknown' } catch { /* unknown */ }
    const ids = []
    const tiers = new Set()
    for (const f of Array.isArray(row.flags) ? row.flags : []) {
      if (typeof f !== 'string') continue
      const [tier, name] = f.split(':')
      if (name && !ids.includes(name)) ids.push(name)
      if (tier) tiers.add(tier)
    }
    const tier = ['secret', 'pii', 'flag'].find((t) => tiers.has(t)) || 'unknown'
    await globalThis.ShieldReceipts.record({ kind, app, rule_ids: ids, tier, chars: typeof row.chars === 'number' ? row.chars : 0 }, receiptDeps())
  } catch { /* a record, not a dependency */ }
}

// The canary: remember an app whose chat traffic went unrecognised, and
// forget it once a send of that app is inspected again.
async function noteHealth(row) {
  try {
    if (row.kind !== 'browser.health.unmatched' && !(row.kind === 'browser.chat.request' && row.chars != null)) return
    if (typeof row.app !== 'string' || !/^[a-z]{1,20}$/.test(row.app)) return
    const seen = (await chrome.storage.local.get(HEALTH_KEY))[HEALTH_KEY] || {}
    if (row.kind === 'browser.health.unmatched') seen[row.app] = Date.now()
    else if (row.app in seen) delete seen[row.app]
    else return
    if (!consentOn) return
    await chrome.storage.local.set({ [HEALTH_KEY]: seen })
  } catch { /* a note, not a dependency */ }
}

function isLocalEndpoint(candidate) {
  try {
    const url = new URL(String(candidate))
    return url.pathname.endsWith('/api/browser') &&
      (url.hostname === '127.0.0.1' || url.hostname === 'localhost' ||
        url.hostname === '[::1]' || url.hostname === '::1') &&
      (url.protocol === 'http:' || url.protocol === 'https:')
  } catch {
    return false
  }
}

function scheduleFlush() {
  // Not before restore() has read the rollback flag, or a shorter record
  // could show as a green check for a moment after the worker wakes.
  restore().then(setWorking)
  if (timer) return
  timer = setTimeout(flush, 2000)
  // The in-page timer dies with the worker; the alarm survives restarts and
  // re-flushes whatever the worker comes back to find (or missed).
  chrome.alarms?.create('shield-retry', { delayInMinutes: 1.1 })
  persist()
}

// Staying signed in to Coriqo: renew the session shortly before its access token runs out, while one exists,
// so the person stays signed in without opening anything. Renewal itself is CoriqoLink.extensionSession
// (single-flight with the pages through navigator.locks).
const SESSION_RENEW_ALARM = 'coriqo-session-renew'
async function scheduleSessionRenew() {
  const L = globalThis.CoriqoLink
  const s = (await chrome.storage.local.get(L.SESSION_KEY))[L.SESSION_KEY]
  const at = L.renewAt(s)
  if (at == null) { chrome.alarms?.clear(SESSION_RENEW_ALARM); return }
  chrome.alarms?.create(SESSION_RENEW_ALARM, { when: Math.max(at, Date.now() + 30_000) })
}
async function sessionRenewTick() {
  let got = null
  try { got = await globalThis.CoriqoLink.extensionSession() } catch { /* tried again below */ }
  // Offline: try again in a few minutes rather than sign out.
  if (got?.reason === 'offline') chrome.alarms?.create(SESSION_RENEW_ALARM, { delayInMinutes: 5 })
  else scheduleSessionRenew()
}
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && globalThis.CoriqoLink.SESSION_KEY in changes) scheduleSessionRenew()
})
chrome.runtime.onStartup.addListener(() => { scheduleSessionRenew() })
scheduleSessionRenew()

chrome.alarms?.onAlarm?.addListener((alarm) => {
  if (alarm.name === SESSION_RENEW_ALARM) sessionRenewTick()
  else if (alarm.name === 'shield-retry') flush()
  else if (alarm.name === BROWSER_SYNC_ALARM) browserSyncTick()
  else if (alarm.name === REKOR_ALARM) rekorTick()
  else if (alarm.name === LINK_WAIT_ALARM) linkWaitTick()
})

// Request rows whose text_hmac is still being asked for (see agent.capture).
const hashing = new Set()
const HASH_WAIT_MS = 3000
async function hashesSettled() {
  if (!hashing.size) return
  await Promise.race([Promise.allSettled([...hashing]),
    new Promise((resolve) => setTimeout(resolve, HASH_WAIT_MS))])
}

// Batches flush() is sending: each stays here until it is put back in the queue, or until Shield accepted it
// and its spotted hosts were marked reported, so a sighting in between never queues a host's row twice.
const inflightBatches = new Set()
const inflightRows = () => [...inflightBatches].flat()
async function flush() {
  timer = null
  await restore()
  await hashesSettled()
  if (!consentOn) { dropEverythingWaiting(); return }
  const batch = queue
  queue = []
  persist()
  if (!batch.length) { return }
  inflightBatches.add(batch)
  let endpoint
  let res
  try {
    endpoint = await getEndpoint()
    const check = await checkServer(endpoint)
    if (check.state !== 'ok' && check.state !== 'paired') throw new Error(check.state)
    res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ rows: batch.map(wireOf) }),
    })
    if (!res.ok) throw new Error(String(res.status))
  } catch (err) {
    // Server not up yet: put the rows back, retry later — inside the same
    // cap, so an off-again server days out still means dropped rows, not
    // an ever-growing local record.
    inflightBatches.delete(batch)
    if (!consentOn) { dropEverythingWaiting(); return } // withdrawn mid-send: do not put rows back
    queue = [...batch, ...queue]
    trimQueue() // the same priority as any overflow: chat rows go first
    const mismatch = err?.message === 'mismatch'
    const old = err?.message === 'unverifiable'
    // A different program on the port will not turn into Shield in seconds, so
    // it waits for the slow alarm. An unverifiable (older) Shield is fixed by
    // updating and restarting it, so it is asked again soon and recovers by
    // itself without the user touching the extension.
    if (!mismatch) timer = setTimeout(flush, old ? 30000 : 10000)
    chrome.alarms?.create('shield-retry', { delayInMinutes: 1.1 })
    if (mismatch) setRefused(); else if (old) setRefused('old'); else setOfflineIfPaired()
    persist()
    return
  }
  // Shield accepted the batch (2xx): from here nothing puts it back in the queue, and each step catches its own errors.
  let reply = null
  try { reply = await res.json() } catch { /* no count in the reply */ }
  try {
    const marked = () => noteDiscoveredSent(batch, reply).finally(() => inflightBatches.delete(batch))
    discoveredChain = discoveredChain.then(marked, marked)
  } catch { inflightBatches.delete(batch) }
  try { if (Date.now() - policyAskedAt > 60_000) refreshPolicy(endpoint, { verified: true }) } catch { /* asked again later */ }
  try {
    if (await noteWitness(reply?.sealed_total)) setRefused('shorter')
    else setWorking() // synced: green check
  } catch { /* the witness is checked again on the next send */ }
  try { chrome.alarms?.clear('shield-retry') } catch { /* the alarm finds an empty queue */ }
}

/*
 * Split a capture message's row into the row without any message text and the
 * text itself (or ''). Never throws: a non-object, an array or a row whose
 * fields can't be read gives { row: null }. The returned row is a fresh copy.
 */
function takeHashText(raw) {
  try {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { row: null, text: '' }
    const row = {}
    let text = ''
    for (const k of Object.keys(raw)) {
      if (k === 'hash_text') { if (typeof raw[k] === 'string') text = raw[k]; continue }
      row[k] = raw[k]
    }
    return { row, text }
  } catch { return { row: null, text: '' } }
}
globalThis.__shieldTakeHashText = takeHashText // tests

/*
 * Envelope v2: Shield's keyed hash of one sent message (the desktop proxy's
 * own fingerprint, same per-device key), so the same message seen by both
 * collectors can be matched. The text goes only to a Shield that was already
 * pinned and just proved it holds that key, over localhost, and is never stored here or there.
 * Any failure means no hash, never a retry that would hold the text.
 *
 * Residual risk, accepted: between the pairing check and the hash request
 * another program could take the port (say, Shield restarting). Only a process
 * running as this same user can do that, and such a process can already read
 * Shield's fingerprint key and ledger, so it is outside what this defends
 * (web pages and other extensions, which never get text or hashes).
 */
const HMAC_RE = /^hmac-sha256:[0-9a-f]{64}$/
async function textHmac(text) {
  try {
    const endpoint = await getEndpoint()
    // Only to a Shield pinned before this request that just proved it holds
    // that key ('ok'). A first contact ('paired') pins whatever answered, so
    // trust-on-first-use never carries a message: that row goes without a hash.
    const check = await checkServer(endpoint)
    if (check.state !== 'ok') return null
    const pin = (await chrome.storage.local.get(PIN_KEY))[PIN_KEY]
    const secret = await pairSecret(endpoint, pin)
    if (!secret) return null
    const res = await fetch(endpoint + '/hmac', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-shield-pair': secret },
      body: JSON.stringify({ text }),
      cache: 'no-store',
      signal: AbortSignal.timeout(2000),
    })
    // Refused: Shield was unpaired by its user (`byoai-shield unpair-browser`) or
    // holds a newer secret. Ask again, proving the old one; Shield issues a new
    // secret only if nothing is paired or the old one is still current.
    if (res.status === 403) { await pairSecret(endpoint, pin, secret); return null }
    if (!res.ok) return null
    const mac = (await res.json())?.text_hmac
    return typeof mac === 'string' && HMAC_RE.test(mac) ? mac : null
  } catch { return null }
}

/*
 * The secret that proves to Shield this is the extension it paired with (only
 * that extension may ask for a message hash). Kept when capture is turned off:
 * Shield pins the first extension that pairs, so a lost secret needs the user
 * to run `byoai-shield unpair-browser`. It is a credential for local Shield,
 * not personal data. Asked for once per pinned key,
 * and kept only if Shield's reply is signed by that same pinned key over a
 * fresh nonce, so another program on the port can't plant one.
 */
async function pairSecret(endpoint, pin, stale = null) {
  if (typeof pin !== 'string' || !pin) return null
  const kept = (await chrome.storage.local.get(PAIR_KEY))[PAIR_KEY]
  if (!stale && kept && kept.key === pin && /^[0-9a-f]{64}$/.test(kept.secret || '')) return kept.secret
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)),
    (b) => b.toString(16).padStart(2, '0')).join('')
  const headers = { 'content-type': 'application/json' }
  if (stale) headers['x-shield-pair'] = stale
  else {
    // A first pairing proves this is the official extension with a one-time ticket from Shield's
    // native messaging host, which Chrome lets only this extension reach (an Origin header can be
    // copied by any extension). No host installed: no ticket, and Shield asks the user instead.
    const ticket = await nativeTicket()
    if (ticket) headers['x-shield-native-ticket'] = ticket
  }
  const res = await fetch(endpoint + '/pair', {
    method: 'POST',
    headers,
    body: JSON.stringify({ nonce }),
    cache: 'no-store',
    signal: AbortSignal.timeout(2000),
  })
  if (!res.ok) return null
  const out = await res.json()
  const secret = out?.secret
  if (out?.public_key !== pin || typeof secret !== 'string' || !/^[0-9a-f]{64}$/.test(secret)) return null
  const key = await crypto.subtle.importKey('raw', b64bytes(pin), { name: 'Ed25519' }, false, ['verify'])
  const sig = b64bytes(String(out.sig).replace(/^ed25519:/, ''))
  const signed = new TextEncoder().encode(PAIR_PREFIX + nonce + '\n' + secret)
  if (!(await crypto.subtle.verify({ name: 'Ed25519' }, key, sig, signed))) return null
  await chrome.storage.local.set({ [PAIR_KEY]: { key: pin, secret } })
  return secret
}

// One-time pairing ticket from the native host (`byoai-shield install-native-host`), or null.
const NATIVE_HOST = 'com.coriqo.shield'
async function nativeTicket() {
  try {
    if (!chrome.runtime.sendNativeMessage) return null
    const out = await chrome.runtime.sendNativeMessage(NATIVE_HOST, { type: 'pair_ticket' })
    return typeof out?.ticket === 'string' && /^[0-9a-f]{64}$/.test(out.ticket) ? out.ticket : null
  } catch { return null }
}

// The pairing secret for the Shield this extension pinned and that just proved it holds that
// key, pairing first if needed. Null when Shield is not ours, not answering or not paired.
async function currentPairSecret() {
  const endpoint = await getEndpoint()
  const check = await checkServer(endpoint)
  if (check.state !== 'ok' && check.state !== 'paired') return null
  const pin = (await chrome.storage.local.get(PIN_KEY))[PIN_KEY]
  return pairSecret(endpoint, pin)
}

// The administrator's port (managed storage) wins over the person's saved
// choice; with none set, behaviour is exactly as before.
async function getEndpoint() {
  const managed = await globalThis.ShieldManaged.readManaged(chrome.storage)
  const saved = await new Promise((resolve) =>
    chrome.storage.local.get(ENDPOINT_KEY, (v) => resolve(v[ENDPOINT_KEY])))
  return globalThis.ShieldManaged.pickEndpoint(managed, saved, resolveEndpoint)
}

/*
 * Daily counts to Coriqo from this browser alone (browser-sync.js), only when
 * no desktop Shield is on this computer. With a Shield, the Shield links and
 * syncs and the extension never uploads: a paired Shield (a pinned key) or
 * anything answering on Shield's address stops it.
 *
 * Stored in chrome.storage.local: the device (Coriqo address, device id,
 * workspace), the person's choice to share, and the upload state (what was
 * acknowledged, the batch waiting for an answer, why it stopped). The private
 * key is in browser-key.js's IndexedDB, never here.
 */
const BROWSER_DEVICE_KEY = 'coriqo_browser_device'
const BROWSER_SHARE_KEY = 'coriqo_browser_share'
const BROWSER_STATE_KEY = 'coriqo_browser_state'
const BROWSER_SYNC_ALARM = 'coriqo-browser-sync'
const BROWSER_SYNC_EVERY_MS = 55 * 60 * 1000 // the alarm is hourly; nothing is sent more often than this

async function managedBrowserSync() {
  try { return (await chrome.storage.managed.get(['coriqo_browser_sync']))?.coriqo_browser_sync } catch { return undefined }
}

// Does anything answer on Shield's address? Any answer at all counts: only a silent address lets the
// extension upload by itself. Nothing is pinned or changed here.
async function shieldAnswers() {
  try {
    const base = (await getEndpoint()).replace(/\/api\/browser$/, '')
    await fetch(`${base}/api/identity?nonce=00000000000000000000000000000000`, { cache: 'no-store' })
    return true
  } catch { return false }
}

async function desktopShieldPresent() {
  const pinned = (await chrome.storage.local.get(PIN_KEY))[PIN_KEY]
  return !!pinned || await shieldAnswers()
}

async function ensureBrowserSyncAlarm() {
  try {
    const device = (await chrome.storage.local.get(BROWSER_DEVICE_KEY))[BROWSER_DEVICE_KEY]
    if (device) chrome.alarms?.create(BROWSER_SYNC_ALARM, { periodInMinutes: 60 })
    else chrome.alarms?.clear(BROWSER_SYNC_ALARM)
  } catch { /* the next start tries again */ }
}

/*
 * Whether Coriqo monitors this computer (a licensed seat), for the popup: { state: 'on'|'off', at, resumed_at? }.
 * Written from the link answer (link-job.js), the browser's own policy rounds (browser-sync.js), and Shield's
 * managed.monitoring when a Shield app is here. `resumed_at` marks off -> on, so the popup can say monitoring is
 * now on. Anything but 'on'/'off' (an older Coriqo that never says) changes nothing.
 */
async function noteMonitoring(next) {
  if (next !== 'on' && next !== 'off') return
  try {
    const K = globalThis.CoriqoLink.MONITORING_KEY
    const was = (await chrome.storage.local.get(K))[K] || null
    if (was?.state === next) return
    const rec = { state: next, at: Date.now() }
    if (next === 'on' && was?.state === 'off') rec.resumed_at = Date.now()
    await chrome.storage.local.set({ [K]: rec })
  } catch { /* the popup falls back to the link record */ }
}

// A round, and when it ended with monitoring back on ('resumed'), a fresh one that sends from that moment.
async function browserSyncTick(opts = {}) {
  const outcome = await browserSyncRound(opts)
  return outcome === 'resumed' ? browserSyncRound({ force: true }) : outcome
}

let browserSyncBusy = false
async function browserSyncRound({ force = false, recheck = false } = {}) {
  if (browserSyncBusy) return null
  browserSyncBusy = true
  try {
    await restore()
    const S = globalThis.BrowserSync
    const store = await chrome.storage.local.get([BROWSER_DEVICE_KEY, BROWSER_SHARE_KEY, BROWSER_STATE_KEY, STATS.KEY, globalThis.ShieldReceipts.KEY, RECEIPT_KEY, globalThis.ShieldAccountStore.KEY, globalThis.RekorAnchor.ANCHORS_KEY, DISC.STORE_KEY])
    const device = store[BROWSER_DEVICE_KEY]
    if (!device?.base || !device?.device_id) return null
    const state = store[BROWSER_STATE_KEY] || {}
    if (state.stopped) return 'stopped'
    if (!S.sharePolicy(await managedBrowserSync(), store[BROWSER_SHARE_KEY]).on) return 'off'
    if (!consentOn) return 'off' // the extension's own checks are off, so it has counted nothing
    if (!force && Date.now() - (state.last_attempt_at || 0) < BROWSER_SYNC_EVERY_MS) return 'later'
    if (await desktopShieldPresent()) return 'shield'
    // The share toggle bumps `gen`. A save from a tick that started before it is dropped, so a baseline the toggle
    // reset is never overwritten and nothing counted while sharing was off is sent later.
    const gen = state.gen || 0
    const stillCurrent = async () => {
      const cur = await chrome.storage.local.get([BROWSER_DEVICE_KEY, BROWSER_STATE_KEY])
      return cur[BROWSER_DEVICE_KEY]?.device_id === device.device_id && ((cur[BROWSER_STATE_KEY] || {}).gen || 0) === gen
    }
    const save = async (s) => { if (await stillCurrent()) await chrome.storage.local.set({ [BROWSER_STATE_KEY]: { ...s, gen } }) }
    // Spotted sites go only while broad mode is on (and sharing is on, checked above): host-level rows only.
    const broad = (await discoveryMode()) === 'broad'
    const { state: next, outcome } = await S.uploadOnce({
      fetchImpl: fetch, sign: (bytes) => globalThis.BrowserKey.sign(bytes), subtle: crypto.subtle,
      device, state: { ...state, last_attempt_at: Date.now(), receipts_acked: store[RECEIPT_KEY] },
      receipts: { all: store[globalThis.ShieldReceipts.KEY], acked: store[RECEIPT_KEY], signedBytes: globalThis.ShieldReceipts.signedBytes }, localCounts: store[STATS.KEY], tiers: RULE_TIERS,
      accountStore: store[globalThis.ShieldAccountStore.KEY], validateAccount: globalThis.ShieldAccountStore.validate,
      anchors: { all: store[globalThis.RekorAnchor.ANCHORS_KEY], ackedAt: state.anchors_acked_at },
      now: Date.now(), save, recheck,
    })
    // Toggled or disconnected while the request was out: that choice wins over this answer.
    if (!(await stillCurrent())) return 'off'
    if (outcome === 'resumed') {
      // Monitoring is on again: like sharing turned back on, nothing from the unmonitored time is sent. Receipts
      // made meanwhile fold into one gap (the chain continues), and account rows read meanwhile are dropped.
      accountEpoch++
      await chrome.storage.local.remove([globalThis.ShieldAccountStore.KEY])
      try { await globalThis.ShieldReceipts.foldUnsent(store[RECEIPT_KEY], receiptDeps()) } catch { /* a record, not a dependency */ }
      next.last_attempt_at = 0
    }
    await save(next)
    if (outcome === 'not_licensed') await noteMonitoring('off')
    else if (next.monitoring === 'on') await noteMonitoring('on')
    // Then the policy-version acknowledgement (browser-sync.js stopAckOnce): its own upload and its own fields.
    let after = next
    try {
      const a = await S.stopAckOnce({ fetchImpl: fetch, sign: (bytes) => globalThis.BrowserKey.sign(bytes), subtle: crypto.subtle,
        device, state: next, now: Date.now() })
      if (a.outcome !== 'nothing' && (await stillCurrent())) {
        after = { ...next, stop_acked_version: a.state.stop_acked_version, stop_ack_pending: a.state.stop_ack_pending,
          stop_ack_outcome: a.state.stop_ack_outcome,
          stop_ack_retry_at: a.state.stop_ack_retry_at, stop_ack_level: a.state.stop_ack_level, stop_ack_device_id: a.state.stop_ack_device_id }
        await save(after)
      }
    } catch { /* tried again on the next round */ }
    // Then, on its own, the spotted sites (browser-sync.js discoveredOnce): its outcome never touches the counts' state.
    if (broad) {
      try {
        const d = await S.discoveredOnce({ fetchImpl: fetch, sign: (bytes) => globalThis.BrowserKey.sign(bytes), subtle: crypto.subtle,
          device, state: after, discovered: DISC.wireRows(store[DISC.STORE_KEY]), localDay: DISC.localDay, now: Date.now() })
        if (d.outcome !== 'nothing' && (await stillCurrent())) {
          await save({ ...after, discovered_sent: d.state.discovered_sent, discovered_hold_until: d.state.discovered_hold_until,
            discovered_inflight: d.state.discovered_inflight })
        }
      } catch { /* tried again on the next tick */ }
    }
    if (Number.isSafeInteger(next.receipts_acked) && next.receipts_acked !== store[RECEIPT_KEY]) {
      await chrome.storage.local.set({ [RECEIPT_KEY]: next.receipts_acked })
    }
    return outcome
  } catch { return 'retry' } finally { browserSyncBusy = false }
}

// The link job (link-job.js) with this worker's own pieces: the Shield check, the pairing secret and the
// browser's own key. Only the workspace, the Coriqo address and the share box come from the page.
function linkComputer(msg) {
  return runLinkJob(msg).then(async (r) => {
    // Awaiting approval for the Coriqo address: wait here, not in the page, so it links whenever they allow it.
    if (r?.code === 'host' && r.hostState?.state === 'pending') await startLinkWait(msg)
    else await stopLinkWait()
    return r
  })
}
function runLinkJob(msg) {
  return globalThis.CoriqoLinkJob.run(linkDeps(), linkOpts(msg))
}
function linkOpts(msg) {
  return {
    base: typeof msg.base === 'string' ? msg.base : '',
    tenant: typeof msg.tenant === 'string' && globalThis.CoriqoLink.isTenantSlug(msg.tenant) ? msg.tenant : undefined,
    share: typeof msg.share === 'boolean' ? msg.share : undefined,
    move: msg.move === true,
  }
}
function linkDeps() {
  return {
    chrome, fetch: fetch.bind(globalThis), crypto, platform: navigator.platform,
    policyEnabled: async () => {
      let raw = {}
      try { raw = (await chrome.storage.managed?.get(null)) || {} } catch { /* none */ }
      return globalThis.CoriqoLink.linkPolicy(raw).enabled
    },
    checkServer: async () => {
      const endpoint = await getEndpoint()
      const r = await checkServer(endpoint).catch(() => ({ state: 'unreachable' }))
      if (r.state === 'ok' || r.state === 'paired') refreshPolicy(endpoint, { verified: true })
      return { ...r, endpoint }
    },
    pairSecret: () => currentPairSecret().catch(() => null),
    browser: (m) => handleBrowserLink(m),
  }
}

// A link waiting for this computer's administrator to allow the Coriqo address (CoriqoLinkJob.waitNext): an alarm
// every half minute (the shortest) checks again, so it links whenever they allow it, page open or not.
const LINK_WAIT_ALARM = 'coriqo-link-wait'
async function startLinkWait(msg) {
  const J = globalThis.CoriqoLinkJob
  const L = globalThis.CoriqoLink
  const opts = linkOpts(msg)
  const prior = (await chrome.storage.local.get(J.WAIT_KEY))[J.WAIT_KEY]
  await chrome.storage.local.set({ [J.WAIT_KEY]: J.waitRecord(opts, prior), [L.PENDING_LINK_KEY]: { workspace: opts.tenant || null, at: Date.now() } })
  chrome.alarms?.create(LINK_WAIT_ALARM, { periodInMinutes: 0.5 })
}
async function stopLinkWait() {
  chrome.alarms?.clear(LINK_WAIT_ALARM)
  await chrome.storage.local.remove([globalThis.CoriqoLinkJob.WAIT_KEY, globalThis.CoriqoLink.PENDING_LINK_KEY])
}
let linkWaitBusy = false
async function linkWaitTick() {
  if (linkWaitBusy) return
  linkWaitBusy = true
  try {
    const J = globalThis.CoriqoLinkJob
    const next = await J.waitNext(linkDeps())
    if (next.action === 'stop') return await stopLinkWait()
    if (next.action === 'denied' || next.action === 'managed') {
      await stopLinkWait()
      return await chrome.storage.local.set({ [J.JOB_KEY]: { state: 'failed', code: 'host', text: next.text, tenant: next.wait.tenant || null, at: Date.now() } })
    }
    if (next.action !== 'link') return
    const r = await linkComputer({ base: next.wait.base, tenant: next.wait.tenant, share: next.wait.share })
    // Allowed while no one was watching: say so, the way the join page's close does.
    if (r?.ok) {
      try {
        chrome.notifications?.create(JOIN_DONE_NOTE, {
          type: 'basic', iconUrl: chrome.runtime.getURL('icons/icon128.png'), title: "You're all set",
          message: `Your administrator allowed it: this computer is connected to ${globalThis.CoriqoLink.workspaceName(r.link?.tenant || next.wait.tenant)}.`,
        })
      } catch { /* no notification: the extension still shows Connected */ }
    }
  } catch { /* the next tick asks again */ } finally { linkWaitBusy = false }
}

async function handleBrowserLink(msg) {
  const S = globalThis.BrowserSync
  const K = globalThis.BrowserKey
  const store = await chrome.storage.local.get([BROWSER_DEVICE_KEY, BROWSER_SHARE_KEY, BROWSER_STATE_KEY, PIN_KEY])
  const device = store[BROWSER_DEVICE_KEY] || null
  const state = store[BROWSER_STATE_KEY] || {}
  const managed = await managedBrowserSync()
  switch (msg.type) {
    case 'agent.browserLinkStatus': {
      const shield = !!store[PIN_KEY] || await shieldAnswers()
      return { shield, device: device ? { tenant: device.tenant } : null, share: S.sharePolicy(managed, store[BROWSER_SHARE_KEY]),
        stopped: state.stopped || null, lastOkAt: state.last_ok_at || null, lastError: state.last_error || null,
        paused: state.paused || null }
    }
    case 'agent.browserMonitoringRecheck': {
      // The popup opened while this computer is not monitored: ask Coriqo again now (at most once a minute),
      // through Shield when it is here (it polls Coriqo itself), else this browser's own policy round.
      const K = globalThis.CoriqoLink.MONITORING_KEY
      const before = (await chrome.storage.local.get(K))[K]
      if (before?.state === 'off') {
        if (await desktopShieldPresent()) await refreshPolicy(await getEndpoint())
        else await browserSyncTick({ force: true, recheck: true })
      }
      return { ok: true, monitoring: ((await chrome.storage.local.get(K))[K] || {}).state || null }
    }
    case 'agent.browserKey': {
      // Only for a browser with no desktop Shield: with one, the Shield's key is the device key.
      if (await desktopShieldPresent()) return { error: 'shield_present' }
      if (device && state.stopped === 'disconnected') {
        // Removed in Coriqo: a fresh link gets a fresh key and starts over.
        await K.forget()
        await chrome.storage.local.remove([BROWSER_DEVICE_KEY, BROWSER_STATE_KEY])
      }
      return { public_key_hex: await K.publicKeyHex() }
    }
    case 'agent.browserProof': {
      if (await desktopShieldPresent()) return { error: 'shield_present' }
      const hex = await K.publicKeyHex()
      return { public_key_hex: hex, signature: await K.sign(S.proofMessage(msg.nonce, msg.tenant, hex)) }
    }
    case 'agent.browserReleaseProof': {
      // Moving this browser from workspace `from` (link-job.js): sign Coriqo's release message with this browser's
      // key. Hex, as the release route takes it.
      if (await desktopShieldPresent()) return { error: 'shield_present' }
      if (!device) return { error: 'not_linked' }
      const hex = await K.publicKeyHex()
      const sig = await K.sign(S.releaseMessage(msg.nonce, msg.from, hex))
      const raw = atob(String(sig).replace(/^ed25519:/, ''))
      return { public_key_hex: hex, signature_hex: Array.from(raw, (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('') }
    }
    case 'agent.browserReleased': {
      // The old workspace gave up its place and revoked this key there: forget the key and the device, so the new
      // workspace (and any later move back) gets a fresh key, and nothing more is sent under the old link.
      if (await desktopShieldPresent()) return { error: 'shield_present' }
      await K.forget()
      await chrome.storage.local.remove([BROWSER_DEVICE_KEY, BROWSER_STATE_KEY, globalThis.CoriqoLink.MONITORING_KEY])
      await ensureBrowserSyncAlarm()
      return { ok: true }
    }
    case 'agent.browserRedeem': {
      if (await desktopShieldPresent()) return { error: 'shield_present' }
      const base = globalThis.CoriqoLink.checkBase(msg.base)
      if (base.startsWith('http:') && chrome.runtime.getManifest().update_url) return { error: 'bad_base' }
      const hex = await K.publicKeyHex()
      const got = await S.redeem({ fetchImpl: fetch, base, token: msg.token, publicKeyHex: hex })
      await restore()
      const counts = (await chrome.storage.local.get(STATS.KEY))[STATS.KEY]
      // A new link starts a new receipt chain: nothing decided before it is sent, and Coriqo sees seq 0.
      await globalThis.ShieldReceipts.reset(receiptDeps())
      // A new link never sends the account rows read under the old one.
      accountEpoch++
      rekorEpoch++
      await chrome.storage.local.remove([RECEIPT_KEY, globalThis.ShieldAccountStore.KEY, globalThis.RekorAnchor.ANCHORS_KEY, globalThis.RekorAnchor.STATE_KEY])
      await chrome.storage.local.set({
        [BROWSER_DEVICE_KEY]: { base, device_id: got.device_id, tenant: got.tenant_slug || String(msg.tenant || ''), public_key_hex: hex, at: Date.now() },
        [BROWSER_SHARE_KEY]: { on: msg.share === true }, // only a box the person saw ticked; the administrator's setting, if any, still wins
        // Counted before this link is never sent: sharing starts from now.
        [BROWSER_STATE_KEY]: { sent: S.snapshot(counts, RULE_TIERS) },
      })
      await ensureBrowserSyncAlarm()
      const outcome = await browserSyncTick({ force: true })
      return { ok: true, outcome }
    }
    case 'agent.browserSetShare': {
      if (S.sharePolicy(managed, null).locked) return { error: 'set by your administrator' }
      const on = msg.on === true
      const patch = { [BROWSER_SHARE_KEY]: { on }, [BROWSER_STATE_KEY]: { ...state, gen: (state.gen || 0) + 1 } }
      if (on && device) {
        // Turned back on: nothing from while it was off is sent, and a stop by the admin is asked again.
        const counts = (await chrome.storage.local.get(STATS.KEY))[STATS.KEY]
        const stopped = state.stopped === 'disconnected' ? 'disconnected' : null
        // Account rows read while sharing was off are not sent either.
        accountEpoch++
        await chrome.storage.local.remove([globalThis.ShieldAccountStore.KEY])
        // Receipts made while sharing was off are folded into one gap, so none of them is sent and the chain continues.
        try {
          // A batch that was in flight may have been stored by Coriqo without the answer arriving: keep those rows unfolded.
          const a = (await chrome.storage.local.get(RECEIPT_KEY))[RECEIPT_KEY]
          const inflight = state.inflight && Array.isArray(state.inflight.receipts) && state.inflight.receipts.length ? state.inflight.receipts[state.inflight.receipts.length - 1].seq : -1
          await globalThis.ShieldReceipts.foldUnsent(Math.max(Number.isSafeInteger(a) ? a : -1, Number.isSafeInteger(inflight) ? inflight : -1), receiptDeps())
        } catch { /* a record, not a dependency */ }
        patch[BROWSER_STATE_KEY] = { ...patch[BROWSER_STATE_KEY], sent: S.snapshot(counts, RULE_TIERS), inflight: null, stopped, last_attempt_at: 0 }
      }
      await chrome.storage.local.set(patch)
      return { ok: true }
    }
    default:
      return { error: 'unknown' }
  }
}

/*
 * Rekor anchoring of the receipt chain head (rekor-anchor.js), for a browser with no Shield app: with Shield, Shield
 * anchors. Off until the person turns it on in Settings, which asks for the optional rekor.sigstore.dev permission;
 * an administrator can force it off with the managed `rekor_anchor: "off"`, or on with `"on"` (the setting
 * an organization uses to make it on by default; the person then grants the permission once from Settings). The alarm is hourly; runOnce sends at
 * most once a day and only when the chain grew. Nothing here blocks or delays anything else.
 */
const REKOR_ALARM = 'rekor-anchor'
async function managedRekor() {
  try { return (await chrome.storage.managed.get(['rekor_anchor']))?.rekor_anchor } catch { return undefined }
}
async function rekorPermission() {
  try { return await grantedExactly(globalThis.RekorAnchor.ORIGIN) } catch { return false }
}
async function ensureRekorAlarm() {
  try {
    const choice = (await chrome.storage.local.get(globalThis.RekorAnchor.CHOICE_KEY))[globalThis.RekorAnchor.CHOICE_KEY]
    const managed = await managedRekor()
    if (managed === 'on' || (choice?.on === true && managed !== 'off')) chrome.alarms?.create(REKOR_ALARM, { periodInMinutes: 60 })
    else chrome.alarms?.clear(REKOR_ALARM)
  } catch { /* the next start tries again */ }
}

let rekorBusy = false
async function rekorTick() {
  if (rekorBusy) return null
  rekorBusy = true
  try {
    await restore()
    const A = globalThis.RekorAnchor
    const store = await chrome.storage.local.get([A.CHOICE_KEY, A.STATE_KEY, globalThis.ShieldReceipts.KEY])
    const choice = store[A.CHOICE_KEY]
    const managed = await managedRekor()
    // Cheap gates first: no Shield probe unless everything else says go.
    const pre = A.decide({ managed, choice, permission: await rekorPermission(), consent: consentOn, shield: false,
      headSeq: 0, state: {}, now: Date.now() })
    if (pre !== 'go') return pre
    const shield = await desktopShieldPresent()
    const epoch = rekorEpoch
    const { outcome, state, anchor } = await A.runOnce({
      rows: store[globalThis.ShieldReceipts.KEY], state: store[A.STATE_KEY],
      gate: { managed, choice, permission: true, consent: consentOn, shield }, now: Date.now(), subtle: crypto.subtle,
      publicKeyHex: () => globalThis.BrowserKey.publicKeyHex(), signWithBrowserKey: (b) => globalThis.BrowserKey.sign(b),
      getAnchorKey: () => A.anchorKey(), fetchImpl: fetch,
    })
    if (outcome !== 'anchored' && outcome !== 'retry') return outcome
    // Capture turned off, or the browser relinked, while the request was out: the chain it
    // anchored is gone, so neither its anchor nor its state is written back.
    if (!consentOn || epoch !== rekorEpoch) return 'stale'
    const patch = { [A.STATE_KEY]: state }
    if (anchor) patch[A.ANCHORS_KEY] = A.addAnchor((await chrome.storage.local.get(A.ANCHORS_KEY))[A.ANCHORS_KEY], anchor)
    await chrome.storage.local.set(patch)
    return outcome
  } catch { return 'retry' } finally { rekorBusy = false }
}

/* The file `coriqo-verify receipts` reads (docs/extension-receipts.md, "Getting the file"). */
async function exportReceipts() {
  const anchors = (await chrome.storage.local.get(globalThis.RekorAnchor.ANCHORS_KEY))[globalThis.RekorAnchor.ANCHORS_KEY]
  const file = {
    kind: 'byoai.extension_receipts.v1',
    browser_public_key: await globalThis.BrowserKey.publicKeyHex(),
    receipts: await globalThis.ShieldReceipts.list(),
  }
  if (Array.isArray(anchors) && anchors.length) file.rekor_anchors = anchors
  return file
}

async function handleRekor(msg) {
  const A = globalThis.RekorAnchor
  const managed = await managedRekor()
  if (msg.type === 'agent.setRekorAnchor') {
    if (managed === 'off' || managed === 'on') {
      // The switch is the administrator's; the page may still have just got the permission.
      if (!(managed === 'on' && msg.on === true)) return { error: 'set by your administrator' }
    } else await chrome.storage.local.set({ [A.CHOICE_KEY]: { on: msg.on === true } })
    await ensureRekorAlarm()
    if (msg.on === true) rekorTick()
  }
  const store = await chrome.storage.local.get([A.CHOICE_KEY, A.STATE_KEY, A.ANCHORS_KEY])
  const state = store[A.STATE_KEY] || {}
  const anchors = Array.isArray(store[A.ANCHORS_KEY]) ? store[A.ANCHORS_KEY] : []
  return {
    managedOff: managed === 'off', managedOn: managed === 'on',
    on: managed === 'on' || store[A.CHOICE_KEY]?.on === true, permission: await rekorPermission(),
    shield: !!(await chrome.storage.local.get(PIN_KEY))[PIN_KEY], anchors: anchors.length,
    lastAt: Number.isFinite(state.last_at) ? state.last_at : null, lastError: state.last_error || null,
  }
}

// Content scripts can't watch chrome.storage.local themselves (TRUSTED_CONTEXTS): changes to the keys they
// may read are passed to every tab, filtered the same way as a read.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return
  const mine = globalThis.ShieldStorageGate.filterChanges(changes)
  if (!mine) return
  chrome.tabs.query({}).then((tabs) => {
    for (const t of tabs) {
      if (t.id == null) continue
      chrome.tabs.sendMessage(t.id, { type: 'cs.storage.changed', changes: mine }).catch(() => { /* no content script there */ })
    }
  }, () => {})
})
