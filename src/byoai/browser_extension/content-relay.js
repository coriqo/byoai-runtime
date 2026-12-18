/**
 * Coriqo Shield — page-world event relay (isolated world).
 *
 * The page-world capture (content.js, "world": "MAIN") can't call
 * chrome.runtime, and this isolated world can't see the page's fetch. The
 * CustomEvent bridge joins them: relay what the page capture emits into
 * capture rows for the service worker, and pass the user's choice and
 * Shield's mode the other way, so the page capture knows whether to replace
 * personal details. It runs at document_start, before the page's first send.
 *
 * After the extension is reloaded or updated, old content scripts keep
 * running in already-open tabs with no extension behind them ("extension
 * context invalidated"). Every chrome.runtime call here is guarded so that
 * state degrades to doing nothing and a page reload fixes it — it never
 * throws into the host page's console.
 */
(function () {
  'use strict'

  function send(row) {
    try {
      chrome.runtime.sendMessage({ type: 'agent.capture', row }, () => {
        void chrome.runtime.lastError // channel closed without a reply is fine
      })
    } catch {
      // Context invalidated (extension reloaded): stop touching chrome.*.
      disable()
    }
  }

  // chrome.storage.local is closed to content scripts (the worker sets TRUSTED_CONTEXTS): what this script
  // may read or write goes through the worker, which answers with its allowlisted keys only (storage-gate.js).
  const getStored = (keys, cb) => chrome.runtime.sendMessage({ type: 'cs.storage.get', scope: 'relay', keys },
    (r) => { void chrome.runtime.lastError; cb((r && r.values) || {}) })
  const setStored = (values) => chrome.runtime.sendMessage({ type: 'cs.storage.set', scope: 'relay', values },
    () => void chrome.runtime.lastError)

  let disabled = false
  // The key/click fallback's state (see maybeSend); up here because
  // disable() can run before the rest of this script has.
  // Enter and a click within this long are one send.
  const ONE_SEND_MS = 1500
  // How long the fallback row waits for the page capture to report the same
  // send before it is filed. Generous, since a slow page may start its fetch
  // late; a websocket-only send is just noted a few seconds later.
  const FETCH_WAIT_MS = 5000
  let lastSend = 0
  let lastFetchSend = 0
  let pendingFallback = null
  // Nothing is forwarded until the user has agreed on the welcome page. The
  // background worker checks again; this keeps the page-world facts from even
  // leaving this script while capture is off.
  // null until the stored choice has been read. A send in those first moments
  // is held (a few at most) rather than lost, then kept or dropped once known.
  let consented = null
  const held = []
  const announce = () => chrome.runtime.sendMessage({ type: 'agent.pageWatched' }, () => void chrome.runtime.lastError)
  const settle = (value) => {
    consented = value?.version === globalThis.SHIELD_CONSENT_VERSION
    if (consented) held.splice(0).forEach(send); else held.length = 0
    tellPage()
  }

  /*
   * The page-world capture decides whether to replace personal details from
   * what it hears here: the user's choice and Shield's policy, which the
   * service worker saves under `shield_policy` only after the paired Shield
   * proved itself. A string, because objects don't cross between worlds.
   */
  let policy = null
  let toPage = null
  const RULES = window.__shieldRules
  const core = window.__shieldCore // this world's own copy: the page can't reach it
  const sites = (window.__shieldSites && window.__shieldSites.sites) || []
  const found = sites.find((x) => Array.isArray(x.hosts) && x.hosts.includes(location.host)) ||
    { compose: [], send: [], upload: [] }
  // A copy, so an admin's selectors (below) never touch the shared profile.
  const site = { ...found, compose: [...(found.compose || [])], send: [...(found.send || [])] }
  const baseCompose = [...site.compose]
  const baseSend = [...site.send]
  // An admin-added site is on unless Shield's app toggles say it is off; the
  // admin's own selectors go before the generic ones, and only for this host.
  const isExtra = found.optional === true
  function applyExtra() {
    if (!isExtra) { applyProfile(); return }
    const mine = (policy && Array.isArray(policy.extra_sites) ? policy.extra_sites : [])
      .find((x) => x && x.host === location.host)
    site.compose.splice(0, site.compose.length, ...((mine && mine.compose) || []), ...baseCompose)
    site.send.splice(0, site.send.length, ...((mine && mine.send) || []), ...baseSend)
  }
  // A covered app's profile from Shield's policy: its selectors go after the built-in
  // ones, so a profile can add a way to find the box but never remove one.
  let profilesOf = null
  let profiles = {}
  function profileFor(app) {
    // Cleaned once per policy (site-profiles.js, loaded before this file).
    if (profilesOf !== policy) {
      const SP = globalThis.ShieldSiteProfiles
      profiles = SP && policy ? SP.clean(policy.site_profiles) : {}
      profilesOf = policy
    }
    return profiles[app] || { compose: [], send: [], chat_paths: [] }
  }
  function applyProfile() {
    const prof = profileFor(site.app)
    site.compose.splice(0, site.compose.length, ...baseCompose, ...prof.compose.filter((s) => !baseCompose.includes(s)))
    site.send.splice(0, site.send.length, ...baseSend, ...prof.send.filter((s) => !baseSend.includes(s)))
  }
  const gateApp = site.app
  let cfg = { consented: false, mode: 'redact', apps: null, paused: [], actions: {}, files: {} }
  const eng = gateApp && RULES && core && core.engine(RULES, () => cfg)
  // Why the gate did or didn't act, readable from the page for support (no text,
  // no rule matches: a state word only).
  let gateInfo = { state: '', via: '', kind: '', at: 0 } // what the popup's page check reports
  const diag = (s, kind) => {
    gateInfo = { state: s, via: gateInfo.via, kind: kind || gateInfo.kind, at: Date.now() }
    try { document.documentElement.setAttribute('data-shield-gate', s) } catch { /* no DOM yet */ }
  }
  diag(eng ? 'ready' : `off:${!gateApp ? `no-site:n=${sites.length}:h=${location.host}:top=${window === window.top}:g=${typeof window.__shieldSites}` : !RULES ? 'no-rules' : !core ? 'no-core' : 'no-engine'}`)
  const localWaiters = new Map()
  var gateListeners = null // eslint-disable-line no-var -- read by disable(), which can run first
  let bypass = false // one-shot: set only around the gate's own re-dispatch
  let pendingBar = false
  let lastDec = null
  let stopKeyUntil = 0 // a stopped Enter keydown: its keypress and keyup are stopped too
  let lastPointer = null

  // Apps the person paused from the popup (key -> until). A pause never applies in an install an
  // administrator manages or a browser linked to a Coriqo workspace, even one started before that.
  let paused = {}
  let pauseTimer = null
  let pauseBlocked = true // until both reads below have answered
  function activePaused() {
    if (pauseBlocked) return []
    const now = Date.now()
    return Object.keys(paused).filter((k) => /^[a-z0-9_-]{1,40}$/.test(k) && Number(paused[k]) > now)
  }
  function setPaused(v) {
    paused = v && typeof v === 'object' ? v : {}
    clearTimeout(pauseTimer)
    const next = Math.min(...Object.values(paused).map(Number).filter((t) => t > Date.now()))
    if (Number.isFinite(next)) pauseTimer = setTimeout(() => tellPage(), next - Date.now() + 500)
  }
  async function checkPauseBlocked() {
    let managed = {}, link = null
    try { managed = (await chrome.storage.managed.get(null)) || {} } catch { /* none */ }
    try { link = await new Promise((resolve) => getStored(['coriqo_link'], (v) => resolve(v.coriqo_link))) } catch { /* keep blocked */ return }
    pauseBlocked = Object.keys(managed).length > 0 || !!link
    tellPage()
  }
  // The firm's register entry for this page's app, from the signed policy (shield-register.js), or null. Only the
  // action goes to the engine and the page world; the reason and the decider's name stay here, for the card.
  function registerNow() {
    try { return globalThis.ShieldRegister ? globalThis.ShieldRegister.decide({ consented: consented === true, policy, app: site.app || '', host: location.host }) : null } catch { return null }
  }
  // The administrator's block for this page's app (ESP-5), from the signed policy: only the fact crosses to the page world.
  // The cleaned card ({name, title, text}) or null; callers read it once and use the same answer for the page and the card.
  function blockedNow() {
    try { return consented === true && globalThis.ShieldRegister ? globalThis.ShieldRegister.blockedCard(policy, site.app || '') : null } catch { return null }
  }
  function registerLockedNow() {
    try { return !!globalThis.ShieldRegister && globalThis.ShieldRegister.registerLocked(policy, registered) } catch { return !!registered }
  }
  let blocked = null // blockedNow() and registerNow(), worked out once per syncCfg and shared with tellPage
  let registered = null
  let locked = false // registerLockedNow(), worked out on every sync even when there is no engine
  function syncCfg() {
    applyExtra()
    blocked = blockedNow()
    registered = registerNow()
    locked = registerLockedNow()
    if (!eng) return
    cfg = {
      consented: consented === true,
      mode: ['observe', 'redact', 'block'].includes(policy && policy.mode) ? policy.mode : 'redact',
      apps: policy && policy.apps && typeof policy.apps === 'object' ? policy.apps : null,
      paused: activePaused(),
      actions: eng.cleanActions(policy && policy.actions),
      files: eng.cleanFiles(policy && policy.files),
      firm_rules: policy && policy.firm_rules && typeof policy.firm_rules === 'object' ? policy.firm_rules : null,
      register_app: registered ? { action: registered.action } : null,
      // A page of an app on the register is governed whatever `apps` says, unless the signed policy carries the exception.
      register_locked: locked,
      blocked_app: !!blocked,
    }
  }
  const firmActive = () => Array.isArray(policy?.firm_rules?.rules) && policy.firm_rules.rules.length > 0
  function tellPage() {
    syncCfg()
    if (!toPage) return
    toPage.postMessage({ t: 'config', consented: consented === true, mode: policy?.mode,
      apps: policy?.apps ?? null, paused: locked ? [] : activePaused(), chat_paths: isExtra ? [] : profileFor(site.app).chat_paths, actions: policy?.actions ?? null, files: policy?.files ?? null,
      // Only that firm rules exist. The rules themselves (key, names, reasons, terms) stay in this world: the page
      // asks over the private port for a verdict (onFirm) and never holds the digests.
      firm: firmActive(),
      register_app: registered ? { action: registered.action } : null,
      register_locked: locked,
      blocked_app: !!blocked })
  }
  /*
   * One private MessageChannel to the page-world capture, transferred in a
   * single message now, at document_start, before page scripts run (content.js
   * is listed first and is already listening). A page can't send config or
   * warn answers on it: it never holds this end.
   */
  try {
    const channel = new MessageChannel()
    toPage = channel.port1
    toPage.onmessage = (ev) => {
      if (ev.data && ev.data.t === 'warn') onWarn(ev.data)
      else if (ev.data && ev.data.t === 'firm') onFirm(ev.data)
      else if (ev.data && ev.data.t === 'firm-files') onFirmFiles(ev.data)
      else if (ev.data && ev.data.t === 'notice') onNotice({ ...ev.data, masked: false }) // "masked" is only this file's to claim
      // A request row plus its message, so the service worker can have Shield hash
      // it (envelope v2 text_hmac). The text rides only in memory, as hash_text,
      // and the worker strips it before anything is queued or stored.
      else if (ev.data && ev.data.t === 'capture' && ev.data.row && ev.data.row.kind === 'browser.chat.request') {
        const text = typeof ev.data.text === 'string' ? ev.data.text : ''
        onCapture({ detail: text ? { ...ev.data.row, hash_text: text } : ev.data.row })
      }
    }
    window.postMessage('shield-agent-port', '*', [channel.port2])
  } catch { toPage = null }

  try {
    getStored(['consent', 'shield_policy', 'paused_apps'], (v) => {
      policy = v?.shield_policy ?? null
      setPaused(v?.paused_apps)
      checkPauseBlocked()
      settle(v?.consent)
      announce()
      refreshNudge()
      soonRegister()
    })
    chrome.storage.onChanged.addListener((changes, area) => { if (area === 'managed') checkPauseBlocked() })
    // The local keys this script reads, as the worker passes their changes on (filtered to the same allowlist).
    chrome.runtime.onMessage.addListener((msg, sender) => {
      if (!msg || msg.type !== 'cs.storage.changed' || sender.id !== chrome.runtime.id || sender.tab) return
      const changes = msg.changes || {}
      if (changes.shield_policy) { policy = changes.shield_policy.newValue ?? null; tellPage() }
      if (changes.paused_apps) { setPaused(changes.paused_apps.newValue); tellPage() }
      if (changes.coriqo_link) checkPauseBlocked()
      if (changes.shield_policy || changes.account_rows || changes.nudge_dismissed) refreshNudge()
      if (changes.shield_policy) soonRegister()
      if (!changes.consent) return
      settle(changes.consent.newValue)
      refreshNudge()
      soonRegister()
      announce() // so this tab's badge follows the choice without a reload
    })
  } catch { disable() }

  // Sent now if the choice is known to be yes, held (a few) while it is unknown.
  function forward(row) {
    if (consented === null) { if (held.length < 5) held.push(row) } else if (consented) send(row)
  }

  function onCapture(ev) {
    const row = ev.detail
    mergeFirm(row)
    if (row && row.kind && !disabled && consented !== false) {
      // The page capture saw this send, so the key/click fallback for the
      // same send is not a second message.
      if (row.kind === 'browser.chat.request') noteSend()
      forward(row)
    }
  }
  function disable() {
    disabled = true
    window.removeEventListener('shield-agent-capture', onCapture)
    // Tell the page first, so sends it is holding go redacted rather than wait.
    try { toPage && toPage.postMessage({ t: 'relay-closed' }) } catch { /* already closed */ }
    const closing = toPage
    toPage = null
    for (const w of bars.values()) w.finish('cancelled')
    try { closing && closing.close() } catch { /* already closed */ }
    clearTimeout(pendingFallback)
    document.removeEventListener('keydown', onKey, true)
    document.removeEventListener('click', onClick, true)
    removeGate()
  }

  window.addEventListener('shield-agent-capture', onCapture)

  /*
   * The warn bar. The page capture holds a send and asks for it here; the
   * bar lives in a closed Shadow DOM (the page's CSS and scripts can't
   * restyle or click it) and shows human names for the rules, never the
   * matched text: it may be screenshotted. (The one card with message text,
   * the copy prompt, shows only the masked version.) Labels arrive from the page, which
   * can be forged, so only names in RULE_LABEL become text; anything else
   * reads as "sensitive data".
   */
  const RULE_LABEL = {
    anthropic_key: 'an Anthropic API key', openai_key: 'an OpenAI API key',
    aws_access_key: 'an AWS access key', github_token: 'a GitHub token',
    slack_token: 'a Slack token', google_api_key: 'a Google API key',
    stripe_key: 'a Stripe key', private_key_block: 'a private key',
    jwt: 'a JSON web token', conn_string: 'a database URL with a password',
    bearer: 'a bearer token', credential_assign: 'a password or key assignment',
    emails: 'an email address', cards: 'a card number', phone_numbers: 'a phone number',
    core_missing: "a check Shield couldn't run", unchecked: "content Shield couldn't read in full", register_app: 'an app your firm restricts', blocked_app: 'an app your administrator blocked',
    ssn_like: 'a social security number', wallets: 'a crypto wallet address', iban: 'an IBAN',
  }
  // A firm rule's own name and reason, from the signed policy this script holds (never from the page's label, which
  // only names the rule by id). No match text exists here to show.
  const firmRule = (n) => (typeof n === 'string' && /^fr_[0-9a-f]{8}$/.test(n) && Array.isArray(policy?.firm_rules?.rules)
    ? policy.firm_rules.rules.find((x) => x && x.id === n) || null : null)
  const ruleText = (n) => RULE_LABEL[n] ?? (firmRule(n) ? String(firmRule(n).name).slice(0, 80) : 'sensitive data')
  const reasonsOf = (labels) => [...new Set(labels.map((n) => (n === 'register_app' ? registerNow()?.text : firmRule(n)?.reason)).filter((x) => typeof x === 'string' && x))]
    .map((x) => x.slice(0, 240)).slice(0, 2)
  const WARN_MS = 60_000
  /*
   * Firm rules are checked here, not in the page. The page sends the string leaves of one outgoing body over the
   * private port; the answer is only what to do (go, block, cancel) and, when the rules redacted something, the
   * leaves with placeholders. No key, rule name, reason or term crosses. The record's firm flags (rule ids) are
   * kept here and added to the request row when it passes through onCapture, matched by send_id.
   */
  const firmNotes = new Map()
  function noteFirm(id, flags, redactions) {
    if (firmNotes.size >= 32) firmNotes.delete(firmNotes.keys().next().value)
    firmNotes.set(id, { flags, redactions })
  }
  function mergeFirm(row) {
    const n = row && typeof row.send_id === 'string' && firmNotes.get(row.send_id)
    if (!n) return
    firmNotes.delete(row.send_id)
    row.flags = [...new Set([...(Array.isArray(row.flags) ? row.flags : []), ...n.flags])]
    if (n.redactions.length) row.redactions = [...new Set([...(Array.isArray(row.redactions) ? row.redactions : []), ...n.redactions])].sort()
  }
  const FIRM_MAX_LEAVES = 20000
  async function onFirm(req) {
    const id = req && req.id
    if (typeof id !== 'string' || id.length > 64) return
    const reply = (r) => { try { toPage && toPage.postMessage({ t: 'firm-result', id, ...r }) } catch { /* page gone */ } }
    const texts = Array.isArray(req.texts) ? req.texts : null
    // Nothing to check against, or a request that is not shaped as asked: no engine means no verdict, so stop.
    if (!texts || texts.length > FIRM_MAX_LEAVES || !texts.every((t) => typeof t === 'string')) return reply({ action: 'block' })
    if (!firmActive()) return reply({ action: 'go' })
    if (!eng || !cfg.consented) return reply({ action: 'block' })
    try {
      const hits = eng.firmHits(texts.join('\n'))
      const top = hits.reduce((m, h) => Math.max(m, eng.ORDER[h.action]), 0)
      const unId = (n) => n.replace(/^timeout:/, '')
      const flags = hits.map((h) => `firm:${h.name}`)
      const named = (a) => [...new Set(hits.filter((h) => h.action === a).map((h) => unId(h.name)))]
      if (top === eng.ORDER.block) {
        noteFirm(id, flags, [])
        onNotice({ message: true, labels: named('block'), verdict: 'blocked', masked: false })
        return reply({ action: 'block' })
      }
      let choice = 'redacted'
      if (top === eng.ORDER.warn) {
        choice = await askLocal(named('warn'))
        if (choice === 'cancelled') { noteFirm(id, flags, []); return reply({ action: 'cancel' }) }
      }
      // Send anyway skips only the warned hits: redact-tier ones still go.
      const names = new Set(hits.filter((h) => h.action === 'redact' || (h.action === 'warn' && choice !== 'sent')).map((h) => h.name))
      const hit = new Set()
      let out = texts
      if (names.size) {
        const state = {}
        out = texts.map((t) => eng.redactWithRules(t, names, state, hit))
      }
      // After redaction nothing the rules must act on may remain: a rule that could not be checked in time, or whose
      // match the redaction did not remove, stops the send (a warned hit the person chose to send stays).
      const left = eng.firmHits(out.join('\n')).filter((h) => h.action === 'block' || h.action === 'redact' || (h.action === 'warn' && choice !== 'sent'))
      noteFirm(id, flags, [...hit])
      if (left.length) {
        onNotice({ message: true, labels: left.map((h) => unId(h.name)), verdict: 'blocked', masked: false })
        return reply({ action: 'block' })
      }
      return reply({ action: 'go', texts: hit.size ? out : null, count: hit.size })
    } catch { return reply({ action: 'block' }) }
  }
  /*
   * Uploads: the page sends each file's decoded text (null where it was not read) and gets back, per file, the firm
   * rule ids that matched and their action. Files are never rewritten, so there is no redaction and no bar here: the
   * page turns the actions into allow, warn (asks) or block like any other rule. No engine or no rules, no answer.
   */
  function onFirmFiles(req) {
    const id = req && req.id
    if (typeof id !== 'string' || id.length > 64) return
    const reply = (r) => { try { toPage && toPage.postMessage({ t: 'firm-files-result', id, ...r }) } catch { /* page gone */ } }
    const texts = Array.isArray(req.texts) ? req.texts : null
    if (!texts || texts.length > 200 || !texts.every((t) => t === null || typeof t === 'string')) return reply({ fail: true })
    if (!firmActive()) return reply({ hits: texts.map(() => []) })
    if (!eng || !cfg.consented) return reply({ fail: true })
    try {
      // A null is a part that could not be read in full: the rules' own answer to that is `unchecked`.
      const hits = texts.map((t) => (t === null ? eng.firmUnchecked() : eng.firmHits(t)).map((h) => ({ name: h.name, action: h.action })))
      return reply({ hits })
    } catch { return reply({ fail: true }) }
  }
  const bars = new Map()
  let barHost = null
  let barBox = null

  function answer(sendId, choice) {
    const local = localWaiters.get(sendId)
    if (local) { localWaiters.delete(sendId); local(choice); return }
    try { toPage && toPage.postMessage({ t: 'warn-result', send_id: sendId, choice }) } catch { /* page gone */ }
  }

  // Light and dark follow the page's scheme. One card layout serves the warn
  // bar and every notice; all text goes in with textContent. Colours are the
  // extension's brand tokens (shield-tokens.css), written out here because a
  // content script can't load that sheet into the page.
  const CARD_CSS = ':host{all:initial}' +
    '.wrap{position:fixed;top:16px;left:50%;transform:translateX(-50%);width:min(440px,calc(100vw - 24px));' +
    'display:flex;flex-direction:column;gap:10px;' +
    'font:13.5px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text",Inter,system-ui,sans-serif;letter-spacing:-.003em;' +
    '-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;' +
    '--bg:rgba(255,255,255,.9);--fg:#1D1D1F;--mut:#5F5F64;--line:rgba(29,29,31,.09);--well:rgba(243,241,235,.75);' +
    '--chip:rgba(29,29,31,.05);--btn:rgba(29,29,31,.055);--btn-h:rgba(29,29,31,.09);' +
    '--action:#0A1834;--action-h:#16294F;--on-action:#fff;--ring:#2447A6;' +
    '--ph:#2447A6;--ph-bg:rgba(36,71,166,.09);--ph-line:rgba(36,71,166,.2);' +
    '--tone:#815411;--halo:rgba(129,84,17,.14);' +
    '--shadow:0 0 0 .5px rgba(0,0,0,.05),0 1px 2px rgba(0,0,0,.04),0 8px 20px -6px rgba(0,0,0,.1),0 24px 48px -16px rgba(0,0,0,.18)}' +
    '@media(prefers-color-scheme:dark){.wrap{--bg:rgba(28,30,35,.88);--fg:#f2f3f5;--mut:#9a9fab;--line:rgba(255,255,255,.09);' +
    '--well:rgba(0,0,0,.22);--chip:rgba(255,255,255,.06);--btn:rgba(255,255,255,.08);--btn-h:rgba(255,255,255,.13);' +
    '--action:#3d7eff;--action-h:#709fff;--on-action:#0b1220;--ring:#709fff;' +
    '--ph:#9dbcff;--ph-bg:rgba(61,126,255,.15);--ph-line:rgba(112,159,255,.28);' +
    '--tone:#e0b15a;--halo:rgba(224,177,90,.16);' +
    '--shadow:0 0 0 .5px rgba(255,255,255,.06),0 1px 2px rgba(0,0,0,.3),0 10px 24px -6px rgba(0,0,0,.45),0 28px 56px -16px rgba(0,0,0,.6)}}' +
    '.card{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:14px;padding:16px 18px;' +
    'box-shadow:var(--shadow);-webkit-backdrop-filter:saturate(180%) blur(20px);backdrop-filter:saturate(180%) blur(20px);' +
    'animation:in .32s cubic-bezier(.2,.9,.25,1)}' +
    '.card.ok{--tone:#1B6A48;--halo:rgba(27,106,72,.14)}.card.stop{--tone:#9B2C24;--halo:rgba(155,44,36,.13)}' +
    '@media(prefers-color-scheme:dark){.card.ok{--tone:#4ad6a0;--halo:rgba(74,214,160,.15)}.card.stop{--tone:#e8857b;--halo:rgba(232,133,123,.16)}}' +
    '@keyframes in{from{opacity:0;transform:translateY(-8px) scale(.985)}to{opacity:1;transform:none}}' +
    '@media(prefers-reduced-motion:reduce){.card,.btn-ico{animation:none!important}button{transition:none!important}}' +
    '.head{display:flex;align-items:center;gap:10px;font-size:14px;font-weight:600;letter-spacing:-.01em}' +
    '.dot{width:7px;height:7px;border-radius:50%;background:var(--tone);box-shadow:0 0 0 4px var(--halo);flex:none;margin:0 2px}' +
    '.body{color:var(--mut);margin-top:6px}.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:12px}' +
    '.chip{background:var(--chip);border:1px solid var(--line);border-radius:999px;padding:2px 10px;font-size:12px}' +
    '.preview{margin-top:12px;background:var(--well);border:1px solid var(--line);border-radius:10px;padding:10px 12px;' +
    'font:12.5px/1.6 ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:0;color:var(--fg);' +
    'white-space:pre-wrap;overflow-wrap:anywhere;max-height:calc(6 * 1.6em);overflow:auto;overscroll-behavior:contain;' +
    'user-select:text;-webkit-user-select:text;cursor:text;scrollbar-width:thin}' +
    '.preview:focus-visible{outline:2px solid var(--ring);outline-offset:2px}' +
    '.ph{color:var(--ph);background:var(--ph-bg);box-shadow:inset 0 0 0 1px var(--ph-line);border-radius:5px;padding:0 4px;' +
    'font-weight:500;-webkit-box-decoration-break:clone;box-decoration-break:clone}' +
    '.acts{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}' +
    'button{font:inherit;font-size:13px;font-weight:500;letter-spacing:-.005em;border:0;border-radius:9px;height:32px;padding:0 14px;' +
    'background:var(--btn);color:var(--fg);cursor:pointer;display:inline-flex;align-items:center;gap:6px;' +
    'transition:background-color .15s ease,transform .1s ease}' +
    'button:hover{background:var(--btn-h)}button:active{transform:scale(.98)}' +
    'button:focus-visible{outline:2px solid var(--ring);outline-offset:2px}' +
    'button.main{background:var(--action);color:var(--on-action)}button.main:hover{background:var(--action-h)}' +
    'button.copy{padding:0 14px 0 11px;min-width:96px;justify-content:center}button svg{width:15px;height:15px;flex:none}' +
    '.btn-ico{animation:pop .22s cubic-bezier(.2,.9,.25,1.2)}@keyframes pop{from{transform:scale(.6);opacity:.3}to{transform:none;opacity:1}}' +
    '.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}' +
    '.kbd{margin-left:auto;align-self:center;font-size:12px;color:var(--mut)}'

  function onWarnHost() {
    barHost = document.createElement('div')
    barHost.style.cssText = 'all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;pointer-events:none'
    const root = barHost.attachShadow({ mode: 'closed' })
    const style = document.createElement('style')
    style.textContent = CARD_CSS + '.wrap>*{pointer-events:auto}'
    barBox = document.createElement('div')
    barBox.className = 'wrap'
    root.append(style, barBox)
    ;(document.documentElement || document.body).append(barHost)
  }

  // Inline icons (no external assets): a copy glyph and a check.
  const SVG_NS = 'http://www.w3.org/2000/svg'
  function icon(kind) {
    const svg = document.createElementNS(SVG_NS, 'svg')
    const set = (el, attrs) => { for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v) }
    set(svg, { viewBox: '0 0 16 16', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6',
      'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: 'btn-ico' })
    const shapes = kind === 'check'
      ? [['path', { d: 'M3.5 8.5l3 3 6-7' }]]
      : [['rect', { x: '5.5', y: '5.5', width: '8', height: '8', rx: '2' }],
          ['path', { d: 'M10.5 3.5v-.25A1.75 1.75 0 0 0 8.75 1.5h-5.5A1.75 1.75 0 0 0 1.5 3.25v5.5c0 .97.78 1.75 1.75 1.75h.25' }]]
    for (const [tag, attrs] of shapes) {
      const el = document.createElementNS(SVG_NS, tag)
      set(el, attrs)
      svg.append(el)
    }
    return svg
  }

  // The masked text, read-only. Placeholders the redactor puts in ([EMAIL_1],
  // [SECRET_2]) are marked; everything goes in as text nodes. The labels are
  // the ones shield-core.js's redactWithRules uses: the rules' placeholder
  // names, else REDACTED, then _<n>.
  const reEsc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const PLACEHOLDER = new RegExp(`\\[(?:${[...new Set([...Object.values((RULES && RULES.placeholder) || {}), 'REDACTED'])]
    .filter((l) => typeof l === 'string' && l).map(reEsc).join('|')})_\\d+\\]`, 'g')
  function previewOf(text) {
    const box = document.createElement('div')
    box.className = 'preview'
    box.tabIndex = 0 // so a keyboard can scroll it
    box.setAttribute('role', 'region')
    box.setAttribute('aria-label', 'Safe version')
    let at = 0
    for (const m of text.matchAll(PLACEHOLDER)) {
      if (m.index > at) box.append(document.createTextNode(text.slice(at, m.index)))
      const ph = document.createElement('span')
      ph.className = 'ph'
      ph.textContent = m[0]
      box.append(ph)
      at = m.index + m[0].length
    }
    if (at < text.length) box.append(document.createTextNode(text.slice(at)))
    return box
  }

  let cardSeq = 0
  // Builds one card: tone (warn|stop|ok), a title, a line of text, optional
  // chips, an optional read-only preview, and buttons [{label, main, fn}].
  // fn runs on click. A button with `copy` set keeps the card open and says
  // whether fn's clipboard write went through.
  function buildCard({ role, tone, title, text, chips, preview, actions }) {
    const id = `c${++cardSeq}`
    const row = document.createElement('div')
    row.className = `card bar ${tone}`
    row.setAttribute('role', role)
    row.setAttribute('aria-labelledby', `${id}t`)
    const head = document.createElement('div')
    head.className = 'head'
    const dot = document.createElement('span')
    dot.className = 'dot'
    const t = document.createElement('span')
    t.className = 'msg'
    t.id = `${id}t`
    t.textContent = title
    head.append(dot, t)
    row.append(head)
    if (text) {
      const b = document.createElement('div')
      b.className = 'body'
      b.id = `${id}b`
      b.textContent = text
      row.setAttribute('aria-describedby', `${id}b`)
      row.append(b)
    }
    if (chips && chips.length) {
      const c = document.createElement('div')
      c.className = 'chips'
      for (const n of chips) {
        const e = document.createElement('span')
        e.className = 'chip'
        e.textContent = n
        c.append(e)
      }
      row.append(c)
    }
    const box = typeof preview === 'string' ? previewOf(preview) : null
    if (box) row.append(box)
    const live = document.createElement('span')
    live.className = 'sr'
    live.setAttribute('aria-live', 'polite')
    const acts = document.createElement('div')
    acts.className = 'acts'
    let first = null
    const timers = new Set()
    for (const a of actions) {
      const btn = document.createElement('button')
      btn.type = 'button'
      if (a.main) { btn.className = 'main'; first = btn }
      if (a.copy) {
        btn.classList.add('copy')
        const label = document.createElement('span')
        const show = (kind, words) => { btn.querySelector('svg')?.remove(); btn.prepend(icon(kind)); label.textContent = words }
        btn.append(label)
        show('copy', a.label)
        let reset
        const after = (kind, words, said, ms) => {
          clearTimeout(reset); timers.delete(reset)
          show(kind, words)
          live.textContent = said
          reset = setTimeout(() => { timers.delete(reset); show('copy', a.label); live.textContent = '' }, ms)
          timers.add(reset)
        }
        btn.addEventListener('click', () => {
          let p
          try { p = a.fn() } catch (e) { p = Promise.reject(e) }
          Promise.resolve(p).then(() => after('check', 'Copied', 'Copied. Paste it into the box.', 1500), () => {
            after('copy', "Couldn't copy", "Couldn't copy. Select the text and copy it.", 2500)
            try { if (box) window.getSelection().selectAllChildren(box) } catch { /* no selection here */ }
          })
        })
      } else {
        btn.textContent = a.label
        btn.addEventListener('click', a.fn)
      }
      acts.append(btn)
    }
    row.append(acts, live)
    return { row, focus: () => (first || acts.firstChild)?.focus?.(), dispose: () => { for (const t of timers) clearTimeout(t); timers.clear() } }
  }

  function onWarn(req) {
    if (!req || typeof req.send_id !== 'string' || req.send_id.length > 64 || bars.has(req.send_id)) return
    const sendId = req.send_id
    // A file variant: the file's name is shown here, in the bar only, and
    // never goes into an event. Shown as text, cut short.
    const isFile = req.file === true
    const fileName = isFile && typeof req.name === 'string' ? req.name.slice(0, 80) : ''
    const asked = Array.isArray(req.labels) ? req.labels : []
    const unreadable = isFile && asked.includes('unreadable')
    const names = [...new Set(asked.filter((n) => n !== 'unreadable')
      .map(ruleText))].slice(0, 5)
    const reasons = reasonsOf(asked).join(' ')
    let row
    let timer
    const finish = (choice) => {
      if (!bars.delete(sendId)) return
      clearTimeout(timer)
      try { row.remove(); if (!barBox.children.length) { barHost.remove(); barHost = null; barBox = null } } catch { /* page gone */ }
      answer(sendId, choice)
    }
    try {
      if (!barHost) onWarnHost()
      const what = names.join(', ') || 'sensitive data'
      const act = (label, choice, main) => ({ label, main, fn: () => finish(choice) })
      const card = buildCard({
        role: 'alertdialog', tone: 'warn',
        title: isFile ? `Check this file before it goes out${fileName ? `: ${fileName}` : ''}` : 'Sensitive data in your message',
        text: isFile
          ? `${names.length ? `It contains ${names.join(', ')}. ` : ''}${unreadable ? "Shield couldn't check it. " : ''}Remove it, or upload it as is.`
          : `This message contains ${what}. ${reasons ? `${reasons} ` : ''}Mask it and send in one step, or send it as is.`,
        chips: names,
        actions: isFile
          ? [act('Remove file', 'removed', true), act('Upload anyway', 'sent'), act('Cancel', 'cancelled')]
          : [act('Send redacted', 'redacted', true), act('Send anyway', 'sent'), act('Cancel', 'cancelled')],
      })
      row = card.row
      row.addEventListener('keydown', (e) => { if (e.key === 'Escape') finish('cancelled') })
      barBox.append(row)
      card.focus() // Enter picks the default
    } catch { answer(sendId, 'cancelled'); return }
    timer = setTimeout(() => finish('cancelled'), WARN_MS)
    bars.set(sendId, { finish })
  }

  /*
   * After Shield stops or removes a file, the app may still show it as
   * attached (its upload just failed). A short notice says it isn't. Same
   * bar area and the same forgery rule: labels outside RULE_LABEL read as
   * "sensitive data", names are shown as text and cut short.
   */
  const NOTICE_MS = 20_000
  // `actions` come only from this file's own callers (never from the page's
  // message): [{label, main, fn}], each closing the card after it runs. A
  // copy action ({copy: true, preview, back}) keeps the card open and is the
  // only source of the preview text, so the page can't put text in a card.
  function onNotice(req, actions = []) {
    if (!req) return
    const isMessage = req.message === true
    if (!isMessage && !Array.isArray(req.names)) return
    const names = isMessage ? ['this message'] : req.names.filter((n) => typeof n === 'string').map((n) => n.slice(0, 80)).slice(0, 5)
    if (!names.length) return
    const copy = actions.find((a) => a.copy && typeof a.preview === 'string')
    const why = [...new Set((Array.isArray(req.labels) ? req.labels : [])
      .map(ruleText))].slice(0, 5)
    const verb = req.verdict === 'blocked' ? 'stopped' : req.verdict === 'removed' ? 'removed' : 'cancelled'
    let title
    let text
    let tone = 'stop'
    if (req.masked === true) {
      tone = 'ok'
      title = 'Masked. Press send when you are ready.'
      text = `${why.length ? `${why.join(', ')} ${why.length > 1 ? 'are' : 'is'} now a placeholder. ` : ''}Your message is still in the box.`
    } else if (req.retry === true) {
      title = "Shield couldn't press send for you"
      text = 'Your message is clean and still in the box. Press send again.'
    } else if (req.rewrite === true) {
      title = "This box wouldn't take the edit"
      text = copy ? `${why.length ? `It contains ${why.join(', ')}. ` : ''}Nothing was sent. Here's the safe version to paste:`
        : `${why.length ? `It contains ${why.join(', ')}. ` : ''}Nothing was sent. Remove the details and send again.`
    } else if (isMessage) {
      title = 'Shield stopped this message'
      text = `${why.length ? `It contains ${why.join(', ')}. ` : ''}${reasonsOf(Array.isArray(req.labels) ? req.labels : []).join(' ')} Nothing was sent.` +
        `${actions.length ? ' Mask it and you can send straight away.' : ' Remove that part and send again.'}`
    } else {
      title = `Shield ${verb} ${names.join(', ')}`
      text = `${why.length ? `It contains ${why.join(', ')}. ` : ''}` +
        `${names.length > 1 ? "They weren't" : "It wasn't"} uploaded. The app may still show ` +
        `${names.length > 1 ? 'them' : 'it'} as attached; remove ${names.length > 1 ? 'them' : 'it'} before sending.`
    }
    try {
      if (!barHost) onWarnHost()
      let timer
      let card
      const ms = req.masked ? 8000 : NOTICE_MS
      const close = () => {
        clearTimeout(timer)
        card.dispose()
        const wasIn = copy && card.row.contains(card.row.getRootNode().activeElement)
        try { card.row.remove(); if (barBox && !barBox.children.length) { barHost.remove(); barHost = null; barBox = null } } catch { /* page gone */ }
        // Back to the message box, ready to paste, when the card had focus.
        try { if (wasIn && copy.back && copy.back.isConnected) copy.back.focus({ preventScroll: true }) } catch { /* page gone */ }
      }
      const acts = actions.map((a) => (a.copy ? a : { ...a, fn: () => { close(); a.fn() } }))
      acts.push({ label: acts.length ? 'Dismiss' : 'OK', fn: close })
      card = buildCard({ role: 'status', tone, title, text, chips: req.masked || copy ? [] : why,
        preview: copy ? copy.preview : undefined, actions: acts })
      barBox.append(card.row)
      card.row.addEventListener('keydown', (e) => { if (e.key === 'Escape') close() })
      timer = setTimeout(close, ms)
      if (copy) {
        // It waits while the person reads or works in it.
        let pointer = false
        let focus = false
        const hold = () => { clearTimeout(timer); if (!pointer && !focus) timer = setTimeout(close, ms) }
        card.row.addEventListener('pointerenter', () => { pointer = true; hold() })
        card.row.addEventListener('pointerleave', () => { pointer = false; hold() })
        card.row.addEventListener('focusin', () => { focus = true; hold() })
        card.row.addEventListener('focusout', (e) => { focus = card.row.contains(e.relatedTarget); hold() })
        // Focus stays in the message box: the person pastes there, and typing must not go into the card.
      }
    } catch { /* the record still says what happened */ }
  }

  /*
   * The input gate. The page's own JavaScript can always find another way to
   * send (a hidden iframe, a retry with another body), so the message and the
   * files are checked here first, in the isolated world, when the user hands
   * them to the page: Enter, the send button, a form submit, a picked file, a
   * drop, a paste. Listeners sit on `window` in the capture phase and are
   * registered at document_start, so they run before any page handler and the
   * page can neither patch nor read them. The text and files are read here
   * for rule names, counts and hashes only; they go into no event and are
   * never sent anywhere. The rules, actions and file policy are the ones the
   * network wrapper uses (shield-core.js), and that wrapper stays as the
   * backstop.
   */
  // A register-matched page (no signed exception) ignores a pause and `apps`: fail closed.
  const governing = () => !disabled && eng && cfg.consented && (cfg.register_locked === true ||
    (!cfg.paused.includes(gateApp) && (cfg.apps === null || cfg.apps[gateApp] === true || (isExtra && cfg.apps[gateApp] === undefined))))
  const newId = () => (globalThis.crypto && crypto.randomUUID ? crypto.randomUUID()
    : Array.from({ length: 32 }, () => Math.floor(Math.random() * 16).toString(16)).join(''))

  // closest() that also crosses open shadow roots, which a plain closest() stops at.
  const closestDeep = (el, sel) => {
    for (let n = el; n; n = n.getRootNode && n.getRootNode().host) {
      let m = null
      try { m = n.closest && n.closest(sel) } catch { /* bad selector */ }
      if (m) return m
    }
    return null
  }
  const closestAny = (el, sels) => {
    for (const sel of sels) { const m = closestDeep(el, sel); if (m) return m }
    return null
  }
  // Where the user really acted, even inside an open shadow root (window sees only the host).
  const tgt = (ev) => (ev.composedPath && ev.composedPath()[0]) || ev.target
  const queryAny = (root, sels) => {
    for (const sel of sels) { try { const m = root.querySelector(sel); if (m) return m } catch { /* bad selector */ } }
    return null
  }
  const GENERIC_COMPOSE = 'textarea, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"], [role="textbox"]'
  const GENERIC_SEND = 'button[aria-label*="send" i], [role="button"][aria-label*="send" i], [data-testid*="send" i], ' +
    '[data-testid*="submit" i], button[type="submit"], button[aria-label*="submit" i], [role="button"][aria-label*="submit" i], ' +
    'button[aria-label~="ask" i], [role="button"][aria-label~="ask" i]'
  // A button that is labelled in words only ("Submit") still counts as a send control.
  const SEND_WORD = /\b(send|submit|ask)\b/i
  const BUTTONS = 'button, [role="button"], [type="submit"]'
  // Fields that are never a message box: search, rename and settings dialogs, menus.
  const NOT_COMPOSE = '[role="dialog"], [role="alertdialog"], dialog, [aria-modal="true"], [role="search"], [role="searchbox"], ' +
    '[role="combobox"], [role="listbox"], [role="menu"], [type="search"]'
  const NOT_COMPOSE_LABEL = /search|find|rename|filter|title|folder|name/i
  const labelOf = (el) => {
    const t = (el.textContent || '').trim()
    return `${el.getAttribute('aria-label') || ''} ${el.getAttribute('title') || ''} ${t.length <= 24 ? t : ''}`
  }
  const isSendLike = (el) => {
    try { if (el.matches(GENERIC_SEND)) return true } catch { /* bad selector */ }
    return SEND_WORD.test(labelOf(el))
  }
  const editableAttr = (n) => ['', 'true', 'plaintext-only'].includes(n.getAttribute && n.getAttribute('contenteditable'))
  // The editable field the user is in (a textarea or a contenteditable, shadow roots crossed), or null.
  function editableOf(t) {
    for (let n = t; n; n = n.parentNode || n.host) {
      if (n.nodeType !== 1) continue
      if (n.tagName === 'TEXTAREA') return n.disabled || n.readOnly ? null : n
      if (editableAttr(n)) return n
    }
    return null
  }
  function visible(el) {
    try {
      if (el.hidden) return false
      const st = window.getComputedStyle(el)
      return st.display !== 'none' && st.visibility !== 'hidden'
    } catch { return true }
  }
  // Search boxes, rename dialogs and the like are never edited by the fallback.
  function excluded(el) {
    if (closestDeep(el, NOT_COMPOSE)) return true
    const named = `${el.getAttribute('aria-label') || ''} ${el.getAttribute('placeholder') || ''} ${el.getAttribute('name') || ''} ${el.id || ''}`
    return NOT_COMPOSE_LABEL.test(named) || !visible(el)
  }
  // Every match of a selector under root, open shadow roots included (capped, so a huge page stays cheap).
  function deepAll(root, sel, out = [], budget = { n: 4000 }) {
    if (!root || !root.querySelectorAll) return out
    let found = []
    try { found = root.querySelectorAll(sel) } catch { /* bad selector */ }
    for (const m of found) out.push(m)
    for (const e of root.querySelectorAll('*')) {
      if (--budget.n < 0) break
      if (e.shadowRoot) deepAll(e.shadowRoot, sel, out, budget)
    }
    return out
  }
  const editablesIn = (root) => deepAll(root, GENERIC_COMPOSE).filter((e) => editableOf(e) === e || e.getAttribute('role') === 'textbox')
    .map((e) => editableOf(e)).filter((e, i, all) => e && all.indexOf(e) === i && !excluded(e))
  const area = (el) => { try { const r = el.getBoundingClientRect(); return r.width * r.height } catch { return 0 } }
  const deepActive = () => { let a = document.activeElement; while (a && a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement; return a }
  // Of several fields, the one the user is in, else the only one, else the strictly largest.
  function pickEditable(list) {
    if (!list.length) return null
    const act = deepActive()
    const focused = list.find((e) => e === act || (act && e.contains && e.contains(act)))
    if (focused) return focused
    if (list.length === 1) return list[0]
    const sorted = [...list].sort((x, y) => area(y) - area(x))
    return area(sorted[0]) > area(sorted[1]) ? sorted[0] : null
  }
  // The field looks like a message box when a send control sits with it alone, or
  // it is the only or the largest field on the page.
  function looksLikeComposer(el) {
    if (!el || excluded(el)) return false
    let n = el
    for (let i = 0; n && i < 8; i++, n = n.parentNode || n.host) {
      if (!n.querySelectorAll) continue
      const btns = deepAll(n, BUTTONS).filter(isSendLike)
      if (btns.length) return editablesIn(n).length === 1
    }
    const all = editablesIn(document)
    if (all.length === 1) return all[0] === el
    const big = [...all].sort((x, y) => area(y) - area(x))
    return big[0] === el && area(el) > area(big[1])
  }
  // Enter is a send inside the site's own message box, or inside a field that
  // looks like one (see looksLikeComposer); a search field, a rename dialog or
  // an unrelated textarea is not one.
  function composeOf(t) {
    if (!t || !t.closest) return null
    const known = closestAny(t, site.compose)
    if (known) { gateInfo.via = 'site'; return known }
    const f = editableOf(t)
    if (f && looksLikeComposer(f)) { gateInfo.via = 'generic'; return f }
    return null
  }
  const sendOf = (t) => {
    if (!t || !t.closest) return null
    const known = closestAny(t, site.send)
    if (known) return known
    const b = closestDeep(t, BUTTONS)
    return b && isSendLike(b) ? b : null
  }
  // The message box a send button belongs to: the nearest ancestor that holds one
  // (site profile first, then any field), else the page's only or largest box.
  function composeFor(btn) {
    if (closestDeep(btn, NOT_COMPOSE)) return null
    for (let n = btn.parentNode || btn.host; n; n = n.parentNode || n.host) {
      if (!n.querySelector) continue
      const m = queryAny(n, site.compose)
      if (m) { gateInfo.via = 'site'; return m }
      const g = pickEditable(editablesIn(n))
      if (g) { gateInfo.via = 'generic'; return g }
    }
    const g = pickEditable(editablesIn(document))
    if (g) gateInfo.via = 'generic'
    return g
  }
  // The box inside a submitted form.
  function composeInForm(form) {
    if (closestDeep(form, NOT_COMPOSE)) return null
    const m = queryAny(form, site.compose)
    if (m) { gateInfo.via = 'site'; return m }
    const g = pickEditable(editablesIn(form))
    if (g) gateInfo.via = 'generic'
    return g
  }
  const isField = (el) => el.tagName === 'TEXTAREA' || el.tagName === 'INPUT'
  const readText = (el) => (isField(el) ? el.value : (el.innerText ?? el.textContent ?? ''))
  const stop = (ev) => { ev.preventDefault(); ev.stopImmediatePropagation() }

  /*
   * Put new text in the box so the framework notices: the native value
   * setter plus an input event for a textarea, select-all plus
   * execCommand('insertText') for a contenteditable (ProseMirror listens to
   * the beforeinput/input those fire).
   */
  function setText(el, text) {
    if (isField(el)) {
      const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype
      const set = Object.getOwnPropertyDescriptor(proto, 'value')?.set
      if (set) set.call(el, text); else el.value = text
      el.dispatchEvent(new window.Event('input', { bubbles: true }))
      return true
    }
    // A contenteditable's editor model only follows real editing commands; if one
    // isn't taken, setting textContent would change what is drawn but not what
    // the app sends, so the caller stops the send instead.
    try {
      el.focus()
      const sel = window.getSelection()
      const range = document.createRange()
      range.selectNodeContents(el)
      sel.removeAllRanges()
      sel.addRange(range)
      let ok = true
      text.split('\n').forEach((line, i) => {
        if (i > 0) ok = document.execCommand('insertLineBreak') === true && ok
        if (line) ok = document.execCommand('insertText', false, line) === true && ok
      })
      if (!text) ok = document.execCommand('delete') === true && ok
      return ok
    } catch { return false }
  }

  const redactable = (h) => h.tier !== 'flag' && (h.action === 'redact' || h.action === 'warn')
  function judge(text) {
    const hits = text ? eng.scan(text) : eng.registerHits() // the register does not depend on readable text
    const top = hits.reduce((m, h) => Math.max(m, eng.ORDER[h.action]), 0)
    const named = (a) => hits.filter((h) => h.action === a).map((h) => h.name)
    const facts = { chars: text.length, flags: hits.map((h) => `${h.tier}:${h.name}`) }
    if (text.length > eng.SCAN_MAX) facts.flags.push('flag:oversize')
    return { hits, top, facts, blocked: named('block'), warned: named('warn'),
      names: new Set(hits.filter(redactable).map((h) => h.name)),
      keep: new Set(hits.filter((h) => h.tier !== 'flag' && h.action === 'redact').map((h) => h.name)) }
  }
  function redacted(text, names) {
    const hit = new Set()
    const out = eng.redactWithRules(text, names, {}, hit)
    return { out, rules: [...hit].sort() }
  }

  // This send has its row; the key/click fallback would be a second one.
  function noteSend() {
    lastFetchSend = Date.now()
    clearTimeout(pendingFallback)
    pendingFallback = null
  }
  function gateRow(row) {
    noteSend()
    forward({ kind: 'browser.chat.request', stage: 'input', app: gateApp, wire: 'input', ...row })
  }
  function tellGate(id) {
    try { toPage && toPage.postMessage({ t: 'gate', gate_id: id }) } catch { /* page gone */ }
  }

  function askLocal(labels, file) {
    return new Promise((resolve) => {
      const id = `gate-${newId()}`
      localWaiters.set(id, resolve)
      onWarn(file ? { send_id: id, labels, file: true, name: file.name } : { send_id: id, labels })
      if (!bars.has(id) && localWaiters.delete(id)) resolve('cancelled')
    })
  }

  // Send the message on, once, through the gate itself: it is let by the
  // one-shot flag, which only this code can set.
  function redo(kind, ev, compose, gateId) {
    bypass = true
    try {
      if (kind === 'submit' && ev.target && ev.target.requestSubmit) { ev.target.requestSubmit(); return }
      let btn = kind === 'click' ? sendOf(tgt(ev)) : null
      if (!btn || btn.disabled) btn = queryAny(document, site.send) || deepAll(document, BUTTONS).find(isSendLike)
      if (btn && !btn.disabled) { btn.click(); return }
      // No button: a synthetic Enter may not be taken as a send. If the box still
      // holds the same text a moment later, say so instead of failing silently.
      const held = readText(compose)
      compose.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13,
        bubbles: true, cancelable: true, composed: true }))
      setTimeout(() => {
        if (disabled || !compose.isConnected || readText(compose) !== held) return
        gateRow({ chars: held.length, flags: [], gate_id: gateId, verdict: 'blocked', reason: 'send_retry_needed' })
        onNotice({ message: true, retry: true, labels: [], verdict: 'blocked' })
      }, 1500)
    } finally { bypass = false }
  }

  // An administrator's block applies to this page's app and the person consented: the gate refuses before governing().
  const blockedGate = () => !disabled && !!blocked && cfg && cfg.consented === true
  // Files handed to a blocked app (a picked file, a drop, a paste) never reach the page.
  function refuseBlockedFiles(ev, kind, target, files) {
    stop(ev)
    clear(kind, target)
    forward({ kind: 'browser.chat.attachment', stage: 'input', app: gateApp, name: null, bytes: null, sha256: null, scanned: false,
      flags: ['flag:blocked_app'], rules_version: RULES.rules_version, gate_id: newId(), verdict: 'blocked' })
    onNotice({ names: files.map(nameOfFile).slice(0, 5), labels: ['blocked_app'], verdict: 'blocked' })
  }

  function gateSend(ev, kind, compose) {
    if (!eng) return diag('skip:no-engine')
    if (!compose) return diag(`skip:no-compose:${kind}`, kind)
    if (bypass) { bypass = false; return }
    const text = readText(compose)
    const halt = () => { stop(ev); if (kind === 'key') stopKeyUntil = Date.now() + 2000 }
    if (!text.trim()) return diag('skip:empty')
    if (blockedGate()) {
      // An administrator blocked this app: nothing is sent from the box, whatever Shield governs and whatever the
      // mode. The row holds the length and the rule name, never the text.
      halt()
      gateRow({ chars: text.length, flags: ['flag:blocked_app'], gate_id: newId(), verdict: 'blocked' })
      onNotice({ message: true, labels: ['blocked_app'], verdict: 'blocked' })
      return
    }
    if (!governing()) return diag(`skip:not-governing:${cfg.consented ? 'c' : 'nc'}:${cfg.apps === null ? 'all' : cfg.apps[gateApp] ? 'on' : 'off'}`)
    diag('judged', kind)
    const now = Date.now()
    // pointerdown then click, or Enter then the form's submit, are one send: one
    // decision. A repeat of the same text any other way is a new send, judged and recorded.
    const pair = lastDec && now - lastDec.at < 1000 && (text === lastDec.text || text === lastDec.after) &&
      ((lastDec.evType === 'pointerdown' && ev.type === 'click') || (ev.type === 'submit' && lastDec.evType !== 'submit'))
    if (pair) {
      if (lastDec.stopped) halt()
      return
    }
    if (pendingBar) { halt(); return }
    const id = newId()
    const j = judge(text)
    const dec = { at: now, text, after: null, stopped: false, evType: ev.type }
    lastDec = dec
    // A stop is not a dead end: "Mask it" edits the box (never sends); the
    // masked text is clean, so the next send passes with no more steps.
    const maskAll = new Set(j.hits.filter((h) => h.tier !== 'flag').map((h) => h.name))
    const maskAction = {
      label: 'Mask it', main: true,
      fn: () => {
        const { out, rules } = redacted(text, maskAll)
        const ok = rules.length && compose.isConnected && setText(compose, out) &&
          !judge(readText(compose)).hits.some((h) => h.tier !== 'flag' && maskAll.has(h.name))
        if (ok) { lastDec = null; onNotice({ message: true, masked: true, labels: j.blocked }); return }
        // Put the original back untouched if the edit half-applied.
        if (rules.length && compose.isConnected && readText(compose) !== text) setText(compose, text)
        onNotice({ message: true, rewrite: true, labels: j.blocked, verdict: 'blocked' }, copyAction(out, rules.length, compose))
      },
    }
    // Copies the masked text, and shows it: only ever `out`, never the original.
    // `out` is judged again: if any rule above flag level still matches it, nothing is offered.
    const copyAction = (out, any, back) => (any && !judge(out).hits.some((h) => h.tier !== 'flag') ? [{
      label: 'Copy', main: true, copy: true, preview: out, back,
      fn: () => window.navigator.clipboard.writeText(out), // a throw or rejection shows "Couldn't copy"; the box still holds the text
    }] : [])
    if (j.top === eng.ORDER.block) {
      dec.stopped = true
      halt()
      gateRow({ ...j.facts, gate_id: id, verdict: 'blocked' })
      onNotice({ message: true, labels: j.blocked, verdict: 'blocked' }, [maskAction])
      return
    }
    // Rewrites the box; false if what the framework holds still has a name to hide.
    const rewrite = (names) => {
      const { out, rules } = redacted(text, names)
      if (!rules.length) return { rules }
      if (!setText(compose, out)) return null
      dec.after = readText(compose)
      const left = judge(dec.after).hits.some((h) => redactable(h) && names.has(h.name))
      return left ? null : { rules }
    }
    const failClosed = (labels) => {
      dec.stopped = true
      gateRow({ ...j.facts, gate_id: id, verdict: 'blocked', reason: 'rewrite_failed' })
      onNotice({ message: true, rewrite: true, labels, verdict: 'blocked' },
        copyAction(redacted(text, maskAll).out, maskAll.size, compose))
    }
    if (j.top === eng.ORDER.warn) {
      dec.stopped = true
      halt()
      pendingBar = true
      askLocal(j.warned).then((choice) => {
        pendingBar = false
        dec.at = Date.now()
        if (choice !== 'sent' && choice !== 'redacted') {
          gateRow({ ...j.facts, gate_id: id, verdict: 'warned→cancelled' })
          return
        }
        const r = rewrite(choice === 'sent' ? j.keep : j.names)
        if (!r) { failClosed(j.warned); return }
        gateRow({ ...j.facts, gate_id: id, redactions: r.rules,
          verdict: choice === 'sent' ? 'warned→sent' : 'warned→redacted' })
        tellGate(id)
        dec.stopped = false
        redo(kind, ev, compose, id)
      })
      return
    }
    let rules = []
    if (j.names.size) {
      const r = rewrite(j.names)
      if (!r) { halt(); failClosed(j.warned.concat(j.blocked)); return }
      rules = r.rules
    }
    gateRow({ ...j.facts, gate_id: id, redactions: rules,
      verdict: rules.length ? `redacted(${rules.length})` : cfg.mode })
    tellGate(id)
  }

  function onGateKey(ev) {
    if (ev.key !== 'Enter' || ev.shiftKey || ev.altKey || ev.isComposing || ev.keyCode === 229) return
    // Ctrl/Cmd+Enter is a send in several apps, so it is gated like Enter.
    const t = tgt(ev)
    const c = composeOf(t)
    if (!c) {
      // An editable field that is not a message box: left alone, and said so.
      const f = t && t.closest ? editableOf(t) : null
      if (f) diag(excluded(f) ? 'skip:excluded:key' : 'skip:no-compose:key', 'key')
      return
    }
    gateSend(ev, 'key', c)
  }
  function onGateKeyAfter(ev) {
    if (ev.key !== 'Enter' || Date.now() >= stopKeyUntil) return
    stop(ev)
    if (ev.type === 'keyup') stopKeyUntil = 0
  }
  function onGateClick(ev) {
    const btn = sendOf(tgt(ev))
    if (!btn || !eng) return
    const now = Date.now()
    // A blocked pointerdown also stops the click that follows it, whatever the box holds by then.
    if (!bypass && ev.type === 'click' && lastPointer && lastPointer.btn === btn && lastPointer.stopped &&
        now - lastPointer.at < 1000) { stop(ev); return }
    const c = composeFor(btn)
    if (!c) { if (ev.type === 'click') diag('skip:no-compose:click', 'click'); return }
    gateSend(ev, 'click', c)
    if (ev.type === 'pointerdown') lastPointer = { btn, at: now, stopped: ev.defaultPrevented }
  }
  function onGateSubmit(ev) {
    const form = ev.target
    if (!form || !form.querySelector) return
    const c = composeInForm(form)
    if (!c) { diag('skip:no-compose:submit', 'submit'); return }
    gateSend(ev, 'submit', c)
  }

  // --- files ---

  const isFileInput = (t) => t && t.tagName === 'INPUT' && t.type === 'file'
  const pendingInputs = new WeakSet()
  const nameOfFile = (f) => (f && f.name ? String(f.name) : 'a file')

  function tryDataTransfer(list, origin) {
    try {
      const dt = new window.DataTransfer()
      for (const f of list) dt.items.add(f)
      // Text that came with a pasted or dropped file goes along.
      for (const t of origin ? Array.from(origin.types || []) : []) {
        if (t !== 'Files') { try { dt.setData(t, origin.getData(t)) } catch { /* unreadable type */ } }
      }
      return dt
    } catch { return null }
  }

  // Hand the (possibly reduced) files to the page. False if that can't be done.
  function release(kind, target, list, all, originDt) {
    if (kind === 'input') {
      if (list.length !== all.length) {
        const dt = tryDataTransfer(list, null)
        if (!dt) return false
        try { target.files = dt.files } catch { return false }
        if (!target.files || target.files.length !== list.length) return false
      }
      for (const type of ['input', 'change']) {
        bypass = true
        try { target.dispatchEvent(new window.Event(type, { bubbles: true, composed: true })) } finally { bypass = false }
      }
      return true
    }
    const dt = tryDataTransfer(list, originDt)
    if (!dt) return false
    const init = { bubbles: true, cancelable: true, composed: true }
    const Ctor = kind === 'drop' ? window.DragEvent : window.ClipboardEvent
    let ev
    try { ev = new Ctor(kind, { ...init, [kind === 'drop' ? 'dataTransfer' : 'clipboardData']: dt }) } catch { ev = null }
    const prop = kind === 'drop' ? 'dataTransfer' : 'clipboardData'
    if (!ev || !ev[prop] || ev[prop].files.length !== list.length) {
      ev = new window.Event(kind, init)
      Object.defineProperty(ev, prop, { value: dt })
    }
    bypass = true
    try { target.dispatchEvent(ev) } finally { bypass = false }
    return true
  }
  function clear(kind, target) {
    if (kind === 'input') { try { target.value = '' } catch { /* read-only */ } }
  }

  async function processFiles(kind, target, files, originDt) {
    let a
    try { a = await eng.assessFiles(gateApp, files.map((f) => ({ blob: f, name: f.name }))) } catch { a = null }
    if (!a) { clear(kind, target); onNotice({ names: files.map(nameOfFile).slice(0, 5), labels: [], verdict: 'cancelled' }); return }
    const gate_id = newId()
    const rows = (verdictOf) => a.facts.forEach((f, i) => forward({
      kind: 'browser.chat.attachment', stage: 'input', app: gateApp, name: f.name && f.name.slice(0, 512),
      mime: f.mime, bytes: f.bytes, sha256: f.sha256, scanned: f.scanned, flags: a.flagsOf(f),
      rules_version: RULES.rules_version, gate_id, verdict: verdictOf(f, i) }))
    const say = (idx, verdict) => onNotice({ names: idx.map((i) => nameOfFile(files[i])).slice(0, 5),
      labels: [...new Set(idx.flatMap((i) => a.facts[i].hits.map((h) => h.name)))], verdict })
    const all = files.map((_, i) => i)
    const flagged = all.filter((i) => a.level(a.facts[i]) > 0)
    const cancel = (verdict) => { clear(kind, target); say(all, verdict) }
    const go = (list) => {
      if (!release(kind, target, list.map((i) => files[i]), files, originDt)) { cancel('cancelled'); return false }
      return true
    }
    if (a.top === 0) { rows(() => 'allowed'); go(all); return }
    if (a.top === 2) { rows(() => 'blocked'); cancel('blocked'); return }
    const choice = await askLocal(a.labels, { name: files.length === 1 ? nameOfFile(files[0]) : `${files.length} files` })
    if (choice === 'sent') { rows((f) => (a.level(f) > 0 ? 'warned→uploaded' : 'allowed')); go(all); return }
    if (choice === 'removed') {
      const rest = all.filter((i) => !flagged.includes(i))
      rows((f) => (a.level(f) > 0 ? 'warned→removed' : 'allowed'))
      if (rest.length) { if (go(rest)) say(flagged, 'removed') } else { clear(kind, target); say(flagged, 'removed') }
      return
    }
    rows(() => 'cancelled')
    cancel('cancelled')
  }

  function onGateFileInput(ev) {
    const t = tgt(ev)
    if (!eng || !isFileInput(t)) return
    if (bypass) { bypass = false; return }
    if (!t.files || !t.files.length) return
    if (blockedGate()) {
      if (pendingInputs.has(t)) { stop(ev); return }
      pendingInputs.add(t)
      try { refuseBlockedFiles(ev, 'input', t, Array.from(t.files)) } finally { setTimeout(() => pendingInputs.delete(t), 0) }
      return
    }
    if (!governing()) return
    stop(ev)
    if (pendingInputs.has(t)) return // its `input` and `change` are one pick
    pendingInputs.add(t)
    processFiles('input', t, Array.from(t.files), null).catch(() => clear('input', t))
      .finally(() => pendingInputs.delete(t))
  }
  function onGateFileEvent(ev, dt, kind) {
    if (!eng) return
    if (bypass) { bypass = false; return }
    const files = dt && dt.files ? Array.from(dt.files) : []
    if (!files.length) return
    if (blockedGate()) { refuseBlockedFiles(ev, kind, tgt(ev), files); return }
    if (!governing()) return
    stop(ev)
    processFiles(kind, tgt(ev), files, dt).catch(() => {})
  }
  const onGateDrop = (ev) => onGateFileEvent(ev, ev.dataTransfer, 'drop')
  const onGatePaste = (ev) => onGateFileEvent(ev, ev.clipboardData, 'paste')

  function installGate() {
    if (!eng || gateListeners) return
    gateListeners = [['keydown', onGateKey], ['click', onGateClick], ['pointerdown', onGateClick],
      ['submit', onGateSubmit], ['change', onGateFileInput], ['input', onGateFileInput],
      ['drop', onGateDrop], ['paste', onGatePaste], ['keypress', onGateKeyAfter], ['keyup', onGateKeyAfter]]
    for (const [type, fn] of gateListeners) window.addEventListener(type, fn, true)
  }
  function removeGate() {
    for (const [type, fn] of gateListeners || []) window.removeEventListener(type, fn, true)
    gateListeners = null
  }
  syncCfg()
  installGate()

  /*
   * The popup's "Copy page check": facts about this page's controls and the
   * gate's last decision, so a selector that misses can be fixed without live
   * access. Tag, role, aria-label, data-testid and type only (each cut short);
   * never a field's text or value, and never what the user typed. Asked for by
   * the popup through activeTab; nothing leaves the browser until the user
   * copies it.
   */
  const cut = (v) => (v == null ? '' : String(v).replace(/\s+/g, ' ').slice(0, 60))
  const shape = (el) => ({
    tag: el.tagName.toLowerCase(), role: cut(el.getAttribute('role')), aria_label: cut(el.getAttribute('aria-label')),
    data_testid: cut(el.getAttribute('data-testid')), type: cut(el.getAttribute('type')),
    editable: el.tagName === 'TEXTAREA' || editableAttr(el),
  })
  function pageCheck() {
    const count = (sel) => { try { return deepAll(document, sel).length } catch { return 0 } }
    const act = deepActive()
    const focused = act && act !== document.body ? editableOf(act) || act : null
    const buttons = deepAll(document, BUTTONS).filter((b) => /send|submit|ask/i.test(labelOf(b)) || isSendLike(b)).slice(0, 12)
    return {
      host: location.host, framed: window !== window.top, version: chrome.runtime.getManifest().version,
      gate: document.documentElement.getAttribute('data-shield-gate') || '', last_kind: gateInfo.kind, found_by: gateInfo.via,
      last_at: gateInfo.at ? new Date(gateInfo.at).toISOString() : '',
      app: gateApp || '', consented: cfg.consented, mode: cfg.mode,
      app_on: cfg.apps === null ? 'all' : cfg.apps[gateApp] === true ? 'on' : 'off',
      compose_selectors: Object.fromEntries(site.compose.map((x) => [x, count(x)])),
      send_selectors: Object.fromEntries(site.send.map((x) => [x, count(x)])),
      generic_editables: editablesIn(document).length,
      focused: focused ? { ...shape(focused), excluded: excluded(focused), looks_like_composer: looksLikeComposer(editableOf(focused) || focused) } : null,
      buttons: buttons.map(shape),
    }
  }
  try {
    chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
      if (!msg || msg.type !== 'shield.pageCheck') return
      try { reply(pageCheck()) } catch (e) { reply({ host: location.host, gate: 'check-failed', error: String(e && e.message).slice(0, 80) }) }
    })
  } catch { /* extension context gone: a page reload fixes it */ }

  // Fallback for sends that don't go over fetch: watch the send control so a
  // websocket-only send is still recorded as data-free activity. Enter or a
  // click comes before the app's fetch, so the fallback row waits (see
  // FETCH_WAIT_MS) and is dropped if the page capture records the same send.
  function onKey(ev) {
    if (ev.key === 'Enter' && ev.target &&
        ev.target.matches?.('textarea, [contenteditable="true"], input')) {
      maybeSend()
    }
  }
  function onClick(ev) {
    if (ev.target.closest?.('button[data-testid="send-button"], button[aria-label*="Send"]')) {
      maybeSend()
    }
  }
  function maybeSend() {
    if (disabled || consented === false) return
    const now = Date.now()
    if (now - lastSend < ONE_SEND_MS) return // Enter and the click for one send
    lastSend = now
    if (now - lastFetchSend < FETCH_WAIT_MS) return // the page capture already has it
    clearTimeout(pendingFallback)
    pendingFallback = setTimeout(() => {
      pendingFallback = null
      if (disabled || consented === false) return
      forward({ kind: 'browser.chat.request', app: location.host, chars: null, wire: 'input' })
    }, FETCH_WAIT_MS)
  }

  /*
   * Approved-app nudge: one line in the same bar area when the policy asks for it and the account check
   * says this app is a personal account. It never touches a message and sends nothing. Dismissing it
   * hides it for this app until tomorrow (local day).
   */
  let nudgeCard = null
  function refreshNudge() {
    try {
      const N = window.ShieldNudge
      if (!N || disabled) return
      getStored(['shield_policy', 'account_rows', N.KEY, 'consent'], (v) => {
        try {
          const today = N.dayOf(new Date())
          const d = N.decide({ consented: consented === true, host: location.host, policy: v && v.shield_policy,
            rows: v && v.account_rows, dismissed: v && v[N.KEY], today })
          if (!d) { if (nudgeCard) { nudgeCard.row.remove(); nudgeCard = null } return }
          if (nudgeCard) return
          if (!barHost) onWarnHost()
          const close = () => { try { card.row.remove(); nudgeCard = null; if (barBox && !barBox.children.length) { barHost.remove(); barHost = null; barBox = null } } catch { /* page gone */ } }
          const card = buildCard({ role: 'status', tone: 'warn', title: d.text, actions: [{ label: 'Dismiss', fn: () => {
            close()
            try { setStored({ [N.KEY]: N.dismiss(v && v[N.KEY], d.app, today) }) } catch { /* gone */ }
          } }] })
          nudgeCard = card
          barBox.append(card.row)
        } catch { /* the nudge is optional */ }
      })
    } catch { /* context gone */ }
  }

  /*
   * The firm's register card: a page of an app the firm warned about or blocked opens with one card that names the
   * reason and who decided it. A block also stops every send (the engine adds `register_app`). Nothing is sent
   * and nothing is recorded by the card. Dismissing hides it until the page reloads.
   */
  // Run after this script has finished loading, so a storage read that answers at once cannot reach a card variable
  // that is not set up yet.
  function soonRegister() { Promise.resolve().then(refreshRegister) }
  let registerCard = null
  let registerShown = ''
  function refreshRegister() {
    try {
      if (disabled) return
      const blockedCard = blockedNow()
      const d = registerNow() || (blockedCard ? { action: 'block', ...blockedCard } : null)
      const key = d ? d.action + '|' + d.name + '|' + d.text : ''
      if (key === registerShown) return
      registerShown = key
      if (registerCard) { try { registerCard.row.remove() } catch { /* page gone */ } registerCard = null }
      if (!d) return
      if (!barHost) onWarnHost()
      const card = buildCard({ role: 'status', tone: d.action === 'block' ? 'stop' : 'warn', title: d.title, text: d.text,
        actions: [{ label: 'Dismiss', fn: () => {
          try { card.row.remove(); registerCard = null; if (barBox && !barBox.children.length) { barHost.remove(); barHost = null; barBox = null } } catch { /* page gone */ }
        } }] })
      registerCard = card
      barBox.append(card.row)
    } catch { /* the card is optional; the engine still enforces */ }
  }
  document.addEventListener('keydown', onKey, true)
  document.addEventListener('click', onClick, true)
})()
