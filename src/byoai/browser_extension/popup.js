/**
 * Popup: is Shield running, is it YOUR Shield, is this tab covered, one button
 * to open Shield. State is asked of the service worker and the local server;
 * the popup renders those facts, it never invents them. It checks once and
 * must never be able to hang on "Checking Shield".
 */
const el = (id) => document.getElementById(id)
globalThis.CoriqoLink?.closeStorageToContentScripts() // before anything here writes the sign-in (see coriqo-link.js)

const { FALLBACK_ENDPOINT, baseOf, withTimeout, send } = globalThis.ShieldCommon
const LEGACY_ENDPOINT = 'http://127.0.0.1:8300/api/browser' // an old default, not a choice
const APPS = {
  'claude.ai': 'Claude',
  'chatgpt.com': 'ChatGPT',
  'chat.openai.com': 'ChatGPT',
  'gemini.google.com': 'Gemini',
  'copilot.microsoft.com': 'Copilot',
  'copilot.com': 'Copilot',
  'copilot.cloud.microsoft': 'Copilot',
  'm365.cloud.microsoft': 'Copilot',
}
let lastRender = null
// Display name -> the app key Shield's policy, counts and pause use.
const APP_KEY = Object.fromEntries(Object.entries(globalThis.ShieldStats.APP_NAMES).map(([key, name]) => [name, key]))
const STALE_AFTER_MS = 7 * 24 * 3600 * 1000

/*
 * The status icon is a line drawing on the 24px icon size. Record integrity
 * (verified, failed) uses the reticle seal's own drawing, as everywhere else
 * in Shield; the other states are a pending seal, an alert triangle and a
 * paused circle. Built from DOM nodes, never from a string of markup.
 */
const SVG_NS = 'http://www.w3.org/2000/svg'
const ICON_DRAWINGS = {
  pending: ['seal', 'dot'],
  verified: ['seal', 'M11.6 16.3l3.1 3.1 5.9-6.4'],
  failed: ['seal', 'M12.5 12.5l7 7M19.5 12.5l-7 7'],
  alert: ['line', 'M16 5l12 21H4zM16 13v6M16 23v.1'],
  off: ['line', 'M16 5a11 11 0 100 22 11 11 0 000-22zM11 16h10'],
  on: ['line', 'M16 5a11 11 0 100 22 11 11 0 000-22zM11 16.5l3.5 3.5 6.5-7'],
}
function drawIcon(name) {
  const [kind, glyph] = ICON_DRAWINGS[name] || ICON_DRAWINGS.pending
  const svg = document.createElementNS(SVG_NS, 'svg')
  svg.setAttribute('viewBox', '0 0 32 32')
  const add = (tag, attrs) => {
    const node = document.createElementNS(SVG_NS, tag)
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v)
    svg.append(node)
  }
  const stroke = { fill: 'none', stroke: 'currentColor', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }
  if (kind === 'seal') {
    add('circle', { cx: 16, cy: 16, r: 11, 'stroke-width': 3.6, ...stroke })
    if (glyph === 'dot') add('circle', { cx: 16, cy: 16, r: 4.6, fill: 'currentColor' })
    else add('path', { d: glyph, 'stroke-width': 2.4, ...stroke })
  } else {
    add('path', { d: glyph, 'stroke-width': 2.4, ...stroke })
  }
  el('icon').replaceChildren(svg)
}

document.addEventListener('DOMContentLoaded', async () => {
  drawIcon('pending')
  wire()
  await refresh()
})

let consented = false
let currentEndpoint = FALLBACK_ENDPOINT // shown and changed on the Settings page

/*
 * Admin-added sites that this browser has not allowed yet: one plain line per
 * site and a button. chrome.permissions.request only works from a click, so the
 * button is the whole reason this lives in the popup. Also says when the
 * service worker could not set a site up.
 */
async function renderExtraSites() {
  const box = el('extra-sites')
  box.textContent = ''
  box.hidden = true
  try {
    const X = globalThis.SHIELD_EXTRA_SITES
    const store = await chrome.storage.local.get(['shield_policy', 'extra_sites_status'])
    const wanted = X.cleanExtraSites(store.shield_policy?.extra_sites, globalThis.SHIELD_OPTIONAL_SITES)
    // The person's own click only: "<all_urls>" (broad discovery) must not count for a site.
    const granted = new Set()
    for (const s of wanted) if (await globalThis.ShieldSiteGrants.granted(X.originOf(s.host))) granted.add(s.host)
    const line = (text) => { const p = document.createElement('p'); p.className = 'help'; p.textContent = text; box.append(p) }
    for (const site of X.pendingGrants(wanted, granted)) {
      line(X.grantLine(site))
      const b = document.createElement('button')
      b.className = 'small'
      b.textContent = `Allow ${site.host}`
      b.addEventListener('click', async () => {
        let ok = false
        try { ok = await chrome.permissions.request({ origins: [X.originOf(site.host)] }) } catch { ok = false }
        if (ok) {
          await globalThis.ShieldSiteGrants.note(X.originOf(site.host), true)
          await send({ type: 'agent.syncExtraSites' }).catch(() => null)
        }
        else b.textContent = `Not allowed. Click to try again: ${site.host}`
        await renderExtraSites()
      })
      box.append(b)
    }
    const off = store.extra_sites_status?.off
    if (off && wanted.length) line(`${off} Reload the extension at chrome://extensions, or ask your administrator.`)
    box.hidden = !box.childNodes.length
  } catch { /* the popup still works without this block */ }
}

let coriqoOff = false
async function coriqoPolicy() {
  let raw = {}
  try { raw = (await chrome.storage.managed?.get(null)) || {} } catch { /* none */ }
  return globalThis.CoriqoLink.linkPolicy(raw)
}

// Sign-in is optional and separate from capture; the popup only says where it stands and opens the page.
async function renderCoriqo() {
  try {
    const s = await chrome.storage.local.get(['coriqo_session', 'coriqo_link', 'coriqo_skipped', 'coriqo_link_pending', globalThis.CoriqoLinkJob.JOB_KEY])
    const L = globalThis.CoriqoLink
    const btn = el('connect-coriqo')
    const line = el('coriqo-line')
    coriqoOff = !(await coriqoPolicy()).enabled
    btn.disabled = coriqoOff
    if (coriqoOff) {
      line.textContent = 'Turned off by your organisation.'
      btn.textContent = 'Connect'
      return
    }
    // Renewed first when about to run out; a renewal Coriqo refused says so in one line.
    const got = await L.extensionSession()
    s.coriqo_session = got.session
    // Storage emptied (a reload) while Shield here is enrolled: Shield's word rebuilds the link record.
    s.coriqo_link = (await L.adoptShieldLink(chrome, { pairedOnly: true }).catch(() => null)) || s.coriqo_link
    const ended = !got.session && (got.reason === 'ended' || (await chrome.storage.local.get(L.ENDED_KEY))[L.ENDED_KEY])
    if (s.coriqo_link && L.linkSummary(s.coriqo_link)) {
      line.textContent = L.linkSummary(s.coriqo_link)
      btn.textContent = 'Manage'
    } else if (s.coriqo_session && globalThis.CoriqoLinkJob.isRunning(s[globalThis.CoriqoLinkJob.JOB_KEY])) {
      line.textContent = `Signed in${s.coriqo_session.email ? ` as ${s.coriqo_session.email}` : ''}. Connecting this computer…`
      btn.textContent = 'Manage'
    } else if (s.coriqo_session && s.coriqo_link_pending) {
      line.textContent = L.awaitingText(s.coriqo_link_pending.workspace)
      btn.textContent = 'Manage'
    } else if (s.coriqo_session) {
      line.textContent = `Signed in${s.coriqo_session.email ? ` as ${s.coriqo_session.email}` : ''}. This computer isn't linked yet.`
      btn.textContent = 'Link'
    } else if (ended) {
      line.textContent = L.SIGN_IN_ENDED_TEXT
      btn.textContent = 'Sign in'
    } else if (s.coriqo_skipped) {
      line.textContent = 'Not signed in. Shield works fully without it.'
      btn.textContent = 'Sign in'
    } else {
      line.textContent = 'Link this computer to your team’s Coriqo workspace.'
      btn.textContent = 'Connect'
    }
  } catch { /* the popup works without it */ }
}

// The signed policy says the firm's tool register is not enforced in observe mode: say so, with the reason the
// administrator recorded. No such key in the policy: no line.
async function renderRegisterException() {
  try {
    const line = el('register-exception-line')
    const s = await chrome.storage.local.get('shield_policy')
    const n = globalThis.ShieldRegister.exceptionNotice(s.shield_policy)
    line.hidden = !n
    if (!n) return
    el('register-exception-title').textContent = n.title + '.'
    el('register-exception-text').textContent = n.text
  } catch { /* the popup works without it */ }
}

// Whether Coriqo monitors this computer (a licensed seat). Not monitored is a neutral line, never a warning: the
// computer is protected here with its own settings and reports nothing. Opening the popup while not monitored
// asks Coriqo again once (the worker keeps that to once a minute); the answer comes back through storage.
let monitoringAsked = false
async function renderMonitoring() {
  try {
    const L = globalThis.CoriqoLink
    const s = await chrome.storage.local.get(['coriqo_link', L.MONITORING_KEY])
    const n = coriqoOff ? null : L.monitoringNotice(s.coriqo_link, s[L.MONITORING_KEY])
    const line = el('monitoring-line')
    line.hidden = !n
    if (!n) return
    el('monitoring-text').textContent = n.text
    el('monitoring-ask').textContent = n.kind === 'off' ? n.ask : ''
    const up = el('monitoring-upgrade')
    up.hidden = !(n.kind === 'off' && n.upgradeUrl)
    if (!up.hidden) up.href = n.upgradeUrl
    if (n.kind === 'off' && !monitoringAsked) {
      monitoringAsked = true
      send({ type: 'agent.browserMonitoringRecheck' }).catch(() => {})
    }
  } catch { /* the popup works without it */ }
}

// A browser linked to Coriqo on its own (no Shield app): whether it shares daily counts, and why it stopped.
async function renderShare() {
  try {
    const st = await send({ type: 'agent.browserLinkStatus' })
    const row = el('share-row')
    const line = el('share-line')
    const linked = !!st?.device && !st.shield
    row.hidden = !linked || !st.share?.visible
    line.hidden = true
    if (!linked) return
    const L = globalThis.CoriqoLink
    const t = L.tenantLabel(st.device.tenant || '')
    el('share-ws').textContent = t.region ? `${t.name}, ${t.region}` : t.name
    el('share-counts').checked = !!st.share.on
    el('share-counts').disabled = !!st.share.locked
    const say = (text) => { line.textContent = text; line.hidden = false }
    if (st.stopped === 'disconnected') say('Disconnected: this browser was removed from Coriqo. Nothing is being sent. Connect again to share.')
    else if (st.stopped === 'admin_off') say('Your Coriqo admin turned sharing off for browsers. Nothing is being sent.')
    else if (st.stopped === 'unsupported') say('Your Coriqo workspace asks for more than daily counts, which this browser does not send. Nothing is being sent.')
    else if (st.share.locked && st.share.on) say('Set by your administrator.')
    else if (st.lastError === 'clock') say("Coriqo refused the last send because this computer's clock is off.")
  } catch { /* the popup works without it */ }
}

// Pause Shield's checks on this tab's app for an hour (personal installs only; the pause is recorded).
async function renderPause(probed, app) {
  const box = el('pause-box')
  box.hidden = true
  const appKey = APP_KEY[app?.name]
  if (!appKey || !consented || probed.apps?.[appKey] === false) return
  const st = await withTimeout(send({ type: 'agent.pauseState' }), 1500).catch(() => null)
  if (!st) return
  const until = st.paused?.[appKey]
  // On the firm's tool register with no exception signed: the page ignores a pause, so say that instead of offering one.
  const policy = (await chrome.storage.local.get('shield_policy').catch(() => ({}))).shield_policy
  if (globalThis.ShieldRegister.registerLockedFor(policy, appKey, '')) {
    el('pause-text').textContent = `Checks stay on for ${app.name}. Your firm's tool register lists it, so it cannot be paused.`
    el('pause-btn').hidden = true
    box.classList.remove('on')
    box.hidden = false
    return
  }
  el('pause-btn').hidden = false
  // A browser linked to a Coriqo workspace follows its organisation: no new pause there.
  const linked = !!(await chrome.storage.local.get('coriqo_link').catch(() => ({}))).coriqo_link
  if (!until && (!st.allowed || linked)) return
  const btn = el('pause-btn')
  if (until) {
    const at = new Date(until).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
    el('pause-text').textContent = `Checks paused on ${app.name} until ${at}. Messages here go out unchecked, and the pause is noted in your record.`
    btn.textContent = 'Resume'
    box.classList.add('on')
  } else {
    el('pause-text').textContent = `Need to send something unchanged on ${app.name}?`
    btn.textContent = 'Pause 1 hour'
    box.classList.remove('on')
  }
  btn.onclick = async () => {
    const r = await withTimeout(send({ type: 'agent.pauseApp', app: appKey, minutes: until ? 0 : 60 }), 3000).catch(() => null)
    if (!r || r.error) { el('pause-text').textContent = r?.error ? `Could not pause: ${r.error}.` : 'Shield did not answer, try again.'; return }
    renderPause(probed, app)
  }
  box.hidden = false
}

async function refresh() {
  renderCoriqo().then(renderMonitoring)
  renderRegisterException()
  renderShare()
  renderExtraSites()
  // A cold worker can miss the timeout; fall back to what is stored rather than
  // showing "off" for someone whose capture is running.
  const asked = await withTimeout(send({ type: 'agent.getConsent' }), 3000).catch(() => null)
  consented = asked ? !!asked.granted : (await chrome.storage.local.get('consent')).consent?.version === globalThis.SHIELD_CONSENT_VERSION
  if (!consented) {
    // Nothing is checked or shown as "working" until the user has agreed.
    const endpoint = (await withTimeout(send({ type: 'agent.getEndpoint' }), 1500).catch(() => null))?.endpoint
      || FALLBACK_ENDPOINT
    lastRender = { probed: { state: 'off', endpoint }, app: await currentApp() }
    render(lastRender.probed, lastRender.app)
    el('gate-line').hidden = true
    return
  }
  const [probed, app] = await Promise.all([probe(), currentApp()])
  if (probed?.state === 'paired') renderCoriqo() // just paired: Shield can now say whether it is enrolled
  if (probed.state === 'unreachable') {
    // No local Shield answered. Whether that matters depends on whether one was ever set up.
    // Read straight from storage, not through the worker, so a slow worker cannot make it look unset.
    const [stored, managed] = await Promise.all([
      chrome.storage.local.get(['pinned_shield', 'endpoint', 'rollback', 'shield_policy', globalThis.ShieldStats.KEY]).catch(() => null),
      readManagedFlag(),
    ])
    const saved = stored?.endpoint
    probed.state = globalThis.ShieldStats.standaloneState({ state: 'unreachable', verifyFailed: probed.verifyFailed,
      // A failed storage read is "could not tell", which counts as expected.
      pin: stored ? stored.pinned_shield : true, managed,
      customEndpoint: !!saved && saved !== FALLBACK_ENDPOINT && saved !== LEGACY_ENDPOINT })
    stored ||= {}
    // A rollback seen earlier stays on screen until accepted, Shield answering or not.
    if (stored.rollback) probed.shorter = stored.rollback
    probed.counts = stored[globalThis.ShieldStats.KEY]
    // What the page checks use with no Shield answering: the last policy a paired Shield gave, else the defaults.
    probed.mode = stored.shield_policy?.mode || null
    probed.apps = stored.shield_policy?.apps || {}
  }
  // The counts and the per-message log live in this browser in every state, so read them always.
  const S = globalThis.ShieldStats
  const local = await chrome.storage.local.get([S.KEY, S.LOG_KEY]).catch(() => ({}))
  probed.counts ||= local[S.KEY]
  probed.log = local[S.LOG_KEY]
  lastRender = { probed, app }
  render(probed, app)
  renderPause(probed, app)
  await showGate(app)
}

// true / false from Chrome's managed storage, or null when it gives no answer in
// time (counted as expected). An absent policy area, or one that throws (some
// builds do with no policy), is "not managed", as readManaged and the worker say.
async function readManagedFlag() {
  const answer = globalThis.ShieldManaged.readManaged(chrome.storage).then((m) => m.managed)
  return withTimeout(answer, 1500).catch(() => null)
}

async function showGate(app) {
  const line = el('gate-line')
  line.hidden = true
  if (!app || !app.name) return
  const check = await pageCheck()
  const text = gateLine(check && check.gate, check)
  line.textContent = text
  line.hidden = !text
}

async function probe() {
  const check = await withTimeout(send({ type: 'agent.checkServer' }), 2500).catch(() => undefined)
  const endpoint = check?.endpoint || FALLBACK_ENDPOINT
  const state = check?.state || 'unreachable'
  if (state !== 'ok' && state !== 'paired') return { state, endpoint }
  try {
    const res = await withTimeout(fetch(baseOf(endpoint) + '/api/verify', { cache: 'no-store' }), 1500)
    if (!res.ok) throw new Error(String(res.status))
    const verify = await res.json()
    // The background worker owns the witness (one writer, so an Accept cannot
    // race a check); a shorter record stays flagged until "Accept".
    const noted = await withTimeout(send({ type: 'agent.noteWitness', total: verify.sealed_total }), 1500)
      .catch(() => null)
    if (noted?.shorter) return { state, endpoint, verify, apps: {}, shorter: noted.shorter }
    let apps = {}
    let mode = null
    try {
      const policy = await withTimeout(fetch(baseOf(endpoint) + '/api/policy', { cache: 'no-store' }), 1500)
      const p = await policy.json()
      apps = p.apps || {}
      mode = p.mode || null
    } catch { /* an older Shield: say nothing rather than guess */ }
    return { state, endpoint, verify, apps, mode }
  } catch {
    // It proved it is our Shield, then its record check failed: not "away", a warning.
    return { state: 'unreachable', endpoint, verifyFailed: true }
  }
}

async function currentApp() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
    const host = tab?.url ? new URL(tab.url).host : ''
    const seen = (await chrome.storage.local.get('last_capture')).last_capture || {}
    const today = (await chrome.storage.local.get('today')).today
    const health = (await chrome.storage.local.get('health_unmatched')).health_unmatched || {}
    const stale = Object.keys(health).filter((k) => Date.now() - health[k] < 24 * 3600 * 1000)
      .map((k) => ({ claude: 'Claude', chatgpt: 'ChatGPT' })[k]).filter(Boolean)
    const name = APPS[host] || null
    // Known AI tools Shield does not check yet. Shown here only; the host is never recorded or sent.
    let aiTool = null
    let optional = null
    let enabledExtra = null
    let discovered = null
    let discoveredReported = false
    if (!name && host) {
      const hostname = new URL(tab.url).hostname
      const D = globalThis.ShieldAiDomains
      const curated = D.optionalSite(hostname, globalThis.SHIELD_OPTIONAL_SITES)
      if (curated) {
        // Switched on by policy: Shield checks it, so say that (not "doesn't watch").
        const policy = (await chrome.storage.local.get('shield_policy')).shield_policy
        const on = globalThis.SHIELD_EXTRA_SITES.cleanExtraSites(policy?.extra_sites, globalThis.SHIELD_OPTIONAL_SITES)
        if (on.some((s) => s.host === curated.host)) enabledExtra = curated
        else optional = curated
      } else {
        aiTool = D.knownAiTool(hostname, await D.loadAiDomains())
        // Spotted by broad mode (discovery.js) from its own traffic; kept on this device only.
        const DISC = globalThis.SHIELD_DISCOVERY
        const h = DISC.hostOfTabUrl(tab.url)
        if (!aiTool && h && DISC.cleanMap((await chrome.storage.local.get(DISC.STORE_KEY))[DISC.STORE_KEY])[h]) {
          discovered = h
          // Reported (host-level facts only) while broad mode is on to a paired Shield or a Coriqo-connected browser that shares.
          let managedSync
          try { managedSync = (await chrome.storage.managed.get('coriqo_browser_sync'))?.coriqo_browser_sync } catch { /* none */ }
          discoveredReported = !!DISC.reportRoute(await chrome.storage.local.get(DISC.REPORT_KEYS), managedSync)
        }
      }
    }
    return { host, name, lastSeen: seen[host] || null, outdated: stale, aiTool, optional, enabledExtra, discovered, discoveredReported,
      seen, notedToday: today?.day === new Date().toDateString() ? today.n : 0 }
  } catch {
    return { host: '', name: null, lastSeen: null, seen: {}, notedToday: 0 }
  }
}

/*
 * Ask the open tab's content script what it found (activeTab, no new
 * permission). No answer means its scripts are not running there. The reply
 * holds control shapes and the gate's state only, never what was typed.
 */
async function pageCheck() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
    if (!tab || tab.id == null) return null
    return await withTimeout(new Promise((resolve) => {
      try {
        chrome.tabs.sendMessage(tab.id, { type: 'shield.pageCheck' }, { frameId: 0 }, (r) => { void chrome.runtime.lastError; resolve(r || null) })
      } catch { resolve(null) }
    }), 1500)
  } catch { return null }
}

/*
 * One plain line for what the gate last did on this page, with where to fix it,
 * or '' when there is nothing to say. Values are those of data-shield-gate.
 */
function gateLine(gate, check) {
  if (!check) return 'Shield\'s page checks are not running in this tab. Reload the tab. If this stays, choose Report a problem and send it to us.'
  const g = check.gate || ''
  if (g.startsWith('off:')) return 'Shield\'s page checks did not finish starting here. Reload the tab, or update the extension at chrome://extensions.'
  if (g.startsWith('skip:no-compose')) return 'Shield could not tell which box on this page is the message box, so your last message was not checked. Choose Report a problem and send it to us.'
  if (g.startsWith('skip:excluded')) return 'Your last Enter was in a search, rename or dialog field, which Shield does not check.'
  if (g === 'skip:not-governing:nc:all' || g.startsWith('skip:not-governing:nc')) return 'Capture is off, so messages here are not checked. Choose Review and turn on.'
  if (g.startsWith('skip:not-governing')) return 'Shield is set not to check this app, so messages here are not checked. Turn it on in Shield, Settings.'
  return ''
}

function ago(ms) {
  const mins = Math.max(1, Math.round((Date.now() - ms) / 60000))
  if (mins < 60) return `${mins} min ago`
  const hours = Math.round(mins / 60)
  if (hours < 48) return `${hours} h ago`
  return `${Math.round(hours / 24)} days ago`
}


const showNotices = (incidents) => globalThis.ShieldNotices.showNotices(el, chrome.storage.local, incidents)

// The Shield app, or one of its tabs (the record lives on "ledger").
function openShield(tab) {
  chrome.tabs.create({ url: baseOf(currentEndpoint) + '/shield' + (tab ? `?tab=${tab}` : '') })
  window.close()
}

function render({ state, endpoint, verify, apps, mode, shorter, counts, log }, app) {
  el('stats').hidden = true
  showNotices(null)
  currentEndpoint = endpoint || FALLBACK_ENDPOINT
  el('version').textContent = `v${chrome.runtime.getManifest?.().version ?? ''}`
  const set = (kind, icon, title, detail) => {
    el('status').className = `status ${kind}`
    // All well: a small "On" pill in the header, details on hover. The card
    // is for states that need the person (off, not running, failed).
    const calm = kind === 'ok' || kind === 'notice'
    el('status').hidden = calm
    el('on-pill').hidden = !calm
    el('on-pill').classList.toggle('warn', kind === 'notice')
    el('on-pill-text').textContent = kind === 'notice' ? 'Check record' : 'On'
    el('on-pill').title = `${title}. ${detail}`
    el('on-pill').setAttribute('aria-label', `${title}. ${detail}`)
    drawIcon(icon)
    el('state-title').textContent = title
    el('state-detail').textContent = detail
  }
  const primary = el('open-shield')
  el('help').hidden = true
  el('desktop-line').hidden = true
  el('trust').hidden = true
  el('accept').hidden = true
  primary.hidden = false
  primary.textContent = 'Open the Shield app'
  delete primary.dataset.ledger
  el('tab').textContent = ''

  if (state === 'off') {
    set('wait', 'off', 'Capture is off',
      'Shield is not recording anything from your browser. Review what it does, then turn it on.')
    primary.textContent = 'Review and turn on'
    primary.dataset.welcome = '1'
    return
  }
  delete primary.dataset.welcome
  if (state === 'mismatch') {
    set('bad', 'alert', "That isn't your Shield",
      "Something else on this Mac is answering at Shield's address, so nothing is being sent to it.")
    primary.hidden = true
    el('trust').hidden = false
    return
  }
  if (state === 'unverifiable') {
    set('bad', 'alert', "Shield can't prove who it is",
      'This Shield is too old to pair with the extension. Update it, then reopen this window.')
    primary.hidden = true
    return
  }
  const showShorter = (sh) => set('bad', 'failed', "Shield's record is shorter than it was",
    `It held ${sh.was} sealed entries and now holds ${sh.now}. Something deleted or reset it.`)
  if (shorter && (state === 'unreachable' || state === 'away' || state === 'protecting')) {
    // Warnings win over the calm states.
    showShorter(shorter)
    el('accept').hidden = false
    el('help').hidden = false
    primary.textContent = 'Check again'
    primary.dataset.retry = '1'
    return
  }
  if (state === 'unreachable') {
    set('bad', 'alert', "Shield isn't running",
      'Messages you send now are held here for a short while, up to 50, then dropped.')
    el('help').hidden = false
    primary.textContent = 'Check again'
    primary.dataset.retry = '1'
    return
  }
  const S = globalThis.ShieldStats
  const week = () => S.weekLine(S.summarize(counts, Date.now(), 7), S.summarize(counts, Date.now(), 1))
  const week7 = S.summarize(counts, Date.now(), 7)
  // Lead with what Shield did for you, in every working state.
  if (week7.checked && (state === 'protecting' || state === 'away' || state === 'paired' || state === 'ok')) {
    for (const k of ['secrets', 'personal', 'checked']) {
      el(`stat-${k}`).textContent = week7[k]
      el(`stat-${k}`).parentElement.classList.toggle('hit', k !== 'checked' && week7[k] > 0)
    }
    el('stats').hidden = false
  }
  if (state === 'protecting') {
    // No desktop app, and none expected: the in-page checks are the product here.
    set('ok', 'on', 'Protecting this browser', week7.checked ? 'Checks run on the page, before anything is sent.' : week())
    primary.hidden = true
    // Only pitch the desktop app on a quiet popup, not under the stats.
    el('desktop-line').hidden = !el('stats').hidden
  } else if (state === 'away') {
    // A Shield was set up here and has stopped answering: say so, calmly.
    set('wait', 'off', "Your Shield desktop app isn't answering",
      `It was set up for this browser and has not answered just now. Checks in this browser still run. ${week()} ` +
      'Notes for its sealed record are held here for a short while, up to 50, then dropped.')
    el('help').hidden = false
    primary.textContent = 'Check again'
    primary.dataset.retry = '1'
  }
  if (state !== 'protecting' && state !== 'away') delete primary.dataset.retry
  const v = verify || {}
  if (state === 'protecting' || state === 'away') {
    // status set above
  } else if (shorter) {
    showShorter(shorter)
    el('accept').hidden = false
  } else {
    const r = globalThis.ShieldNotices.recordState(v)
    const title = r.kind === 'ok' && state === 'paired' ? 'Paired with your Shield' : r.title
    set(r.kind, r.kind === 'bad' ? 'failed' : 'verified', title, r.kind === 'bad'
      ? `${r.detail} ${globalThis.ShieldNotices.NEXT_STEP.bad}`
      : r.detail)
    if (r.kind === 'bad') { primary.textContent = 'Open the record'; primary.dataset.ledger = '1' }
  }
  // Notices are history; a red card already says what is wrong now.
  showNotices(el('status').classList.contains('bad') ? null : v.incidents)
  // A failure status must not sit under a reassuring summary.
  if (el('status').classList.contains('bad')) el('stats').hidden = true
  const tab = el('tab')
  const appKey = APP_KEY[app.name]
  if (app.name && apps && apps[appKey] === false) {
    tab.textContent = `Shield is set not to record ${app.name}. Turn it on in Shield's settings and messages here will be noted.`
  } else if (app.name) {
    const b = Object.assign(document.createElement('b'), { textContent: app.name })
    const last = S.lastFor(log, appKey, Date.now())
    if (last && Date.now() - last.at < STALE_AFTER_MS) {
      const b2 = Object.assign(document.createElement('b'), { textContent: `Your last message here (${ago(last.at)}): ` })
      tab.append(b2, S.outcomeLine(last), ' Shield watches ', b, ' on this tab.')
    } else if (app.lastSeen && Date.now() - app.lastSeen < STALE_AFTER_MS) {
      tab.append('Shield watches ', b, ` on this tab. Last message noted ${ago(app.lastSeen)}.`)
    } else {
      tab.append('Shield watches ', b, app.lastSeen
        ? ` on this tab, but has not noted a message in over a week. Send one to check it still works.`
        : ' on this tab. No message noted yet. Send one to check it works.')
    }
  } else if (app.enabledExtra) {
    tab.textContent = `Shield checks ${app.enabledExtra.vendor} on this tab: your administrator turned it on.`
  } else if (app.optional) {
    tab.textContent = `${app.optional.vendor} is an AI tool Shield can check, but it is not turned on here. An admin can turn it on in Shield policy.`
  } else if (app.aiTool) {
    tab.textContent = `${app.aiTool} is an AI tool Shield doesn't check yet.`
  } else if (app.discovered) {
    tab.textContent = globalThis.SHIELD_DISCOVERY.popupLine(app.discovered, app.discoveredReported)
  } else if (app.host) {
    tab.textContent = "Shield isn't active on this site."
  }
  if (!app.name && !app.enabledExtra && state !== 'off') {
    // The fastest way to see Shield work: open a chat it covers.
    const go = Object.assign(document.createElement('a'), { href: 'https://chatgpt.com/', textContent: 'Try it on ChatGPT', className: 'try' })
    go.addEventListener('click', (ev) => { ev.preventDefault(); chrome.tabs.create({ url: go.href }); window.close() })
    tab.append(' ', go)
  }
  if (app.name && !(apps && apps[appKey] === false)) tab.append(' ' + protection(appKey, mode))
  if (app.outdated && app.outdated.length) {
    tab.append(` Shield may be out of date for ${app.outdated.join(' and ')}: chat traffic it does not recognise was seen.`)
  }
  // The stats row already counts messages; don't repeat it in prose.
  if (app.notedToday > 0 && el('stats').hidden) {
    tab.append(` ${app.notedToday} ${app.notedToday === 1 ? 'message' : 'messages'} noted today across all apps.`)
  }
}

// What happens to a message sent from this tab, in one sentence. Only Claude
// and ChatGPT send their messages as JSON the extension can read and rewrite.
function protection(appKey, mode) {
  if (appKey !== 'claude' && appKey !== 'chatgpt') {
    if (mode === 'observe') return 'Messages go out unchanged: Shield is set to record only.'
    return 'Shield checks your message in the box when you press Enter or Send, and replaces personal details there first. Best effort: not yet confirmed on every page. If it cannot find the box, it says so below.'
  }
  if (mode === 'observe') return 'Messages go out unchanged: Shield is set to record only.'
  if (mode === 'block') return 'Personal details are replaced before a message leaves this page, and high-risk messages are stopped.'
  return 'Personal details are replaced before a message leaves this page.'
}

function wire() {
  // A link the worker is finishing (the sign-in page may be closed): the line follows it.
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return
    if (['coriqo_session', 'coriqo_link', 'coriqo_link_pending', globalThis.CoriqoLinkJob.JOB_KEY].some((k) => k in changes)) renderCoriqo()
    if (['coriqo_link', globalThis.CoriqoLink.MONITORING_KEY].some((k) => k in changes)) renderMonitoring()
    if ('shield_policy' in changes) renderRegisterException()
  })
  el('share-counts').addEventListener('change', async () => {
    await send({ type: 'agent.browserSetShare', on: el('share-counts').checked })
    renderShare()
  })
  el('connect-coriqo').addEventListener('click', () => {
    if (coriqoOff) return
    chrome.tabs.create({ url: chrome.runtime.getURL('login.html') })
    window.close()
  })
  el('open-dashboard').addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('dashboard.html') })
    window.close()
  })
  el('open-shield').addEventListener('click', async (ev) => {
    if (ev.currentTarget.dataset.welcome) {
      chrome.tabs.create({ url: chrome.runtime.getURL('welcome.html') })
      window.close()
      return
    }
    if (ev.currentTarget.dataset.retry) { await refresh(); return }
    openShield(ev.currentTarget.dataset.ledger ? 'ledger' : null)
  })
  el('notice-open').addEventListener('click', () => openShield('ledger'))
  el('trust').addEventListener('click', async () => {
    await send({ type: 'agent.checkServer', trustCurrent: true })
    await refresh()
  })
  el('accept').addEventListener('click', async () => {
    const button = el('accept')
    const check = await withTimeout(fetch(baseOf(currentEndpoint) + '/api/verify', { cache: 'no-store' }).then((r) => r.json()), 3000).catch(() => null)
    if (check && Number.isInteger(check.sealed_total)) {
      const done = await withTimeout(send({ type: 'agent.acceptRecord', total: check.sealed_total }), 3000).catch(() => null)
      if (done && !done.error) { await refresh(); return }
    }
    // Say so, rather than leaving the warning in place with no reaction.
    const label = button.textContent
    button.textContent = 'Shield did not answer, try again'
    setTimeout(() => { button.textContent = label }, 2500)
  })
  el('open-privacy').addEventListener('click', (ev) => {
    ev.preventDefault()
    chrome.tabs.create({ url: chrome.runtime.getURL('PRIVACY.md') })
    window.close()
  })
  el('open-settings').addEventListener('click', () => {
    chrome.runtime.openOptionsPage()
    window.close()
  })
  // One click for support: the extension's state and what it found on this tab. Never anything you wrote.
  el('report').addEventListener('click', async (ev) => {
    ev.preventDefault()
    const check = await pageCheck()
    const { probed, app } = lastRender || {}
    const out = {
      extension: chrome.runtime.getManifest?.().version ?? '?',
      extension_id: chrome.runtime.id,
      browser: navigator.userAgent,
      shield_address: probed?.endpoint ?? '?',
      shield_state: probed?.state ?? '?',
      sealed_entries: probed?.verify?.sealed_total ?? '?',
      record_intact: probed?.verify?.tamper_evident ?? '?',
      apps_on: probed?.apps ?? {},
      noted_today: app?.notedToday ?? 0,
      last_noted: Object.fromEntries(Object.entries(app?.seen ?? {}).map(([h, ms]) => [h, new Date(ms).toISOString()])),
      page: check || 'no answer: the content scripts are not running in this tab',
    }
    navigator.clipboard.writeText(JSON.stringify(out, null, 2))
    el('report').textContent = 'Copied. Paste it into your message to us.'
    setTimeout(() => { el('report').textContent = 'Report a problem with this page' }, 2000)
  })
}
