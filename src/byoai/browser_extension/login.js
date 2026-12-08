/**
 * Coriqo account sign-in for the extension — the login building block for
 * the public self-serve install path.
 *
 * Deliberately NOT wired into `chrome.runtime.onInstalled` yet: today's
 * extension only supports pairing with a LOCAL Shield server
 * (`background.js`'s `isLocalEndpoint()` refuses anything else) — the
 * direct-to-Coriqo capture pipeline this login is *for* (WebCrypto device
 * key, JS redaction rules, direct sync) does not
 * exist yet. Gating the current, working, local-only flow behind a login
 * wall with no capture behind it would only add friction for zero benefit.
 * This page is reachable today as an optional, manual entry point (a link
 * in the popup's Details panel) so the auth half can be built, tested and
 * committed independently of that data-plane work.
 *
 * Talks directly to Coriqo's public (no-JWT) endpoints from the
 * extension's own origin — the same "CORS answers for our origin, no host
 * permission needed" approach already used for the local Shield pairing
 * check in `background.js`, and the one `/v1/shield/*` already relies on.
 * `/api/v1/auth/*` needs the same allowance on Coriqo's side; this file
 * assumes it exists rather than working around its
 * absence.
 */
const API_BASE_KEY = 'coriqo_api_base'
const SESSION_KEY = 'coriqo_session'
const CLIENT_ID_KEY = 'coriqo_client_id'
// No default here: CoriqoLink.resolveBase falls back to https://app.coriqo.io.
// http to this computer is allowed only in an unpacked build (no update_url).
const isDevBuild = () => !chrome.runtime.getManifest().update_url

const el = (id) => document.getElementById(id)
// The person's coarse region (usa, uk, eu, ca, au or null), the same everywhere on this page.
const localRegion = () => globalThis.CoriqoLink.detectRegion({ language: navigator.language, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone })

// The administrator's decision (managed storage), read the way shield_port is.
async function getPolicy() {
  let raw = {}
  try { raw = (await chrome.storage.managed?.get(['coriqo_link', 'coriqo_api_base'])) || {} } catch { /* none */ }
  return globalThis.CoriqoLink.linkPolicy(raw)
}

async function getApiBase() {
  const policy = await getPolicy()
  const v = await new Promise((resolve) => chrome.storage.local.get(API_BASE_KEY, resolve))
  return globalThis.CoriqoLink.resolveBase({ policy, stored: v[API_BASE_KEY], devBuild: isDevBuild() })
}

const BAD_BASE_TEXT = 'The saved Coriqo address is not allowed in this build (it must be https://). Remove the saved address to use the default.'
const OFF_TEXT = 'Your organisation has turned off connecting to Coriqo on this computer.'

function getClientId() {
  // Validate after the callback, inside the promise: a throw in the callback itself would
  // never reject, and sign-in would hang with no message.
  return new Promise((resolve, reject) => chrome.storage.local.get(CLIENT_ID_KEY, (v) => {
    try {
      resolve(globalThis.CoriqoLink.checkClientId(v[CLIENT_ID_KEY] || globalThis.CoriqoLink.CLIENT_ID))
    } catch (err) {
      reject(err)
    }
  }))
}

// The session, renewed first when its access token is about to run out (CoriqoLink.extensionSession).
// `lastRenewal` says how that went: 'ended' when Coriqo refused, 'offline' (with `stale`) when it was unreachable.
// `needToken`: the caller sends the access token now; a session kept with only its refresh token is renewed for it.
let lastRenewal = { reason: 'none' }
async function getSession({ needToken = false } = {}) {
  lastRenewal = await globalThis.CoriqoLink.extensionSession(globalThis.chrome, { needToken })
  return lastRenewal.session || null
}
const OFFLINE_TEXT = "Couldn't reach Coriqo to renew your sign-in. Check your connection and try again."

globalThis.CoriqoLink?.closeStorageToContentScripts() // before anything here writes the sign-in (see coriqo-link.js)

function setSession(session) {
  return new Promise((resolve) => chrome.storage.local.set({ [SESSION_KEY]: session },
    () => chrome.storage.local.remove([SKIP_KEY, globalThis.CoriqoLink.ENDED_KEY], resolve)))
}

function clearSession() {
  return new Promise((resolve) => chrome.storage.local.remove([SESSION_KEY, SKIP_KEY, globalThis.CoriqoLink.ENDED_KEY], resolve))
}

const LINK_KEY = 'coriqo_link'
const SKIP_KEY = 'coriqo_skipped'
const PIN_KEY = 'pinned_shield' // background.js pins the paired Shield's key here

function sendBg(msg) {
  return new Promise((resolve) => chrome.runtime.sendMessage(msg, (r) => resolve(r)))
}

// Resolves true only once a session was stored; every other outcome is false.
async function onOAuth() {
  if (!(await getPolicy()).enabled) { setMsg('request-msg', OFF_TEXT, 'bad'); return false }
  chrome.storage.local.remove(SKIP_KEY)
  el('oauth-start').disabled = true
  setMsg('request-msg', 'Opening Coriqo…')
  try {
    const L = globalThis.CoriqoLink
    const base = await getApiBase()
    const clientId = await getClientId()
    const redirectUri = chrome.identity.getRedirectURL()
    const pkce = await L.makePkce(crypto)
    const linked = await new Promise((r) => chrome.storage.local.get(LINK_KEY, (v) => r(v[LINK_KEY] || null)))
    const regionHint = localRegion() || undefined
    // A hint only: the workspace used last (a valid slug, from an unexpired session or the link), else just the
    // region and Coriqo picks. The workspace list after sign-in is still there to change it.
    const tenantHint = [linked?.tenant, (await chrome.storage.local.get(SESSION_KEY))[SESSION_KEY]?.tenant_slug].find((t) => typeof t === 'string' && L.isTenantSlug(t))
    const url = L.buildAuthorizeUrl({ base, clientId, redirectUri, challenge: pkce.challenge, state: pkce.state, tenant: tenantHint, region: regionHint })
    const returned = await chrome.identity.launchWebAuthFlow({ url, interactive: true })
    const code = L.parseRedirect(returned, { redirectUri, state: pkce.state })
    const t = await L.exchangeCode({ fetchImpl: fetch, base, clientId, redirectUri, code, verifier: pkce.verifier })
    const list = t.tenants.length ? t.tenants : (t.tenant_slug ? [t.tenant_slug] : [])
    const tenant = L.pickTenant(list, regionHint, t.tenant_slug)
    if (!tenant) {
      showStep('join'); setMsg('request-msg', '')
      setMsg('join-msg', 'This account has no workspace yet. If you just paid, give it a minute and sign in again. Otherwise choose Join Coriqo.', 'bad')
      return false
    }
    // base and client_id: the refresh token is only ever sent back to the Coriqo, and as the client, it came from.
    await setSession({ access_token: t.access_token, ...(t.refresh_token ? { refresh_token: t.refresh_token } : {}),
      base, client_id: clientId, email: t.email || '', tenant_slug: tenant,
      tenants: list, at: Date.now(), expires_at: t.expires_at, via: 'oauth' })
    setMsg('request-msg', '')
    await showDone()
    if (autoLinkAfterSignIn) {
      await autoLink(t.tenant_slug, list)
      closeSoonIfLinked()
    }
    return true
  } catch (err) {
    const m = err?.message || ''
    setMsg('request-msg',
      m === 'denied' || /canceled|cancelled|did not approve/i.test(m) ? 'Sign-in was cancelled.'
        : /only one web auth flow/i.test(m) ? 'A Coriqo sign-in window is already open. Finish signing in there, or close it and try again.'
        : m === 'no_tenant' ? 'Your account has no workspace yet. Ask your Coriqo admin to add you.'
          : m === 'bad_base' ? 'The Coriqo address must start with https://.'
          : m === 'bad_client_id' ? 'The saved Coriqo client id is not valid.'
            : /^http:/.test(m) ? 'Coriqo had a problem. Try again shortly.'
              : "Couldn't sign in. Check your connection and try again." + (isDevBuild() && m ? ` (${m})` : ''), 'bad')
    if (isDevBuild()) console.error('Coriqo sign-in failed:', err)
    return false
  } finally {
    el('oauth-start').disabled = false
  }
}

// Signed in from this page: connect this computer straight away, through the paired Shield app or, with
// no Shield app here and none ever paired, as this browser on its own. Asks only when there is a real
// choice. Several workspaces and Coriqo named none: the list opens and the pick connects. Over the plan's
// devices, a pending or refused address, or anything else: onConnect says so and leaves the Connect
// button. Already connected: showDone already shows it. Not for the join path, which has its own
// cancellable connect.
let autoLinkAfterSignIn = true
async function autoLink(preferred, tenants) {
  // Connected already (stored, or Shield says it is enrolled): never a second link request.
  if (globalThis.CoriqoLink.isLinked(await globalThis.CoriqoLink.adoptShieldLink().catch(() => null))) return
  let check = null
  try { check = await sendBg({ type: 'agent.checkServer' }) } catch { return }
  const pinnedAny = await new Promise((r) => chrome.storage.local.get(PIN_KEY, (v) => r(v?.[PIN_KEY])))
  const shieldHere = ['ok', 'paired'].includes(check?.state)
  const browserOnly = check?.state === 'unreachable' && !pinnedAny
  // Something else answered where Shield should be, or a paired Shield is not answering: the person decides.
  if (!shieldHere && !browserOnly) return
  // A browser-only link sends the share choice: wait for the box to show its real (or managed) value.
  if (browserOnly) await renderShare()
  if (tenants.length > 1 && !tenants.includes(preferred)) {
    el('tenant-field').open = true
    setMsg('connect-msg', 'Choose the workspace to connect this computer to.')
    el('tenants').addEventListener('change', async () => { await onConnect(); closeSoonIfLinked() }, { once: true })
    return
  }
  await onConnect()
}

// Signed in and connected from this page: nothing is left to do here, so the tab closes after a short
// pause that shows the connected card. "Keep it open" stops it; any later step on the page is unaffected.
const AUTO_CLOSE_MS = 4000
let closeTimer = null
function closeSoonIfLinked() {
  if (el('linked-card').hidden || closeTimer) return
  el('closing').hidden = false
  closeTimer = setTimeout(closeThisTab, AUTO_CLOSE_MS)
}
function cancelClose() {
  clearTimeout(closeTimer); closeTimer = null
  el('closing').hidden = true
}
// Chrome lets a page close only windows its script opened, and this tab was opened by the popup or the
// welcome page: the extension removes its own tab instead (no permission needed), window.close as a fallback.
async function closeThisTab() {
  closeTimer = null
  try {
    const tab = await chrome.tabs.getCurrent()
    if (tab?.id != null) return await chrome.tabs.remove(tab.id)
  } catch { /* fall through */ }
  try { window.close() } catch { /* stays open */ }
}

const PENDING_JOIN_KEY = 'coriqo_pending_join'

// Send the person to Coriqo's pay-to-join page for the region nearest them, and remember that we
// did, so only a join we started can be finished by a message from that page (see background.js).
async function onJoin(msgId = 'join-msg') {
  if (!(await getPolicy()).enabled) return setMsg(msgId, OFF_TEXT, 'bad')
  try {
    const L = globalThis.CoriqoLink
    const region = localRegion()
    const guess = L.JOIN_REGIONS.includes(region) ? region : undefined
    const state = L.makeJoinState()
    const url = L.joinUrl({ base: await getApiBase(), region: guess, state })
    await new Promise((r) => chrome.storage.local.set({ [PENDING_JOIN_KEY]: { region: guess || null, state, at: Date.now() } }, r))
    chrome.tabs.create({ url })
    setMsg(msgId, 'Opened Coriqo in a new tab. Come back here when you are done.', 'ok')
  } catch (err) {
    setMsg(msgId, err?.message === 'bad_base' ? BAD_BASE_TEXT : "Couldn't open Coriqo. Try again.", 'bad')
  }
}

const AUTO_CONNECT_MS = 5000

// The person ticked "connect" on Coriqo's page, but still gets a visible few seconds to stop it.
// Resolves true when the time runs out, false if they press Cancel.
function confirmAutoConnect(ms = AUTO_CONNECT_MS, workspace = '') {
  return new Promise((resolve) => {
    const box = el('auto-status')
    el('auto-ws').textContent = workspace // the person sees which workspace is about to be connected
    const cancel = el('auto-cancel')
    box.hidden = false
    // The workspace is fixed while the status shows, so what is connected is what was joined.
    const radios = [...document.querySelectorAll('#tenants input[name=tenant]')]
    radios.forEach((r) => { r.disabled = true })
    const done = (go) => {
      clearTimeout(timer); cancel.removeEventListener('click', stop); box.hidden = true
      radios.forEach((r) => { r.disabled = false })
      resolve(go)
    }
    const stop = () => done(false)
    const timer = setTimeout(() => done(true), ms)
    cancel.addEventListener('click', stop)
  })
}

// A pending join older than the hour is forgotten, whenever the login page opens.
async function clearStalePendingJoin() {
  const pending = await new Promise((r) => chrome.storage.local.get(PENDING_JOIN_KEY, (v) => r(v[PENDING_JOIN_KEY] || null)))
  if (pending && !globalThis.CoriqoLink.isPendingJoinFresh(pending)) {
    await new Promise((r) => chrome.storage.local.remove(PENDING_JOIN_KEY, r))
  }
}

// Opened by the background script after the pay-to-join page says the person finished: sign in, and
// connect this computer if they ticked that box there (after a short, cancellable pause). Runs once;
// the flag is consumed. It connects only with the session this run just created, in the joined workspace.
async function runAfterJoin() {
  const L = globalThis.CoriqoLink
  const pending = (await new Promise((r) => chrome.storage.local.get(PENDING_JOIN_KEY, (v) => r(v[PENDING_JOIN_KEY] || null))))
  if (!pending?.accepted) return false
  if (!L.isPendingJoinFresh(pending)) {
    await new Promise((r) => chrome.storage.local.remove(PENDING_JOIN_KEY, r))
    return false
  }
  const startedAt = Date.now()
  autoLinkAfterSignIn = false // the join path connects only after its own visible, cancellable pause
  const signedIn = await onOAuth().finally(() => { autoLinkAfterSignIn = true })
  if (signedIn !== true) {
    // The join stays (the hour still runs) but is open to one more message from Coriqo's page, so a closed
    // sign-in window or a workspace that is still being set up does not lose it.
    await new Promise((r) => chrome.storage.local.set({ [PENDING_JOIN_KEY]: { ...pending, accepted: false } }, r))
    return true
  }
  // Signed in: the join is used up, so a repeated message cannot run it again.
  await new Promise((r) => chrome.storage.local.remove(PENDING_JOIN_KEY, r))
  if (!pending.connect) return true
  const session = await getSession()
  if (session?.via !== 'oauth' || !(session.at >= startedAt) || session.tenant_slug !== pending.tenant) return true
  if (!(await confirmAutoConnect(undefined, L.workspaceName(pending.tenant)))) return true
  // The window was open for seconds: look again at who is signed in and which workspace is picked.
  const again = await getSession()
  const picked = document.querySelector('#tenants input[name=tenant]:checked')?.value || again?.tenant_slug
  if (again?.via !== 'oauth' || !(again.at >= startedAt) || again.tenant_slug !== pending.tenant || picked !== pending.tenant) return true
  if (!(await getPolicy()).enabled) return true
  await onConnect(pending.tenant)
  closeSoonIfLinked()
  return true
}

async function showDone() {
  const session = await getSession()
  el('done-email').textContent = session.email || ''
  const L = globalThis.CoriqoLink
  const tenants = session.tenants || []
  const region = localRegion()
  const picked = L.pickTenant(tenants, region, session.tenant_slug)
  const wrap = el('tenants')
  wrap.replaceChildren(...tenants.map((slug) => {
    const lab = L.tenantLabel(slug)
    const row = document.createElement('label')
    row.className = 'choice'
    const radio = Object.assign(document.createElement('input'), { type: 'radio', name: 'tenant', value: slug, checked: slug === picked })
    const text = document.createElement('span')
    const name = Object.assign(document.createElement('span'), { className: 'name', textContent: lab.name })
    text.append(name)
    if (lab.region) text.append(Object.assign(document.createElement('span'), { className: 'region', textContent: lab.region }))
    row.append(radio, text)
    if (lab.regionKey && lab.regionKey === region && tenants.length > 1) {
      row.append(Object.assign(document.createElement('span'), { className: 'tag', textContent: 'Near you' }))
    }
    return row
  }))
  el('tenant-field').hidden = tenants.length < 2
  // The nearest workspace is already chosen; the list stays folded away unless asked for.
  el('nearest').hidden = tenants.length < 2
  el('nearest-name').textContent = L.workspaceName(picked || session.tenant_slug)
  el('nearest-tag').hidden = !(region && L.tenantLabel(picked).regionKey === region)
  el('done-workspace').textContent = L.workspaceName(picked || session.tenant_slug)
  // OAuth sessions can connect a computer; a magic-link session has no
  // device-enrolment right, so the card is not offered.
  el('connect-card').hidden = session.via !== 'oauth'
  el('linked-card').hidden = true
  el('dashboard').hidden = false
  if (session.via === 'oauth') renderShare()
  // The Coriqo address in use is where its web app lives (sign-in and joining open there too).
  // The link opens the dashboard of the workspace shown, not whichever one this browser used last.
  let apiBase = null
  try { apiBase = L.checkBase(await getApiBase()) } catch { /* no usable address: no link */ }
  const linkedNow = await new Promise((r) => chrome.storage.local.get(LINK_KEY, (v) => r(v[LINK_KEY] || null)))
  const pointDashboard = (slug) => {
    if (!apiBase) { el('dashboard').hidden = true; el('dashboard-2').hidden = true; return }
    // This computer's page when it is connected to that workspace; otherwise the device list there.
    const device = linkedNow?.tenant === slug ? linkedNow.device_id : null
    el('dashboard').href = L.dashboardUrl(apiBase, slug, device)
    el('dashboard-2').href = L.dashboardUrl(apiBase, slug, device)
  }
  pointDashboard(picked || session.tenant_slug)
  wrap.addEventListener('change', () => {
    const v = document.querySelector('#tenants input[name=tenant]:checked')?.value
    if (v) { el('share-ws').textContent = L.workspaceName(v); pointDashboard(v) }
  })
  // Storage may be empty while Shield here is enrolled (the extension was reloaded): Shield is asked first.
  const linked = await L.adoptShieldLink().catch(() => null)
  if (L.isLinked(linked)) showLinked(linked)
  showStep('done')
  // The browser-only note is for a computer with no Shield app: none answers and none was ever paired.
  // Fails safe: hidden only when a Shield app answers or one was paired before; an error, no answer
  // or an unknown state shows the note.
  let check = null
  let pinnedAny = null
  try { check = await sendBg({ type: 'agent.checkServer' }) } catch { /* treated as not found */ }
  try { pinnedAny = await new Promise((r) => chrome.storage.local.get(PIN_KEY, (v) => r(v?.[PIN_KEY]))) } catch { /* none */ }
  el('upsell-card').hidden = shieldFound(check, pinnedAny)
}

// A Shield app is positively there: it answered as ours, or one was paired before.
function shieldFound(check, pinnedAny) {
  return !!pinnedAny || ['ok', 'paired'].includes(check?.state)
}

// Shield on this computer is enrolled already: keep that as the link record and show the connected card.
async function showAlreadyLinked(link) {
  await new Promise((r) => chrome.storage.local.set({ [LINK_KEY]: link }, r))
  await globalThis.CoriqoLink.dropAccessToken(chrome.storage.local) // linked: only the refresh token is kept
  setMsg('connect-msg', '')
  el('connect').disabled = false
  showLinked(link)
}

// After a link: the form gives way to where the computer stands and the next step.
function showLinked(link) {
  const L = globalThis.CoriqoLink
  el('linked-text').textContent = link.tenant ? `This computer is connected to ${L.workspaceName(link.tenant)}.`
    : 'This computer is connected to Coriqo.'
  el('linked-device').textContent = L.linkDevice(link)
  el('linked-device').hidden = !L.linkDevice(link)
  el('linked-card').hidden = false
  el('connect-card').hidden = true
  el('page-title').textContent = 'Shield is connected'
  el('awaiting-pill').hidden = true
  chrome.storage.local.remove(L.PENDING_LINK_KEY)
  el('dashboard').hidden = true // the card carries the link
  // ...to the workspace this computer is connected to.
  try {
    const u = new URL(el('dashboard-2').href)
    if (u.protocol !== 'chrome-extension:' && link.tenant) el('dashboard-2').href = L.dashboardUrl(u.origin, link.tenant, link.device_id)
  } catch { /* not set yet: showDone sets it */ }
}

// Shield refuses a Coriqo address its administrator has not listed. Say that plainly and keep the
// fix for IT folded away, naming the exact setting.
const HOST_NOT_ALLOWED = "This computer's administrator hasn't allowed Shield to connect to this Coriqo address. Nothing was connected."
// `sentBase` is the address the failed link request named: the host Shield refused.
function showHostHelp(sentBase) {
  let host = ''
  try { host = new URL(sentBase).host } catch { /* leave it out */ }
  el('it-help-text').textContent = `Add ${host ? `${host} ` : 'the Coriqo host name '}to BYOAI_CORIQO_LINK_HOSTS `
    + 'on this computer (comma-separated host or host:port), then restart Shield.'
  el('it-help').hidden = false
}

// Shield has not been allowed to link to this Coriqo address. Pending: say so and ask Shield every few
// seconds (bounded) whether the person at this computer allowed it; once allowed, connect again on our own.
// Denied or set by IT: say so, naming the setting for IT.
const HOST_WAIT_MS = 5000
const HOST_WAIT_MAX_MS = 30 * 60 * 1000
let hostWait = null
function stopHostWait() { if (hostWait) { clearTimeout(hostWait); hostWait = null } }
function showHostState(st, ctx, fail) {
  const L = globalThis.CoriqoLink
  const clearPending = () => { el('awaiting-pill').hidden = true; return chrome.storage.local.remove(L.PENDING_LINK_KEY) }
  if (st.state === 'managed') showHostHelp(`https://${st.host}`)
  if (st.state === 'refused') { // the plain line; what Shield said and how to clear the queue go under For IT
    el('it-help-text').textContent = L.hostStateItText(st)
    el('it-help').hidden = false
  }
  if (st.state !== 'pending') { clearPending(); return fail(L.hostStateText(st)) }
  setMsg('connect-msg', L.hostStateText({ ...st, workspace: ctx?.tenant }))
  el('awaiting-pill').hidden = false
  el('it-help-text').textContent = L.hostStateItText(st) // the address is for IT, folded away
  el('it-help').hidden = false
  chrome.storage.local.set({ [L.PENDING_LINK_KEY]: { workspace: ctx?.tenant || null, at: Date.now() } })
  el('connect').disabled = false
  if (!ctx) return
  const until = Date.now() + HOST_WAIT_MAX_MS
  const tick = async () => {
    hostWait = null
    const now = await L.linkHostState({ fetchImpl: fetch, endpoint: ctx.endpoint, base: ctx.base, pairSecret: ctx.pairSecret })
    if (now === 'allowed') { clearPending(); return onConnect(ctx.tenant) }
    if (now === 'denied' || now === 'managed') { clearPending(); return fail(L.hostStateText({ ...st, state: now })) }
    if (Date.now() < until) hostWait = setTimeout(tick, HOST_WAIT_MS)
  }
  hostWait = setTimeout(tick, HOST_WAIT_MS)
}

// `forcedTenant` is set by the automatic join path: the computer is enrolled in the workspace that was
// joined and checked, never in whatever the picker shows when the Shield answers.
async function onConnect(forcedTenant) {
  const L = globalThis.CoriqoLink
  const btn = el('connect')
  btn.disabled = true
  el('limit-help').hidden = true
  el('it-help').hidden = true
  const fail = (text) => { setMsg('connect-msg', text, 'bad'); btn.disabled = false }
  if (!(await getPolicy()).enabled) return fail(OFF_TEXT)
  let sentBase = ''
  let waitCtx = null // what the wait for an administrator's Allow needs
  stopHostWait()
  try {
    setMsg('connect-msg', 'Checking Shield on this computer…')
    const check = await sendBg({ type: 'agent.checkServer' })
    // No Shield app on this computer, and none was ever paired: this browser links on its own key.
    const pinnedAny = (await new Promise((r) => chrome.storage.local.get(PIN_KEY, (v) => r(v[PIN_KEY]))))
    if (check?.state === 'unreachable' && !pinnedAny) return await connectBrowser(forcedTenant, fail)
    if (!check || !['ok', 'paired'].includes(check.state)) {
      return fail(check?.state === 'mismatch'
        ? 'Another program answered where Shield should be. Open the popup and check the address.'
        : 'Start Shield on this computer first (byoai-shield), then try again.')
    }
    const pinned = (await new Promise((r) => chrome.storage.local.get(PIN_KEY, (v) => r(v[PIN_KEY]))))
    try {
      await L.verifiedShieldKey({ fetchImpl: fetch, endpoint: check.endpoint, pinned, cryptoImpl: crypto })
    } catch {
      return fail("Couldn't confirm this computer's Shield key. Reopen the popup and pair again.")
    }

    const session = await getSession({ needToken: true })
    if (lastRenewal.stale) return fail(OFFLINE_TEXT)
    if (!session?.access_token) {
      // No token (an older link dropped it, or renewal ended): linking again needs a fresh sign-in.
      await clearSession()
      btn.disabled = false
      showStep('request')
      return setMsg('request-msg', 'Sign in again to connect this computer.', 'bad')
    }
    const base = await getApiBase()
    const tenant = (typeof forcedTenant === 'string' && forcedTenant)
      || document.querySelector('#tenants input[name=tenant]:checked')?.value || session.tenant_slug
    setMsg('connect-msg', 'Asking Coriqo…')
    const device = { publicKey: pinned, label: `${navigator.platform || 'computer'}`, platform: navigator.platform,
      extensionVersion: chrome.runtime.getManifest().version }
    // Prove the Shield holds the key: Coriqo gives a one-time nonce, the Shield signs it. A server
    // that does not ask for a proof (older) is asked without one. An expired or used nonce is
    // fetched again once.
    // Shield signs and links only for the extension it paired with: its pairing secret, not an Origin.
    const pairSecret = (await sendBg({ type: 'agent.pairSecret' }))?.secret
    waitCtx = { endpoint: check.endpoint, pairSecret, base, tenant }
    if (!pairSecret) {
      return fail('Shield on this computer has not paired with this extension yet. Open the Shield extension\'s popup, '
        + 'then try again. If it asks, run: byoai-shield approve-browser. Nothing was connected.')
    }
    // Shield already enrolled (this extension's storage was emptied): show it as connected, and ask
    // Coriqo for nothing, so no device seat is used and no second link request is sent.
    const already = await L.shieldEnrolment({ fetchImpl: fetch, endpoint: check.endpoint, pairSecret })
    if (already?.enrolled) return showAlreadyLinked(L.enrolledLink(already.enrolled))
    let grant
    for (let attempt = 0; attempt < 2; attempt++) {
      const nonce = await L.requestProofNonce({ fetchImpl: fetch, base, accessToken: session.access_token, tenant })
      const proof = nonce ? await L.requestDeviceProof({ fetchImpl: fetch, endpoint: check.endpoint, base, nonce, tenant, pinned, pairSecret }) : null
      grant = await L.requestEnrolGrant({ fetchImpl: fetch, base, accessToken: session.access_token, tenant, device, proof })
      if (grant.reason !== 'device_proof_invalid' || attempt === 1) break
    }
    if (!grant.ok) {
      if (grant.reason === 'device_limit_reached') {
        const of = grant.limit != null ? ` (${grant.count ?? grant.limit} of ${grant.limit} in use)` : ''
        if (grant.upgradeUrl) { el('upgrade').href = grant.upgradeUrl; el('limit-help').hidden = false }
        return fail(`Your plan's device limit is reached${of}. Nothing was connected.`)
      }
      if (grant.reason === 'device_proof_invalid' || grant.reason === 'device_proof_required') {
        return fail("Coriqo couldn't confirm this computer's key. Reopen the popup, pair again, and retry. Nothing was connected.")
      }
      if (grant.reason === 'signed_out') {
        await clearSession()
        showStep('request')
        return setMsg('request-msg', 'Your sign-in expired. Sign in again.', 'bad')
      }
      return fail(`Coriqo had a problem (${grant.status}). Try again shortly.`)
    }
    setMsg('connect-msg', 'Connecting…')
    sentBase = base
    const enrolled = await L.linkLocalShield({ fetchImpl: fetch, endpoint: check.endpoint, base, token: grant.token, pairSecret })
    // The id Coriqo gave this computer (Shield's enrolment), for the link to its page.
    const deviceId = typeof enrolled?.device_id === 'string' ? enrolled.device_id : undefined
    await new Promise((r) => chrome.storage.local.set({ [LINK_KEY]: {
      tenant, device_index: grant.deviceIndex, device_limit: grant.deviceLimit, device_id: deviceId, at: Date.now() } }, r))
    await L.dropAccessToken(chrome.storage.local) // linked: only the refresh token is kept from here on
    setMsg('connect-msg', '')
    showLinked({ tenant, device_index: grant.deviceIndex, device_limit: grant.deviceLimit, device_id: deviceId })
    btn.disabled = false
  } catch (err) {
    const m = err?.message || ''
    if (err?.hostState) return showHostState(err.hostState, waitCtx, fail)
    if (err?.enrolled) return showAlreadyLinked(err.enrolled) // "already connected" is the connected card, never an error
    if (m === 'signed_out') { // an expired token: forget it, and send the person back to sign in
      await clearSession()
      btn.disabled = false
      showStep('request')
      return setMsg('request-msg', 'Your sign-in expired. Sign in again.', 'bad')
    }
    if (m.startsWith('shield:') && m.includes('BYOAI_CORIQO_LINK_HOSTS')) {
      showHostHelp(sentBase)
      return fail(HOST_NOT_ALLOWED)
    }
    fail(m === 'bad_base' ? BAD_BASE_TEXT
      : m.startsWith('shield:') ? m.slice(7) : "Couldn't connect. Check your connection and try again.")
  }
}

// Link this browser by itself (no Shield app): the service worker holds the key and signs Coriqo's
// nonce; this page holds the sign-in and asks for the one-time token; the worker redeems it. The
// sign-in stays, renewed by the worker, so the person stays signed in.
async function connectBrowser(forcedTenant, fail) {
  const L = globalThis.CoriqoLink
  const btn = el('connect')
  const session = await getSession({ needToken: true })
  if (lastRenewal.stale) return fail(OFFLINE_TEXT)
  if (!session?.access_token) {
    await clearSession()
    btn.disabled = false
    showStep('request')
    return setMsg('request-msg', 'Sign in again to connect this computer.', 'bad')
  }
  const base = await getApiBase()
  const tenant = (typeof forcedTenant === 'string' && forcedTenant)
    || document.querySelector('#tenants input[name=tenant]:checked')?.value || session.tenant_slug
  setMsg('connect-msg', 'Asking Coriqo…')
  const key = await sendBg({ type: 'agent.browserKey' })
  if (!key?.public_key_hex) return fail("Couldn't create this browser's key. Reload the extension and try again.")
  const device = { publicKey: key.public_key_hex, label: `${navigator.platform || 'computer'} browser`, platform: navigator.platform,
    extensionVersion: chrome.runtime.getManifest().version }
  let grant
  for (let attempt = 0; attempt < 2; attempt++) {
    const nonce = await L.requestProofNonce({ fetchImpl: fetch, base, accessToken: session.access_token, tenant })
    // A browser link always carries the proof; a Coriqo without the nonce route cannot take one.
    if (!nonce) return fail('This Coriqo server cannot link a browser without the Shield app yet. Nothing was connected.')
    const signed = await sendBg({ type: 'agent.browserProof', nonce, tenant })
    if (!signed?.signature || signed.public_key_hex !== key.public_key_hex) return fail("Couldn't sign with this browser's key. Try again.")
    grant = await L.requestEnrolGrant({ fetchImpl: fetch, base, accessToken: session.access_token, tenant, device,
      proof: { nonce, signature: signed.signature }, deviceKind: 'browser' })
    if (grant.reason !== 'device_proof_invalid' || attempt === 1) break
  }
  if (!grant.ok) {
    if (grant.reason === 'device_limit_reached') {
      const of = grant.limit != null ? ` (${grant.count ?? grant.limit} of ${grant.limit} in use)` : ''
      if (grant.upgradeUrl) { el('upgrade').href = grant.upgradeUrl; el('limit-help').hidden = false }
      return fail(`Your plan's device limit is reached${of}. Nothing was connected.`)
    }
    if (grant.reason === 'device_proof_invalid' || grant.reason === 'device_proof_required') {
      return fail("Coriqo couldn't confirm this browser's key. Try again. Nothing was connected.")
    }
    if (grant.reason === 'signed_out') {
      await clearSession()
      showStep('request')
      return setMsg('request-msg', 'Your sign-in expired. Sign in again.', 'bad')
    }
    return fail(`Coriqo had a problem (${grant.status}). Try again shortly.`)
  }
  setMsg('connect-msg', 'Connecting…')
  const share = el('share-row').hidden ? undefined : el('share-counts').checked
  const done = await sendBg({ type: 'agent.browserRedeem', base, token: grant.token, tenant, share })
  if (!done?.ok) return fail(`Couldn't finish connecting (${done?.error || 'no answer'}). Try again.`)
  // The id Coriqo gave this browser (kept by background.js when it redeemed the token).
  const browserDevice = (await chrome.storage.local.get('coriqo_browser_device'))?.coriqo_browser_device
  const deviceId = typeof browserDevice?.device_id === 'string' ? browserDevice.device_id : undefined
  await new Promise((r) => chrome.storage.local.set({ [LINK_KEY]: {
    tenant, device_index: grant.deviceIndex, device_limit: grant.deviceLimit, device_id: deviceId, kind: 'browser', at: Date.now() } }, r))
  await L.dropAccessToken(chrome.storage.local) // linked: only the refresh token is kept from here on
  setMsg('connect-msg', '')
  showLinked({ tenant, device_index: grant.deviceIndex, device_limit: grant.deviceLimit, device_id: deviceId })
  btn.disabled = false
}

// The share box shows only for a browser that would link on its own (no Shield app answers, none
// paired). The administrator's `coriqo_browser_sync` can force it on (shown ticked, locked) or off (hidden).
async function renderShare() {
  const row = el('share-row')
  const box = el('share-counts')
  const status = await sendBg({ type: 'agent.browserLinkStatus' })
  const show = !!status && !status.error && !status.shield && status.share?.visible
  row.hidden = !show
  el('share-note').hidden = !show
  if (!show) return
  box.disabled = !!status.share.locked
  box.checked = status.share.locked || status.device ? !!status.share.on : true
  el('share-ws').textContent = el('done-workspace').textContent
}

function showStep(name) {
  for (const s of ['request', 'join', 'done', 'skipped']) {
    el(`step-${s}`).classList.toggle('active', s === name)
  }
  document.body.dataset.step = name // the Skip screen drops the connect heading and intro
}

function setMsg(id, text, kind) {
  const node = el(id)
  node.textContent = text || ''
  node.className = `msg${kind ? ` ${kind}` : ''}`
}

// True while a sign-in or a link is under way: Skip and Esc then do nothing,
// so a skip can never close the page in the middle of one.
let busy = false
const working = (fn) => async (...args) => {
  busy = true
  try { return await fn(...args) } finally { busy = false }
}

// Skip for now: remember the choice and close. Nothing is sent anywhere, no token is
// stored, and no enrolment is attempted; the popup keeps a quiet Sign in entry.
// The skipped screen says only what is true. Capture agreed: "Shield is on" and the try-it steps
// (consent alone; whether details are swapped also depends on the mode, so that is not promised here).
// Not agreed: one step left, with a way to turn it on. Unknown (no answer in time): no claim either way.
const SKIPPED = {
  on: { title: 'Shield is on.', text: 'It checks what you send to AI chats in this browser for secrets and personal details.' },
  off: { title: 'One step left.', text: 'Shield is installed but not checking anything yet. Turn it on to protect your AI chats.' },
  unknown: { title: 'Skipped for now.', text: "Shield couldn't say whether it is checking your AI chats yet. Open its start page to check." },
}
function renderSkipped(state) {
  el('skipped-card').dataset.state = state
  el('skipped-title').textContent = SKIPPED[state].title
  el('skipped-text').textContent = SKIPPED[state].text
  el('tryit').hidden = state !== 'on' // the sample only helps once Shield is checking
  // Off or unknown: always a way forward, to the welcome page that asks (or confirms) capture.
  el('turn-on').hidden = state === 'on'
  el('turn-on').textContent = state === 'off' ? 'Turn on protection' : 'Open Shield start page'
}
async function consentState() {
  try {
    const r = await Promise.race([sendBg({ type: 'agent.getConsent' }), new Promise((res) => setTimeout(() => res(null), 1500))])
    return r?.granted === true ? 'on' : r?.granted === false ? 'off' : 'unknown'
  } catch { return 'unknown' }
}
async function showSkipped() {
  renderSkipped('unknown')
  showStep('skipped')
  renderSkipped(await consentState())
}

async function onSkip() {
  if (busy) return
  await new Promise((resolve) => chrome.storage.local.set({ [SKIP_KEY]: { at: Date.now() } }, resolve))
  el('skip').disabled = true
  // Usually this tab was opened from the welcome page, so closing it lands the person back there.
  // If the browser keeps the tab open, it shows the skipped screen instead of a dead page.
  const shown = showSkipped()
  try { window.close() } catch { /* stays open */ }
  await shown
}

async function init() {
  el('skip').addEventListener('click', onSkip)
  document.addEventListener('keydown', (e) => {
    // Esc skips, but never while a sign-in is under way or on the later steps.
    if (e.key === 'Escape' && el('step-request').classList.contains('active') && !el('skip').disabled) onSkip()
  })
  el('copy-sample').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(el('sample').textContent)
      el('copied').hidden = false
    } catch { /* the text is on screen to copy by hand */ }
  })
  // Not agreed yet: the welcome page asks the consent question.
  el('turn-on').addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('welcome.html') })
    try { window.close() } catch { /* stays open */ }
  })
  // Linked: the summary is informational; this brings back the form and the workspace picker.
  el('stay-open').addEventListener('click', cancelClose)
  el('connect-again').addEventListener('click', () => {
    cancelClose()
    el('linked-card').hidden = true
    el('connect-card').hidden = false
    el('page-title').textContent = 'Connect Shield to Coriqo'
    el('dashboard').hidden = false
  })
  el('oauth-start').addEventListener('click', working(onOAuth))
  el('connect').addEventListener('click', working(() => onConnect()))
  el('join').addEventListener('click', working(() => onJoin('join-msg')))
  el('join-new').addEventListener('click', working(() => onJoin('request-msg'))) // a person with no Coriqo account yet
  el('join-retry').addEventListener('click', working(() => onOAuth()))

  el('sign-out').addEventListener('click', async () => {
    cancelClose()
    await clearSession()
    chrome.storage.local.remove(LINK_KEY)
    showStep('request')
    loadJoinCost() // the offer may have failed when the page opened; ask again
  })
  el('open-privacy').addEventListener('click', (ev) => {
    ev.preventDefault()
    chrome.tabs.create({ url: chrome.runtime.getURL('PRIVACY.md') })
  })
  el('open-privacy-2').addEventListener('click', (ev) => {
    ev.preventDefault()
    chrome.tabs.create({ url: chrome.runtime.getURL('PRIVACY.md') })
  })
  if (!(await getPolicy()).enabled) {
    el('oauth-start').disabled = true
    el('join-wait').hidden = true // no price is asked for, so no placeholder waits for one
    showStep('request')
    setMsg('request-msg', OFF_TEXT, 'bad')
    return
  }
  loadJoinCost()
  await clearStalePendingJoin()
  if (new URLSearchParams(location.search).get('auto') === '1') {
    busy = true
    let ran = false
    try { ran = await runAfterJoin() } finally { busy = false }
    if (ran) return
  }
  // Already signed in (renewed if need be): straight to the signed-in state, or the connected one.
  const session = await getSession()
  if (session) {
    await showDone()
  } else {
    showStep('request')
    const ended = (await chrome.storage.local.get(globalThis.CoriqoLink.ENDED_KEY))[globalThis.CoriqoLink.ENDED_KEY]
    if (ended) setMsg('request-msg', globalThis.CoriqoLink.SIGN_IN_ENDED_TEXT, 'bad')
  }
}

// A label from Coriqo split into its figure (the first word with a digit) and the words after it,
// so the amount can lead. A label that does not split that way is shown whole.
function splitPrice(label) {
  const m = /^(\S*\d\S*)\s+(.+)$/.exec(label)
  return m ? { figure: m[1], rest: m[2] } : { figure: label, rest: '' }
}

// An option's label, with its billing period added when Coriqo's label leaves it out.
function optionLabel(o) {
  const per = o.interval && !o.label.toLowerCase().includes(o.interval.toLowerCase()) ? ` per ${o.interval}` : ''
  return o.label + per
}

const span = (className, text) => Object.assign(document.createElement('span'), { className, textContent: text })

// Coriqo's first choice leads, large; any others follow as quieter "or" lines, each with the
// saving Coriqo states (if it states one). Without a list, the one-line summary leads. Coriqo's
// summary is always shown in full unless the options already say exactly the same. Text only.
function renderPrice(summary, options) {
  const [lead, ...rest] = options.length ? options : [{ label: summary }]
  const p = splitPrice(optionLabel(lead))
  el('join-figure').textContent = p.figure
  el('join-per').textContent = p.rest
  el('join-alts').replaceChildren(...rest.map((o) => {
    const li = document.createElement('li')
    li.append(span('or', `or ${optionLabel(o)}`))
    if (o.saving) li.append(span('saving', o.saving))
    return li
  }))
  el('join-alts').hidden = rest.length === 0
  const said = options.map(optionLabel).join(' or ')
  el('join-terms').textContent = options.length && summary !== said ? summary : ''
  el('join-terms').hidden = !el('join-terms').textContent
}

function clearPrice() {
  for (const id of ['join-figure', 'join-per', 'join-terms']) el(id).textContent = ''
  el('join-alts').replaceChildren()
}

let joinCostRun = 0

// The price and the workspace this region joins come from Coriqo when this screen opens
// (one GET, no credentials, only the coarse region); text only. The join button stays disabled
// until the price is known, and with no price it is never offered.
async function loadJoinCost() {
  const node = el('join-cost')
  if (!node) return
  const L = globalThis.CoriqoLink
  const btn = el('join-new')
  const price = el('join-price')
  const run = ++joinCostRun // only the latest call may change the page
  el('join-wait').hidden = false
  let offer = null
  try { offer = await L.fetchJoinOffer({ fetchImpl: fetch.bind(globalThis), base: await getApiBase(), region: localRegion(), full: true }) } catch { /* none */ }
  if (run !== joinCostRun) return
  el('join-wait').hidden = true
  const line = offer?.summary
  const ws = el('join-workspace')
  if (line) {
    btn.textContent = 'Join Coriqo'
    btn.disabled = false
    btn.hidden = false
    node.textContent = ''
    node.hidden = true
    renderPrice(line, offer.options || [])
    price.hidden = false
    ws.replaceChildren(...(offer.workspace ? ['You will join ', span('ws', offer.workspace), '.'] : []))
    ws.hidden = !offer.workspace
  } else {
    btn.disabled = true
    btn.hidden = true
    node.textContent = "Joining isn't available right now. Try again later."
    node.hidden = false
    price.hidden = true
    clearPrice()
    ws.textContent = ''
    ws.hidden = true
  }
  el('join-offer').hidden = node.hidden && ws.hidden && price.hidden
}

init()
