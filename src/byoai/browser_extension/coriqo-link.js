/**
 * Sign in to Coriqo and link this computer: the client half of the extension's
 * on-ramp. Plain functions with every outside dependency passed in, so the
 * same file runs in the extension and under node in the tests.
 *
 * Flow: OAuth 2.0 authorization code with PKCE (S256, no client secret) ->
 * ask Coriqo for a one-time enrolment token for THIS device (it counts devices
 * and may refuse or bill extra ones) -> hand the token to the local Shield,
 * which redeems it on the unchanged `/v1/enroll`. The device key never leaves
 * the Shield; only its public half is sent to Coriqo here.
 *
 * Coriqo's side (OAuth client, tenants, device entitlement, billing) is not in
 * this repo. The shapes this file expects are documented in CONFIGURATION.md.
 */
;(function (root) {
  const SCOPE = 'devices:link' // the only thing the extension asks for
  const CLIENT_ID = 'https://app.coriqo.io/oauth/clients/shield.json' // the address Coriqo knows this extension by; the default; the `coriqo_client_id` setting overrides it
  const DEFAULT_BASE = 'https://app.coriqo.io'

  function b64url(bytes) {
    let s = ''
    for (const b of bytes) s += String.fromCharCode(b)
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  }

  // https, or http to this computer only: an access token must not cross a network in the clear.
  function checkBase(url) {
    let u
    try { u = new URL(String(url).trim()) } catch { throw new Error('bad_base') }
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) throw new Error('bad_base')
    if (u.username || u.password) throw new Error('bad_base')
    return u.origin
  }

  // A client id is either a short registered name or the https address of a client metadata
  // document; anything else (a space, a script URL, an overlong value) is refused rather than sent.
  function checkClientId(value) {
    const v = String(value ?? '').trim()
    if (/^[A-Za-z0-9._-]{1,128}$/.test(v)) return v
    try {
      const u = new URL(v)
      if (u.protocol === 'https:' && !u.username && !u.password && v.length <= 512) return v
    } catch { /* fall through */ }
    throw new Error('bad_client_id')
  }

  async function makePkce(cryptoImpl) {
    const rand = (n) => b64url(cryptoImpl.getRandomValues(new Uint8Array(n)))
    const verifier = rand(32) // 43 chars, inside RFC 7636's 43..128
    const digest = await cryptoImpl.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
    return { verifier, challenge: b64url(new Uint8Array(digest)), state: rand(16) }
  }

  function buildAuthorizeUrl({ base, clientId = CLIENT_ID, redirectUri, challenge, state, tenant, region }) {
    const u = new URL('/oauth/authorize', checkBase(base))
    u.searchParams.set('response_type', 'code')
    u.searchParams.set('client_id', checkClientId(clientId))
    u.searchParams.set('redirect_uri', redirectUri)
    u.searchParams.set('code_challenge', challenge)
    u.searchParams.set('code_challenge_method', 'S256')
    u.searchParams.set('state', state)
    u.searchParams.set('scope', SCOPE)
    // Hints only, so sign-in can start at the right workspace. A tenant must look like a slug, a region
    // must be one we know; anything else is left off.
    if (typeof tenant === 'string' && isTenantSlug(tenant)) u.searchParams.set('tenant', tenant)
    else if (typeof region === 'string' && JOIN_REGIONS.includes(region)) u.searchParams.set('region', region)
    return u.toString()
  }

  // The browser hands back whatever the provider redirected to. Accept it only
  // if it is our redirect, carries our state, and has a code: anything else is
  // a forged or replayed redirect and signs nobody in.
  function parseRedirect(returned, { redirectUri, state }) {
    let u
    try { u = new URL(returned) } catch { throw new Error('bad_redirect') }
    const mine = new URL(redirectUri)
    if (u.origin !== mine.origin || u.pathname !== mine.pathname) throw new Error('bad_redirect')
    const params = u.searchParams
    if (params.get('state') !== state) throw new Error('bad_state')
    if (params.get('error')) throw new Error(params.get('error') === 'access_denied' ? 'denied' : 'oauth_error')
    const code = params.get('code')
    if (!code) throw new Error('bad_redirect')
    return code
  }

  async function exchangeCode({ fetchImpl, base, clientId = CLIENT_ID, redirectUri, code, verifier }) {
    const res = await fetchImpl(new URL('/oauth/token', checkBase(base)).toString(), {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code', client_id: checkClientId(clientId), redirect_uri: redirectUri,
        code, code_verifier: verifier,
      }).toString(),
    })
    if (!res.ok) throw new Error(`http:${res.status}`)
    const body = await res.json()
    if (typeof body?.access_token !== 'string' || !body.access_token) throw new Error('bad_token')
    // Coriqo's token reply carries only the token; who and where come from
    // userinfo. An older server may still put them in the token reply: that is
    // used as a whole, only when userinfo names no workspace, never mixed.
    const who = await fetchUserinfo({ fetchImpl, base, accessToken: body.access_token })
    const mine = who.tenant_slug || who.tenants.length ? who : parseIdentity(body)
    const ttl = Number(body.expires_in)
    const expiresAt = Number.isFinite(ttl) && ttl > 0 ? Date.now() + ttl * 1000 : null
    // The refresh token (Coriqo rotates it on every use) is kept with the session to renew it; it is sent
    // only to this same token endpoint, never logged and never put in an address.
    const refresh = typeof body.refresh_token === 'string' && body.refresh_token ? { refresh_token: body.refresh_token } : {}
    return { access_token: body.access_token, expires_at: expiresAt, ...refresh, ...mine, email: mine.email || who.email }
  }

  // Exact https origin, or null: the only form an administrator's base may take.
  function exactHttpsOrigin(v) {
    if (typeof v !== 'string') return null
    try {
      const u = new URL(v.trim())
      return u.protocol === 'https:' && !u.username && !u.password && u.origin === v.trim().replace(/\/$/, '') ? u.origin : null
    } catch { return null }
  }

  // What the administrator decided (chrome.storage.managed). Linking is on unless
  // `coriqo_link` is exactly "disabled"; a bad managed base fails closed (link off).
  function linkPolicy(raw) {
    const m = raw && typeof raw === 'object' ? raw : {}
    const out = { enabled: m.coriqo_link !== 'disabled', apiBase: null }
    if (m.coriqo_api_base !== undefined) {
      out.apiBase = exactHttpsOrigin(m.coriqo_api_base)
      if (!out.apiBase) out.enabled = false
    }
    return out
  }

  // The base to talk to: the managed one, else the stored one, else the default.
  // A store build (manifest has update_url) never uses http, even if stored.
  function resolveBase({ policy, stored, devBuild }) {
    if (policy?.apiBase) return policy.apiBase
    if (!stored) return DEFAULT_BASE
    const base = checkBase(stored)
    if (base.startsWith('http:') && !devBuild) throw new Error('bad_base')
    return base
  }

  // A session with an expiry in the past is no session.
  function sessionExpired(session, now = Date.now()) {
    return !!session && Number.isFinite(session.expires_at) && session.expires_at <= now
  }

  // ---- staying signed in: one renewal at a time, with the rotating refresh token ------------------
  const SESSION_KEY = 'coriqo_session'
  const ENDED_KEY = 'coriqo_session_ended' // why renewal stopped, for one plain line on the next page shown
  const RENEW_MARGIN_MS = 2 * 60 * 1000 // renew this long before the access token runs out
  const RENEW_LOCK = 'coriqo-session-renew'
  // Shown by the popup and dashboard after a refused renewal. Not an error: Sign in opens the sign-in page, which signs
  // the person straight back in while Coriqo has an active session (login.js onOAuth silent).
  const SIGN_IN_ENDED_TEXT = 'Signed out of Coriqo. Sign in to pick up where you left off.'
  let renewing = null // this page's renewal in flight (across pages and the worker: navigator.locks)

  // Swap a refresh token for new tokens at the token endpoint of `base`. A refusal (invalid_grant and
  // the like) is 'ended'; anything else (timeout, network, a 5xx) is 'network', never a sign-out.
  async function refreshTokens({ fetchImpl, base, clientId, refreshToken, timeoutMs = 10_000 }) {
    const ctl = new AbortController()
    const timer = setTimeout(() => ctl.abort(), timeoutMs)
    let res
    try {
      res = await fetchImpl(new URL('/oauth/token', checkBase(base)).toString(), {
        method: 'POST', credentials: 'omit', redirect: 'error', signal: ctl.signal,
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', client_id: checkClientId(clientId), refresh_token: refreshToken }).toString(),
      })
    } catch { throw new Error('network') } finally { clearTimeout(timer) }
    let body = {}
    try { body = await res.json() } catch { /* judged by status below */ }
    if (res.status === 400 || res.status === 401) {
      if (['invalid_grant', 'invalid_client', 'unauthorized_client'].includes(body?.error)) throw new Error('ended')
      throw new Error('network')
    }
    if (!res.ok || typeof body?.access_token !== 'string' || !body.access_token) throw new Error('network')
    const ttl = Number(body.expires_in)
    return {
      access_token: body.access_token,
      expires_at: Number.isFinite(ttl) && ttl > 0 ? Date.now() + ttl * 1000 : null,
      refresh_token: typeof body.refresh_token === 'string' && body.refresh_token ? body.refresh_token : null,
    }
  }

  const needsRenewal = (s, now) => Number.isFinite(s?.expires_at) && s.expires_at - RENEW_MARGIN_MS <= now
  // After a link only the refresh token is kept (dropAccessToken): a caller that needs an access token
  // (needToken) then gets one by renewing, and it is used from memory, never stored again.
  const lacksToken = (s, needToken) => !!needToken && !s?.access_token && !!s?.refresh_token
  const withoutAccess = (s) => { const rest = { ...s }; delete rest.access_token; return rest }

  async function renewLocked({ storage, fetchImpl, base, now, timeoutMs, needToken }) {
    const read = async () => (await storage.get(SESSION_KEY))?.[SESSION_KEY] || null
    const s = await read()
    if (!s) return { session: null, reason: 'none' }
    const t = now()
    if (!needsRenewal(s, t) && !lacksToken(s, needToken)) return { session: s, reason: 'ok' } // another page renewed it while we waited
    const expired = sessionExpired(s, t)
    const end = async (why) => {
      await storage.remove(SESSION_KEY)
      await storage.set({ [ENDED_KEY]: { reason: why, at: t } })
      return { session: null, reason: 'ended' }
    }
    if (!s.refresh_token) {
      if (!expired) return { session: s, reason: 'ok' }
      // A session with no way to renew runs out, as before; only a refused renewal earns the line.
      await storage.remove(SESSION_KEY)
      return { session: null, reason: 'expired' }
    }
    // The refresh token goes only to the Coriqo it came from. A different address now in force ends it.
    let issuer
    try { issuer = checkBase(s.base) } catch { return end('base_changed') }
    if (base && issuer !== base) return end('base_changed')
    let fresh
    try {
      fresh = await refreshTokens({ fetchImpl, base: issuer, clientId: s.client_id || CLIENT_ID, refreshToken: s.refresh_token, timeoutMs })
    } catch (err) {
      if (err?.message !== 'ended') return { session: s, reason: 'offline', stale: expired } // kept; tried again on the next use
      const cur = await read()
      if (cur?.refresh_token === s.refresh_token) return end('refused')
      return { session: cur, reason: cur ? 'ok' : 'none' } // a new sign-in meanwhile is left alone
    }
    const cur = await read()
    if (cur?.refresh_token !== s.refresh_token) return { session: cur, reason: cur ? 'ok' : 'none' } // signed out meanwhile
    // Coriqo rotates the refresh token on every use; with no new one the session lasts until this access token ends.
    const next = { ...s, access_token: fresh.access_token, expires_at: fresh.expires_at, refresh_token: fresh.refresh_token }
    if (!next.refresh_token) delete next.refresh_token
    // One write: tokens and expiry change together. A session kept without its access token stays that way.
    await storage.set({ [SESSION_KEY]: s.access_token ? next : withoutAccess(next) })
    return { session: next, reason: 'refreshed' }
  }

  // A session the caller can use now: { session, reason }. reason is 'ok', 'refreshed', 'none', 'expired'
  // (ran out, nothing to renew it with), 'ended' (Coriqo refused renewal: session cleared, ENDED_KEY set)
  // or 'offline' (Coriqo could not be reached: session kept, `stale` when its access token has run out).
  // Single-flight: one renewal per page, and across pages and the worker through navigator.locks, because
  // a second use of the same rotating refresh token is refused and ends the grant.
  // needToken: the caller sends the access token now, so a session kept with only its refresh token is renewed.
  async function usableSession({ storage, fetchImpl, base = null, locks = globalThis.navigator?.locks, now = Date.now, timeoutMs, needToken = false } = {}) {
    const s = (await storage.get(SESSION_KEY))?.[SESSION_KEY] || null
    if (!s) return { session: null, reason: 'none' }
    if (!needsRenewal(s, now()) && !lacksToken(s, needToken)) return { session: s, reason: 'ok' }
    const once = () => {
      if (!renewing) {
        const run = () => renewLocked({ storage, fetchImpl, base, now, timeoutMs, needToken })
        renewing = (locks?.request ? locks.request(RENEW_LOCK, run) : run()).finally(() => { renewing = null })
      }
      return renewing
    }
    const got = await once()
    // Joined a renewal that did not need a token and found none to renew: renew again, with one.
    if (got.reason === 'ok' && lacksToken(got.session, needToken)) return once()
    return got
  }

  // After a successful link the access token is no longer needed: keep only the refresh token (renewal
  // uses it) and the email and workspace summary. A session with no refresh token is left as it is.
  // Under the renewal lock, so a renewal in flight cannot write the access token back after this.
  async function dropAccessToken(storage, locks = globalThis.navigator?.locks) {
    const run = async () => {
      const s = (await storage.get(SESSION_KEY))?.[SESSION_KEY] || null
      if (!s?.access_token || !s.refresh_token) return false
      await storage.set({ [SESSION_KEY]: withoutAccess(s) })
      return true
    }
    return locks?.request ? locks.request(RENEW_LOCK, run) : run()
  }

  // chrome.storage.local holds the sign-in: closed to content scripts. The worker does this on start; the
  // pages that write the session do it too, so nothing is readable before the worker runs.
  function closeStorageToContentScripts(chromeApi = globalThis.chrome) {
    try {
      const p = chromeApi?.storage?.local?.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' })
      if (p && typeof p.catch === 'function') p.catch(() => {})
    } catch { /* older Chrome, or not an extension context */ }
  }

  // usableSession inside the extension: chrome.storage.local, and the Coriqo address in force now
  // (managed, stored or default). With linking turned off by the administrator nothing is renewed.
  async function extensionSession(chromeApi = globalThis.chrome, { needToken = false } = {}) {
    let raw = {}
    try { raw = (await chromeApi.storage.managed?.get(['coriqo_link', 'coriqo_api_base'])) || {} } catch { /* none */ }
    const policy = linkPolicy(raw)
    const local = chromeApi.storage.local
    if (!policy.enabled) return { session: ((await local.get(SESSION_KEY)) || {})[SESSION_KEY] || null, reason: 'off' }
    let base = null
    try {
      const stored = (await local.get('coriqo_api_base'))?.coriqo_api_base
      base = resolveBase({ policy, stored, devBuild: !chromeApi.runtime.getManifest().update_url })
    } catch { /* a bad saved address: renewal refuses any base but the session's own */ }
    return usableSession({ storage: local, fetchImpl: fetch.bind(globalThis), base, needToken })
  }

  // When the worker should next renew (ms since epoch), or null when there is nothing to renew.
  function renewAt(session) {
    if (!session?.refresh_token || !Number.isFinite(session.expires_at)) return null
    return session.expires_at - RENEW_MARGIN_MS
  }

  function parseIdentity(b) {
    return {
      email: typeof b?.email === 'string' ? b.email : null,
      tenant_slug: typeof b?.tenant_slug === 'string' ? b.tenant_slug : null,
      // Every tenant the user may use; the person picks when there is more than one.
      tenants: Array.isArray(b?.tenants) ? b.tenants.filter((t) => typeof t === 'string') : [],
    }
  }

  // A failure is an error the person sees (`http:401`, `bad_userinfo`), not a
  // silent "no workspace".
  async function fetchUserinfo({ fetchImpl, base, accessToken }) {
    const res = await fetchImpl(new URL('/oauth/userinfo', checkBase(base)).toString(),
      { headers: { authorization: `Bearer ${accessToken}` } })
    if (!res.ok) throw new Error(`http:${res.status}`)
    let b
    try { b = await res.json() } catch { throw new Error('bad_userinfo') }
    return parseIdentity(b)
  }

  // Only an https link is shown as a link; anything else is dropped (null).
  function httpsUrl(v) {
    try {
      const u = new URL(v)
      return u.protocol === 'https:' ? u.toString() : null
    } catch { return null }
  }

  // Ask Coriqo for a one-time enrolment token for this device. A refusal for
  // the device count is a normal answer, not an error: it comes back as
  // `{ ok: false, reason: 'device_limit_reached', ... }` and is never retried.
  // A Coriqo with monitoring seats never refuses for the count: every computer may link, and the answer says
  // whether this one is monitored (`monitoring` 'on'|'off', null from an older Coriqo), with the seats and,
  // for someone who may buy more (`canUpgrade`), where to (`upgradeUrl`). The 402/409 branch stays for older servers.
  // `deviceKind: 'browser'` is the extension on its own (its own key, no desktop Shield); Coriqo then
  // requires the proof and keeps the device to its policy and daily counts.
  async function requestEnrolGrant({ fetchImpl, base, accessToken, tenant, device, proof, deviceKind }) {
    const res = await fetchImpl(new URL('/v1/enroll/self', checkBase(base)).toString(), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${accessToken}`,
        'x-tenant-slug': tenant,
      },
      body: JSON.stringify({
        device_public_key: device.publicKey,
        device_label: String(device.label || '').slice(0, 80),
        platform: String(device.platform || '').slice(0, 40),
        extension_version: String(device.extensionVersion || '').slice(0, 20),
        ...(proof ? { device_nonce: proof.nonce, device_proof: proof.signature } : {}),
        ...(deviceKind === 'browser' ? { device_kind: 'browser' } : {}),
      }),
    })
    if (res.status === 400) {
      let b = {}
      try { b = await res.json() } catch { /* generic below */ }
      const d = b?.detail && typeof b.detail === 'object' ? b.detail : b
      if (d?.error === 'device_proof_invalid' || d?.error === 'device_proof_required') return { ok: false, reason: d.error }
    }
    // A good sign-in whose role may not link in this workspace: Coriqo names it, and the sign-in is kept.
    if (res.status === 403) {
      let b = {}
      try { b = await res.json() } catch { /* a bare 403 is a sign-in refusal */ }
      if (b?.error === 'role_required') {
        return { ok: false, reason: 'role_required', detail: typeof b.detail === 'string' ? b.detail.slice(0, 300) : '' }
      }
    }
    if (res.status === 401 || res.status === 403) return { ok: false, reason: 'signed_out' }
    if (res.status === 402 || res.status === 409) {
      let body = {}
      try { body = await res.json() } catch { /* keep the generic refusal */ }
      const d = body?.detail && typeof body.detail === 'object' ? body.detail : body
      return {
        ok: false, reason: 'device_limit_reached',
        limit: Number.isInteger(d.limit) ? d.limit : null,
        count: Number.isInteger(d.count) ? d.count : null,
        upgradeUrl: httpsUrl(d.upgrade_url),
      }
    }
    if (!res.ok) return { ok: false, reason: 'server', status: res.status }
    const body = await res.json()
    if (typeof body?.token !== 'string' || !body.token) return { ok: false, reason: 'server', status: res.status }
    return {
      ok: true, token: body.token,
      deviceIndex: Number.isInteger(body.device_index) ? body.device_index : null,
      deviceLimit: Number.isInteger(body.device_limit) ? body.device_limit : null,
      billingState: typeof body.billing_state === 'string' ? body.billing_state : null,
      monitoring: MONITORING.includes(body.monitoring) ? body.monitoring : null,
      seatsUsed: Number.isInteger(body.seats_used) ? body.seats_used : null,
      seatsLicensed: Number.isInteger(body.seats_licensed) ? body.seats_licensed : null,
      canUpgrade: body.can_upgrade === true,
      upgradeUrl: httpsUrl(body.upgrade_url),
    }
  }

  // ---- moving this computer to another workspace -----------------------------------------------------
  // Linked to A, connecting to B: A gives up its place first. Both requests use B's sign-in (Bearer, X-Tenant-Slug B)
  // and name A (`from_slug`); the device signs releaseMessage (browser-sync.js) over a 60-second, single-use nonce.
  // After a release the key is revoked in A, so going back to A later needs a new key (background.js).
  async function requestReleaseNonce({ fetchImpl, base, accessToken, tenant, fromSlug }) {
    const res = await fetchImpl(new URL('/v1/enroll/self/release/nonce', checkBase(base)).toString(), {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${accessToken}`, 'x-tenant-slug': tenant },
      body: JSON.stringify({ from_slug: fromSlug }),
    })
    if (res.status === 401 || res.status === 403) throw new Error('signed_out')
    if (!res.ok) throw new Error(`http:${res.status}`)
    const b = await res.json()
    if (typeof b?.nonce !== 'string' || !b.nonce || b.nonce.length > 256) throw new Error('bad_nonce')
    return b.nonce
  }
  // Coriqo's answer to a release, as one word:
  //   released      A gave up its place (`fromWorkspace`, `deviceIndex` when given): link in B
  //   not_held      A's place had already lapsed: link in B
  //   not_linked    404, this computer is not linked in A: nothing to release, link in B
  //   held_by_someone_else   409, another person linked it in A: A's admin must remove it; do not link
  //   device_proof_invalid / device_proof_required   400
  //   retry         503 device_proof_unavailable (or any 5xx)
  //   signed_out    401/403, B's sign-in is not valid
  //   server        anything else (`status`)
  async function requestRelease({ fetchImpl, base, accessToken, tenant, fromSlug, publicKeyHex, nonce, signatureHex }) {
    const res = await fetchImpl(new URL('/v1/enroll/self/release', checkBase(base)).toString(), {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${accessToken}`, 'x-tenant-slug': tenant },
      body: JSON.stringify({ from_slug: fromSlug, device_public_key: publicKeyHex, device_nonce: nonce, device_proof: signatureHex }),
    })
    let b = {}
    try { b = (await res.json()) || {} } catch { /* a bare status */ }
    const d = b?.detail && typeof b.detail === 'object' ? b.detail : b
    if (res.ok) {
      if (d?.released === true) {
        return { ok: true, outcome: 'released', fromWorkspace: typeof d.from_workspace === 'string' ? d.from_workspace : fromSlug,
          deviceIndex: Number.isInteger(d.device_index) ? d.device_index : null }
      }
      return { ok: true, outcome: 'not_held' }
    }
    if (res.status === 404) return { ok: true, outcome: 'not_linked' }
    if (res.status === 409 && d?.error === 'held_by_someone_else') return { ok: false, reason: 'held_by_someone_else' }
    if (res.status === 400 && (d?.error === 'device_proof_invalid' || d?.error === 'device_proof_required')) return { ok: false, reason: d.error }
    if (res.status === 401 || res.status === 403) return { ok: false, reason: 'signed_out' }
    if (res.status >= 500) return { ok: false, reason: 'retry', status: res.status }
    return { ok: false, reason: 'server', status: res.status }
  }
  function moveQuestion(from, to) {
    return `Move this computer from ${wsOrCoriqo(from)} to ${wsOrCoriqo(to)}?`
  }
  function heldText(from) {
    return `Someone else connected this computer to ${wsOrCoriqo(from)}. An administrator of ${wsOrCoriqo(from)} must remove it `
      + 'there before it can move. Nothing was connected.'
  }

  // Coriqo's one-time nonce for the device proof. Older servers do not have it:
  // 404/405 means "no proof asked for", anything else wrong is a refusal to continue.
  async function requestProofNonce({ fetchImpl, base, accessToken, tenant }) {
    const res = await fetchImpl(new URL('/v1/enroll/self/nonce', checkBase(base)).toString(), {
      method: 'POST', headers: { authorization: `Bearer ${accessToken}`, 'x-tenant-slug': tenant },
    })
    if (res.status === 404 || res.status === 405) return null
    if (res.status === 401 || res.status === 403) throw new Error('signed_out')
    if (!res.ok) throw new Error(`http:${res.status}`)
    const b = await res.json()
    if (typeof b?.nonce !== 'string' || !b.nonce) throw new Error('bad_nonce')
    return b.nonce
  }

  // The local Shield signs the nonce with the device key (only the exact bytes in
  // LINK_PROOF_PREFIX). The key it answers with must be the one this extension paired
  // with, so a different program on the port cannot supply a proof for another key.
  // `pairSecret` is the secret this Shield issued when the extension paired: Shield signs
  // and links only for the extension it paired with, never for an Origin alone.
  async function requestDeviceProof({ fetchImpl, endpoint, base, nonce, tenant, pinned, pairSecret }) {
    const res = await fetchImpl(`${shieldBase(endpoint)}/api/coriqo/proof`, {
      method: 'POST', headers: pairHeaders(pairSecret),
      body: JSON.stringify({ base_url: checkBase(base), nonce, tenant_slug: tenant }),
    })
    let b = {}
    try { b = await res.json() } catch { /* generic below */ }
    hostStateError(res, b)
    if (!res.ok) throw new Error(`shield:${typeof b.error === 'string' ? b.error : res.status}`)
    const hex = String(b.public_key_hex || '')
    const want = Array.from(b64bytes(pinned), (x) => x.toString(16).padStart(2, '0')).join('')
    if (hex !== want || typeof b.signature !== 'string') throw new Error('key_mismatch')
    return { nonce, signature: b.signature }
  }

  const pairHeaders = (secret) => ({ 'content-type': 'application/json',
    ...(typeof secret === 'string' && secret ? { 'x-shield-pair': secret } : {}) })
  const shieldBase = (endpoint) => String(endpoint).replace(/\/api\/browser$/, '').replace(/\/$/, '')
  const b64bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))

  // The Shield's own proof that it holds `pinned` right now: it signs a fresh
  // nonce with the device key. Returns the public key, or throws. A different
  // program on the port, or a different key, is refused: Coriqo must count the
  // key this extension paired with, never whatever answers.
  async function verifiedShieldKey({ fetchImpl, endpoint, pinned, cryptoImpl }) {
    if (!pinned) throw new Error('not_paired')
    const nonce = Array.from(cryptoImpl.getRandomValues(new Uint8Array(16)),
      (b) => b.toString(16).padStart(2, '0')).join('')
    const res = await fetchImpl(`${shieldBase(endpoint)}/api/identity?nonce=${nonce}`, { cache: 'no-store' })
    if (!res.ok) throw new Error('unreachable')
    const id = await res.json()
    if (id?.public_key !== pinned) throw new Error('key_mismatch')
    const key = await cryptoImpl.subtle.importKey('raw', b64bytes(id.public_key), { name: 'Ed25519' }, false, ['verify'])
    const sig = b64bytes(String(id.sig).replace(/^ed25519:/, ''))
    const signed = new TextEncoder().encode('byoai-shield-identity:' + nonce)
    if (!(await cryptoImpl.subtle.verify({ name: 'Ed25519' }, key, sig, signed))) throw new Error('key_mismatch')
    return id.public_key
  }

  // Hand the token to the local Shield. The caller has already confirmed the
  // Shield is the one this extension paired with.
  async function linkLocalShield({ fetchImpl, endpoint, base, token, pairSecret }) {
    const res = await fetchImpl(`${shieldBase(endpoint)}/api/coriqo/link`, {
      method: 'POST',
      headers: pairHeaders(pairSecret),
      body: JSON.stringify({ base_url: checkBase(base), token }),
    })
    let body = {}
    try { body = await res.json() } catch { /* generic below */ }
    hostStateError(res, body)
    if (res.status === 409 && body?.state === 'enrolled') { // already connected: the page shows it as connected
      const err = new Error('enrolled')
      err.enrolled = enrolledLink(body.enrolled || {})
      throw err
    }
    if (!res.ok) throw new Error(`shield:${typeof body.error === 'string' ? body.error : res.status}`)
    return body
  }

  // ---- a computer Shield already enrolled ----------------------------------------------------------
  // The extension's storage can be empty (reloaded, reinstalled) while Shield on this computer is still
  // enrolled with Coriqo. Shield says so (workspace and device id, nothing secret) and the page rebuilds
  // the link record from that, so it never offers to connect a computer that is connected.
  const LINK_KEY = 'coriqo_link'
  function enrolledLink(e) {
    const tenant = typeof e?.workspace === 'string' && isTenantSlug(e.workspace) ? e.workspace : null
    const deviceId = typeof e?.device_id === 'string' && DEVICE_ID_RE.test(e.device_id) ? e.device_id : undefined
    return { tenant, device_id: deviceId, connected: true, via: 'shield', at: Date.now() }
  }
  // A link record that says this computer is connected (a workspace, or Shield's word that it is enrolled).
  const isLinked = (link) => !!(link && (link.tenant || link.connected))

  // Shield's enrolment: { enrolled: {workspace, device_id} | null }, or null when Shield gave no answer.
  async function shieldEnrolment({ fetchImpl, endpoint, pairSecret }) {
    try {
      const res = await fetchImpl(`${shieldBase(endpoint)}/api/coriqo/link-host`, { method: 'POST', cache: 'no-store',
        headers: pairHeaders(pairSecret), body: JSON.stringify({ base_url: '' }) })
      if (!res.ok) return null
      const b = await res.json()
      if (!b || !('enrolled' in b)) return null // an older Shield that does not say
      return { enrolled: b.enrolled && typeof b.enrolled === 'object' ? b.enrolled : null }
    } catch { return null }
  }

  // The link record in storage, rebuilt from Shield when storage has none and Shield is enrolled. Used by
  // the sign-in page, the popup and the dashboard (extension pages: the pairing secret is theirs to ask for).
  // `pairedOnly`: ask only a Shield this extension already paired with (the popup pairs on its own check).
  async function adoptShieldLink(chromeApi = globalThis.chrome, { pairedOnly = false } = {}) {
    const local = chromeApi.storage.local
    const have = (await local.get(LINK_KEY))?.[LINK_KEY] || null
    if (isLinked(have)) return have
    if (pairedOnly && !(await local.get('pinned_shield'))?.pinned_shield) return null
    const send = (msg) => new Promise((resolve) => {
      try { chromeApi.runtime.sendMessage(msg, (r) => { void chromeApi.runtime.lastError; resolve(r || null) }) } catch { resolve(null) }
    })
    const check = await send({ type: 'agent.checkServer' })
    if (!['ok', 'paired'].includes(check?.state) || !check.endpoint) return null
    const pairSecret = (await send({ type: 'agent.pairSecret' }))?.secret
    if (!pairSecret) return null
    const got = await shieldEnrolment({ fetchImpl: fetch.bind(globalThis), endpoint: check.endpoint, pairSecret })
    if (!got?.enrolled) return null
    const now = (await local.get(LINK_KEY))?.[LINK_KEY] || null
    if (isLinked(now)) return now // linked meanwhile from another page
    const link = enrolledLink(got.enrolled)
    await local.set({ [LINK_KEY]: link })
    return link
  }

  // Shield answers a Coriqo address its person has not allowed yet with where it stands: 202 pending or
  // denied (a person at this computer decides), or 403 managed (IT's setting names the hosts). Thrown as
  // `link_host` with `hostState`, so the page can say so and wait, never as a generic failure. 429 refused:
  // too many requests already wait on this computer, so this one was not recorded.
  const HOST_STATES = ['pending', 'denied', 'managed']
  function hostStateError(res, b) {
    const refused = res.status === 429 && b?.state === 'refused'
    if (refused || ((res.status === 202 || res.status === 403) && HOST_STATES.includes(b?.state))) {
      const err = new Error('link_host')
      err.hostState = { state: b.state, host: typeof b.host === 'string' ? b.host.slice(0, 260) : '',
        setting: typeof b.setting === 'string' ? b.setting.slice(0, 64) : null,
        error: typeof b.error === 'string' ? b.error.slice(0, 200) : null }
      throw err
    }
  }

  // Where a waiting address stands now: 'allowed', 'pending', 'denied', 'managed', 'none' or null (no answer).
  async function linkHostState({ fetchImpl, endpoint, base, pairSecret }) {
    try {
      const res = await fetchImpl(`${shieldBase(endpoint)}/api/coriqo/link-host`, { method: 'POST', cache: 'no-store',
        headers: pairHeaders(pairSecret), body: JSON.stringify({ base_url: checkBase(base) }) })
      if (!res.ok) return null
      const b = await res.json()
      return ['allowed', ...HOST_STATES, 'none'].includes(b?.state) ? b.state : null
    } catch { return null }
  }

  // The plain line for each state. The pending line never carries the address (it goes in the For IT detail,
  // hostStateItText); the workspace, when known, is named.
  const AWAITING = 'Awaiting approval'
  const PENDING_LINK_KEY = 'coriqo_link_pending' // { workspace, at } while a link waits, for the popup and dashboard
  function awaitingText(workspace) {
    return `${AWAITING}${workspace ? ` to connect to ${workspaceName(workspace)}` : ''}. Your administrator needs to allow `
      + "this Coriqo address on this computer. You'll be connected as soon as they do."
  }
  function hostStateItText({ state, host, error }) {
    const h = host || 'the Coriqo address'
    if (state === 'refused') {
      return `Shield refused the request for ${h} (${error || 'too many pending requests'}). Allow or deny the waiting `
        + "requests in Shield's console on this computer (Settings, Pending requests), or run: byoai-shield link-host"
    }
    return `Allow ${h} in Shield's console on this computer (Settings, Pending requests), or run: byoai-shield link-host allow ${h}`
  }
  function hostStateText({ state, host, setting, workspace }) {
    const h = host || 'this Coriqo address'
    if (state === 'pending') return awaitingText(workspace)
    if (state === 'refused') {
      return 'Too many connection requests are waiting on this computer. Ask its administrator to clear them, then try again.'
    }
    if (state === 'denied') return `This computer's administrator did not allow ${h}. Nothing was connected.`
    return `This computer's Coriqo addresses are set by IT. Ask them to add ${h} to ${setting || 'BYOAI_CORIQO_LINK_HOSTS'}. Nothing was connected.`
  }

  // ---- workspaces: readable names and a region suggestion -------------------
  // A workspace slug looks like `<who>_<region>`: who it is for, then the region it lives in.
  const REGIONS = { usa: 'United States', uk: 'United Kingdom', eu: 'European Union', ca: 'Canada', au: 'Australia' }
  const EU = new Set(['AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE', 'IT', 'LV',
    'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE'])

  function splitTenant(slug) {
    const parts = String(slug).toLowerCase().split(/[_-]+/).filter(Boolean)
    const last = parts[parts.length - 1]
    const region = parts.length > 1 && REGIONS[last] ? last : null
    const name = (region ? parts.slice(0, -1) : parts)
      .map((w) => (w === 'msp' || w === 'it' ? w.toUpperCase() : w[0].toUpperCase() + w.slice(1))).join(' ')
    return { name: name || String(slug), region }
  }

  // "Coriqo MSP" and "United States", for display; the slug itself is never changed.
  function tenantLabel(slug) {
    const { name, region } = splitTenant(slug)
    return { name, region: region ? REGIONS[region] : null, regionKey: region }
  }

  // Where the user probably is, from the browser's own time zone first (a default
  // en-US browser in Berlin is still in Berlin) and its language second.
  // Read here. Only the coarse region name (usa, uk, eu, ca, au) is ever sent, at sign-in and joining, so Coriqo
  // can choose the workspace; never the time zone or language themselves.
  const TZ_EU = new Set(['Amsterdam', 'Berlin', 'Brussels', 'Paris', 'Madrid', 'Rome', 'Vienna', 'Lisbon', 'Dublin',
    'Stockholm', 'Copenhagen', 'Helsinki', 'Warsaw', 'Prague', 'Budapest', 'Athens', 'Bucharest', 'Sofia', 'Zagreb',
    'Bratislava', 'Ljubljana', 'Tallinn', 'Riga', 'Vilnius', 'Luxembourg', 'Malta', 'Nicosia'])
  const TZ_CA = /^America\/(Toronto|Vancouver|Edmonton|Winnipeg|Halifax|St_Johns|Regina|Montreal|Moncton|Glace_Bay|Whitehorse|Iqaluit|Yellowknife|Dawson|Goose_Bay)$/
  const TZ_US = /^(America\/(New_York|Chicago|Denver|Los_Angeles|Phoenix|Anchorage|Detroit|Boise|Juneau|Adak|Indiana\/.+|Kentucky\/.+|North_Dakota\/.+)|Pacific\/Honolulu|US\/.+)$/

  function detectRegion({ language = '', timeZone = '' } = {}) {
    if (TZ_CA.test(timeZone)) return 'ca'
    if (TZ_US.test(timeZone)) return 'usa'
    if (timeZone === 'Europe/London' || timeZone === 'Europe/Belfast') return 'uk'
    if (/^Europe\//.test(timeZone) && TZ_EU.has(timeZone.slice(7))) return 'eu'
    if (/^Australia\//.test(timeZone)) return 'au'
    const country = (/[-_]([A-Za-z]{2})\b/.exec(language) || [])[1]?.toUpperCase()
    if (country === 'US') return 'usa'
    if (country === 'GB') return 'uk'
    if (country && EU.has(country)) return 'eu'
    if (country === 'CA') return 'ca'
    if (country === 'AU') return 'au'
    return null
  }

  // The workspace to preselect. Coriqo's own choice (`preferred`) always wins: which
  // workspace a user belongs to is Coriqo's to say, not a guess. The region only decides
  // when Coriqo named none, then the first one. Only ever one of `tenants`.
  function pickTenant(tenants, region, preferred) {
    const list = Array.isArray(tenants) ? tenants : []
    if (list.includes(preferred)) return preferred
    return (region && list.find((t) => splitTenant(t).region === region)) || list[0] || null
  }

  // One sentence on where a linked computer stands, for the popup and the sign-in page alike.
  // Parts Coriqo did not give are left out, never shown as a placeholder.
  function linkSummary(link) {
    if (!isLinked(link)) return ''
    const device = linkDevice(link)
    return `Connected to Coriqo${link.tenant ? `: ${workspaceName(link.tenant)}` : ''}.${device ? ` ${device}` : ''}`
  }
  // "Device 2 of 5." when Coriqo gave the count, else ''. A computer that is not monitored holds no seat: ''.
  function linkDevice(link) {
    if (link?.monitoring === 'off') return ''
    return Number.isInteger(link?.device_index)
      ? `Device ${link.device_index}${Number.isInteger(link.device_limit) ? ` of ${link.device_limit}` : ''}.` : ''
  }
  // ---- monitoring seats ----------------------------------------------------------------------------
  // Linking is free; monitoring (reporting to Coriqo, the managed policy) is licensed per computer. A computer
  // without a seat is protected here with its own settings and reports nothing. MONITORING_KEY holds the latest
  // word ({ state: 'on'|'off', at, resumed_at? }, written by the worker); the link record keeps the link's answer.
  const MONITORING = ['on', 'off']
  const MONITORING_KEY = 'coriqo_monitoring'
  const RESUMED_SHOW_MS = 3 * 24 * 60 * 60 * 1000
  const ASK_ADMIN_TEXT = 'Ask your Coriqo admin to turn on monitoring.'
  const wsOrCoriqo = (tenant) => (tenant ? workspaceName(tenant) : 'Coriqo')
  // The link result's sentence for a computer connected without a seat: neutral, never an error.
  function linkedNotMonitoredText(tenant) {
    return `Connected to ${wsOrCoriqo(tenant)}. This computer is protected here; your organization hasn't turned on `
      + 'monitoring for it yet, so nothing is reported to Coriqo.'
  }
  // What the popup says about monitoring, or null when there is nothing to say (monitored, unknown, not linked):
  //   { kind: 'off', text, ask, upgradeUrl }   not monitored: `ask` for members, `upgradeUrl` only when Coriqo
  //                                            said this person can buy (can_upgrade) and gave an https link
  //   { kind: 'on', text }                     monitoring came on in the last 3 days
  function monitoringNotice(link, mon, now = Date.now()) {
    if (!isLinked(link)) return null
    const state = MONITORING.includes(mon?.state) ? mon.state : (MONITORING.includes(link.monitoring) ? link.monitoring : null)
    const ws = wsOrCoriqo(link.tenant)
    if (state === 'off') {
      const upgradeUrl = link.can_upgrade === true ? httpsUrl(link.upgrade_url) : null
      return { kind: 'off', text: `Protected on this computer only. Not monitored by ${ws}.`, ask: upgradeUrl ? '' : ASK_ADMIN_TEXT, upgradeUrl }
    }
    if (state === 'on' && Number.isFinite(mon?.resumed_at) && now - mon.resumed_at >= 0 && now - mon.resumed_at < RESUMED_SHOW_MS) {
      return { kind: 'on', text: `Monitoring is now on. Only what happens from now on is reported to ${ws}.` }
    }
    return null
  }

  // This computer's page in Coriqo, in the workspace the person signed in to. Coriqo's sign-in page
  // opens on that workspace (`tenant`) and goes on to `next`; someone already signed in to it goes
  // straight there. With the device Coriqo gave this computer, its own page; before it is
  // connected, the person's list of devices. An odd slug or id is left out, never passed through.
  const DEVICE_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/
  function dashboardUrl(base, tenant, deviceId) {
    const u = new URL('/login', checkBase(base))
    if (isTenantSlug(tenant)) u.searchParams.set('tenant', tenant)
    const device = typeof deviceId === 'string' && DEVICE_ID_RE.test(deviceId)
    u.searchParams.set('next', device ? `/agents/devices/${deviceId}` : '/my-devices')
    return u.toString()
  }
  // A workspace as people read it: "Coriqo MSP, United States".
  function workspaceName(slug) {
    const t = tenantLabel(slug)
    return t.region ? `${t.name}, ${t.region}` : t.name
  }

  // Joining a Coriqo workspace by paying (the page is Coriqo's). The extension names only a coarse
  // region and a random state; Coriqo picks the workspace. No email, token or workspace in the address.
  const JOIN_TTL_MS = 60 * 60 * 1000
  const JOIN_FINISHED = 'coriqo.join.finished'
  const STATE_RE = /^[0-9a-f]{64}$/
  // Every workspace slug Coriqo makes: it may start with a digit and run to 64 characters (client workspaces),
  // and the shared regional ones. Letters, digits and underscores only.
  const TENANT_RE = /^[a-z0-9][a-z0-9_]{0,63}$/
  const JOIN_REGIONS = Object.keys(REGIONS)
  const isTenantSlug = (v) => typeof v === 'string' && TENANT_RE.test(v)
  function makeJoinState(cryptoImpl = globalThis.crypto) {
    const b = cryptoImpl.getRandomValues(new Uint8Array(32))
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
  }
  function joinUrl({ base, region, state }) {
    const u = new URL('/join', checkBase(base))
    if (JOIN_REGIONS.includes(region)) u.searchParams.set('region', region)
    u.searchParams.set('source', 'extension')
    u.searchParams.set('state', state)
    return u.toString()
  }
  // May this message from a web page finish a join this extension started? Only when the extension
  // began one in the last hour, the message is exactly the finished one, and the page is the Coriqo
  // address in use. The page can ask for the connect to run; it can never carry data in.
  // A join this extension started is live for an hour; a time in the future is not live.
  function isPendingJoinFresh(pending, now = Date.now()) {
    return !!pending && Number.isFinite(pending.at) && now >= pending.at && now - pending.at <= JOIN_TTL_MS
  }
  // May Coriqo's join page have its own tab closed now? Only the tab that finished a join this extension
  // accepted (`record`, kept by the background: tab id, origin, state, workspace, when), from that same tab and
  // origin within the hour, naming the same state and workspace, and only once this computer is linked to that
  // workspace. `retry` says the request was right but the link has not landed yet.
  const JOIN_CLOSE = 'coriqo.join.close'
  function acceptJoinClose({ msg, senderOrigin, senderTabId, record, link, now = Date.now() }) {
    const no = { ok: false, retry: false }
    if (!msg || msg.type !== JOIN_CLOSE || !isPendingJoinFresh(record, now)) return no
    if (!Number.isInteger(senderTabId) || senderTabId !== record.tab || senderOrigin !== record.origin) return no
    if (typeof msg.state !== 'string' || !STATE_RE.test(msg.state) || msg.state !== record.state) return no
    if (typeof msg.tenant !== 'string' || msg.tenant !== record.tenant) return no
    if (!isLinked(link) || link.tenant !== record.tenant) return { ok: false, retry: true }
    return { ok: true, retry: false, tenant: record.tenant }
  }
  function acceptJoinMessage({ msg, senderOrigin, base, pending, now = Date.now() }) {
    const no = { ok: false, connect: false }
    if (!isPendingJoinFresh(pending, now)) return no
    if (!msg || msg.type !== JOIN_FINISHED) return no
    let origin
    try { origin = new URL(checkBase(base)).origin } catch { return no }
    if (senderOrigin !== origin) return no
    if (typeof msg.state !== 'string' || !STATE_RE.test(msg.state)) return no
    if (typeof pending.state !== 'string' || msg.state !== pending.state) return no
    if (typeof msg.tenant !== 'string' || !TENANT_RE.test(msg.tenant)) return no
    return { ok: true, connect: msg.connect === true, tenant: msg.tenant }
  }

  // The one-line price text Coriqo publishes for joining. Nothing about it is known here: it is
  // shown only if it is a short plain string, and never as markup.
  // A short plain string from Coriqo, or null: no control, bidi, zero-width or markup characters.
  const UNSAFE_TEXT = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff<>]/
  function plainText(v, max) {
    const s = typeof v === 'string' ? v.trim() : ''
    return s && s.length <= max && !UNSAFE_TEXT.test(s) ? s : null
  }
  function parseJoinOffer(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return null
    return plainText(body.summary, 120)
  }

  // The workspace Coriqo says this region joins, display name only. Same plain-text rules as the price.
  function parseJoinWorkspace(body) {
    const w = body && typeof body === 'object' ? body.workspace : null
    return w && typeof w === 'object' ? plainText(w.name, 80) : null
  }

  // The billing choices Coriqo lists, in Coriqo's order: each a short plain label, plus an optional
  // plain saving line and interval word. Bad entries are dropped; a page shows nothing it cannot trust.
  function parseJoinOptions(body) {
    const list = body && typeof body === 'object' && Array.isArray(body.options) ? body.options : []
    const out = []
    for (const o of list.slice(0, 4)) {
      if (!o || typeof o !== 'object') continue
      const label = plainText(o.label, 60)
      if (!label) continue
      const opt = { label }
      const interval = plainText(o.interval, 16)
      if (interval) opt.interval = interval
      const saving = plainText(o.saving, 60)
      if (saving) opt.saving = saving
      out.push(opt)
    }
    return out
  }

  // GET only, no credentials, nothing about the person but the coarse region. Any failure is null, never a throw.
  // With `full`, returns { summary, workspace, options } instead of the summary string.
  async function fetchJoinOffer({ fetchImpl, base, region, full = false, timeoutMs = 4000 } = {}) {
    let timer
    const ctl = new AbortController()
    try {
      const u = new URL('/api/v1/billing/msp-join/offer', checkBase(base))
      if (JOIN_REGIONS.includes(region)) u.searchParams.set('region', region)
      const url = u.toString()
      const timeout = new Promise((_, rej) => { timer = setTimeout(() => { ctl.abort(); rej(new Error('timeout')) }, timeoutMs) })
      const work = (async () => {
        const res = await fetchImpl(url, { method: 'GET', credentials: 'omit', redirect: 'error', signal: ctl.signal, headers: { Accept: 'application/json' } })
        if (!res || res.status !== 200) return null
        const body = await res.json()
        const summary = parseJoinOffer(body)
        if (!full) return summary
        return summary ? { summary, workspace: parseJoinWorkspace(body), options: parseJoinOptions(body) } : null
      })()
      work.catch(() => {})
      return await Promise.race([work, timeout])
    } catch { return null } finally { clearTimeout(timer) }
  }

  const api = { dashboardUrl, linkDevice, workspaceName, parseJoinOffer, parseJoinWorkspace, parseJoinOptions, fetchJoinOffer, JOIN_TTL_MS, isPendingJoinFresh, makeJoinState, JOIN_REGIONS, joinUrl, acceptJoinMessage, JOIN_FINISHED, acceptJoinClose, JOIN_CLOSE,CLIENT_ID, DEFAULT_BASE, linkPolicy, resolveBase, sessionExpired, refreshTokens, usableSession, extensionSession, renewAt, dropAccessToken, closeStorageToContentScripts, SESSION_KEY, ENDED_KEY, SIGN_IN_ENDED_TEXT, RENEW_MARGIN_MS, exactHttpsOrigin, linkSummary, checkClientId, tenantLabel, detectRegion, pickTenant, isTenantSlug, checkBase, makePkce, buildAuthorizeUrl, parseRedirect, exchangeCode,
    requestEnrolGrant, requestProofNonce, requestReleaseNonce, requestRelease, moveQuestion, heldText, httpsUrl, MONITORING_KEY, ASK_ADMIN_TEXT, linkedNotMonitoredText, monitoringNotice, shieldEnrolment, adoptShieldLink, enrolledLink, isLinked, linkHostState, hostStateText, hostStateItText, awaitingText, AWAITING, PENDING_LINK_KEY, requestDeviceProof, linkLocalShield, verifiedShieldKey }
  root.CoriqoLink = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
