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
    return { access_token: body.access_token, expires_at: expiresAt, ...mine, email: mine.email || who.email }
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

  // Ask Coriqo for a one-time enrolment token for this device. A refusal for
  // the device count is a normal answer, not an error: it comes back as
  // `{ ok: false, reason: 'device_limit_reached', ... }` and is never retried.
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
    if (res.status === 401 || res.status === 403) return { ok: false, reason: 'signed_out' }
    if (res.status === 402 || res.status === 409) {
      let body = {}
      try { body = await res.json() } catch { /* keep the generic refusal */ }
      const d = body?.detail && typeof body.detail === 'object' ? body.detail : body
      let upgradeUrl = null
      try {
        // Only an https link is shown as a link; anything else is dropped.
        const u = new URL(d.upgrade_url)
        if (u.protocol === 'https:') upgradeUrl = u.toString()
      } catch { /* none */ }
      return {
        ok: false, reason: 'device_limit_reached',
        limit: Number.isInteger(d.limit) ? d.limit : null,
        count: Number.isInteger(d.count) ? d.count : null,
        upgradeUrl,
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
    }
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
    if (!res.ok) throw new Error(`shield:${typeof body.error === 'string' ? body.error : res.status}`)
    return body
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
    if (!link || !link.tenant) return ''
    const device = linkDevice(link)
    return `Connected to Coriqo: ${workspaceName(link.tenant)}.${device ? ` ${device}` : ''}`
  }
  // "Device 2 of 5." when Coriqo gave the count, else ''.
  function linkDevice(link) {
    return Number.isInteger(link?.device_index)
      ? `Device ${link.device_index}${Number.isInteger(link.device_limit) ? ` of ${link.device_limit}` : ''}.` : ''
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

  const api = { dashboardUrl, linkDevice, workspaceName, parseJoinOffer, parseJoinWorkspace, parseJoinOptions, fetchJoinOffer, JOIN_TTL_MS, isPendingJoinFresh, makeJoinState, JOIN_REGIONS, joinUrl, acceptJoinMessage, JOIN_FINISHED, CLIENT_ID, DEFAULT_BASE, linkPolicy, resolveBase, sessionExpired, exactHttpsOrigin, linkSummary, checkClientId, tenantLabel, detectRegion, pickTenant, isTenantSlug, checkBase, makePkce, buildAuthorizeUrl, parseRedirect, exchangeCode,
    requestEnrolGrant, requestProofNonce, requestDeviceProof, linkLocalShield, verifiedShieldKey }
  root.CoriqoLink = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
