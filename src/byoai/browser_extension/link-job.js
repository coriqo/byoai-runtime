/**
 * Linking this computer to Coriqo, run by the service worker so it keeps going after the sign-in page
 * closes. The page asks for it (agent.linkComputer) and shows the answer; the popup, dashboard and
 * welcome page read the job's progress from storage (JOB_KEY) while it runs.
 *
 * Two ways to link, as before: through the paired Shield app (its key, its proof, Shield enrols), or,
 * with no Shield app here and none ever paired, as this browser on its own (the worker's key; the
 * worker redeems). Nothing here touches the page: every outcome is a plain result the page turns into
 * its own screen.
 *
 * Result: { ok: true, link } when this computer is connected (or already was). A Coriqo with monitoring seats
 * may connect it without one: then also `monitoring: 'off'` and `text` (neutral, not an error: it is protected
 * here and reports nothing), and the link record carries `monitoring`, `can_upgrade`, `upgrade_url`. Else
 * { ok: false, code, text, ... } where code is one of
 *   'sign_in'    the sign-in is gone (cleared here); the page goes back to Sign in with `text`
 *   'move'       this browser is linked to another workspace (`from`, `to`): the page asks "Move this computer from
 *                <A> to <B>?" (`text`) and, on yes, runs the link again with `move: true`
 *   'held'       moving refused: someone else linked this computer in `from`; that workspace's admin must remove it
 *   'limit'      over the plan's devices (`upgradeUrl` when Coriqo gave one; only an older Coriqo says this)
 *   'host'       Shield has not been allowed this Coriqo address (`hostState`, `waitCtx` to wait for it)
 *   'host_not_allowed'  Shield refused the address outright (`sentBase` names it)
 *   'fail'       anything else, said in `text`
 */
(function (root) {
  const JOB_KEY = 'coriqo_link_job' // { state: 'running'|'done'|'failed', step, tenant, at, code?, text? }
  const LINK_KEY = 'coriqo_link'
  const PIN_KEY = 'pinned_shield'
  const SESSION_KEYS = ['coriqo_session', 'coriqo_skipped', 'coriqo_session_ended']
  // A worker that stopped mid-link leaves 'running' behind; after this long it is shown as not running.
  const STALE_MS = 5 * 60 * 1000

  const OFF_TEXT = 'Your organisation has turned off connecting to Coriqo on this computer.'
  const OFFLINE_TEXT = "Couldn't reach Coriqo to renew your sign-in. Check your connection and try again."
  const BAD_BASE_TEXT = 'The saved Coriqo address is not allowed in this build (it must be https://). Remove the saved address to use the default.'
  const STEP_TEXT = {
    checking: 'Checking Shield on this computer…',
    asking: 'Asking Coriqo…',
    connecting: 'Connecting…',
  }

  // A job record says a link is under way only while it is fresh.
  function isRunning(job, now = Date.now()) {
    return job?.state === 'running' && typeof job.at === 'number' && now - job.at < STALE_MS
  }

  /**
   * deps: { chrome, fetch, crypto, policyEnabled(), checkServer(), pairSecret(), browser(msg) }
   *   checkServer() -> { state, endpoint }; pairSecret() -> string|null;
   *   browser(msg) -> the worker's agent.browserKey / browserProof / browserRedeem answer.
   * opts: { base, tenant, share, move }: the Coriqo address the page resolved, the workspace picked there
   *   (or the session's), the share box as the person saw it (undefined when not shown), and whether the
   *   person agreed to move this computer from the workspace it is linked to.
   */
  async function link(deps, opts) {
    const L = root.CoriqoLink
    const local = deps.chrome.storage.local
    const step = (s) => local.set({ [JOB_KEY]: { state: 'running', step: s, tenant: opts.tenant || null, at: Date.now() } })
    const signIn = async (text) => { await local.remove(SESSION_KEYS); return { ok: false, code: 'sign_in', text } }
    const fail = (text, extra = {}) => ({ ok: false, code: 'fail', text, ...extra })
    const linked = async (link) => {
      await local.set({ [LINK_KEY]: link })
      // A fresh link's own word on monitoring replaces any earlier one (none from an older Coriqo).
      if (link.monitoring === 'on' || link.monitoring === 'off') await local.set({ [L.MONITORING_KEY]: { state: link.monitoring, at: Date.now() } })
      else if (!link.connected) await local.remove(L.MONITORING_KEY) // Shield's own enrolment keeps Shield's word
      await L.dropAccessToken(local) // linked: only the refresh token is kept from here on
      if (link.monitoring === 'off') return { ok: true, link, monitoring: 'off', text: L.linkedNotMonitoredText(link.tenant) }
      return { ok: true, link }
    }
    // What Coriqo said about the seat, kept on the link record (only what it gave).
    const seat = (grant) => {
      if (!grant.monitoring) return {}
      const out = { monitoring: grant.monitoring }
      if (grant.canUpgrade && grant.upgradeUrl) { out.can_upgrade = true; out.upgrade_url = grant.upgradeUrl }
      return out
    }

    if (!(await deps.policyEnabled())) return fail(OFF_TEXT)
    let base
    try { base = L.checkBase(opts.base) } catch { return fail(BAD_BASE_TEXT) }
    let sentBase = ''
    let waitCtx = null
    try {
      await step('checking')
      const check = await deps.checkServer()
      const pinnedAny = (await local.get(PIN_KEY))?.[PIN_KEY]
      if (check?.state === 'unreachable' && !pinnedAny) return await linkBrowser()
      if (!check || !['ok', 'paired'].includes(check.state)) {
        return fail(check?.state === 'mismatch'
          ? 'Another program answered where Shield should be. Open the popup and check the address.'
          : 'Start Shield on this computer first (byoai-shield), then try again.')
      }
      const pinned = (await local.get(PIN_KEY))?.[PIN_KEY]
      try {
        await L.verifiedShieldKey({ fetchImpl: deps.fetch, endpoint: check.endpoint, pinned, cryptoImpl: deps.crypto })
      } catch {
        return fail("Couldn't confirm this computer's Shield key. Reopen the popup and pair again.")
      }
      const got = await L.extensionSession(deps.chrome, { needToken: true })
      if (got.stale) return fail(OFFLINE_TEXT)
      const session = got.session
      // No token (an older link dropped it, or renewal ended): linking again needs a fresh sign-in.
      if (!session?.access_token) return await signIn('Sign in again to connect this computer.')
      const tenant = opts.tenant || session.tenant_slug
      await step('asking')
      const device = { publicKey: pinned, label: `${deps.platform || 'computer'}`, platform: deps.platform,
        extensionVersion: deps.chrome.runtime.getManifest().version }
      // Shield signs and links only for the extension it paired with: its pairing secret, not an Origin.
      const pairSecret = await deps.pairSecret()
      waitCtx = { endpoint: check.endpoint, pairSecret, base, tenant }
      if (!pairSecret) {
        return fail('Shield on this computer has not paired with this extension yet. Open the Shield extension\'s popup, '
          + 'then try again. If it asks, run: byoai-shield approve-browser. Nothing was connected.')
      }
      // Shield already enrolled (this extension's storage was emptied): connected, and Coriqo is asked for
      // nothing, so no device seat is used and no second link request is sent.
      const already = await L.shieldEnrolment({ fetchImpl: deps.fetch, endpoint: check.endpoint, pairSecret })
      if (already?.enrolled) return await linked(L.enrolledLink(already.enrolled))
      // Prove the Shield holds the key: Coriqo gives a one-time nonce, the Shield signs it. A server that
      // does not ask for a proof (older) is asked without one. An expired or used nonce is fetched again once.
      let grant
      for (let attempt = 0; attempt < 2; attempt++) {
        const nonce = await L.requestProofNonce({ fetchImpl: deps.fetch, base, accessToken: session.access_token, tenant })
        const proof = nonce ? await L.requestDeviceProof({ fetchImpl: deps.fetch, endpoint: check.endpoint, base, nonce, tenant, pinned, pairSecret }) : null
        grant = await L.requestEnrolGrant({ fetchImpl: deps.fetch, base, accessToken: session.access_token, tenant, device, proof })
        if (grant.reason !== 'device_proof_invalid' || attempt === 1) break
      }
      if (!grant.ok) {
        return grantFailed(grant, "Coriqo couldn't confirm this computer's key. Reopen the popup, pair again, and retry. Nothing was connected.")
      }
      await step('connecting')
      sentBase = base
      const enrolled = await L.linkLocalShield({ fetchImpl: deps.fetch, endpoint: check.endpoint, base, token: grant.token, pairSecret })
      // The id Coriqo gave this computer (Shield's enrolment), for the link to its page.
      const deviceId = typeof enrolled?.device_id === 'string' ? enrolled.device_id : undefined
      return await linked({ tenant, device_index: grant.deviceIndex, device_limit: grant.deviceLimit, device_id: deviceId, ...seat(grant), at: Date.now() })
    } catch (err) {
      const m = err?.message || ''
      if (err?.hostState) return { ok: false, code: 'host', hostState: err.hostState, waitCtx, text: '' }
      if (err?.enrolled) return await linked(err.enrolled) // "already connected" is connected, never an error
      if (m === 'signed_out') return await signIn('Your sign-in expired. Sign in again.')
      if (m.startsWith('shield:') && m.includes('BYOAI_CORIQO_LINK_HOSTS')) return { ok: false, code: 'host_not_allowed', sentBase, text: '' }
      return fail(m === 'bad_base' ? BAD_BASE_TEXT
        : m.startsWith('shield:') ? m.slice(7) : "Couldn't connect. Check your connection and try again.")
    }

    // Over the plan's devices, a refused proof, an expired sign-in, or Coriqo's own trouble.
    async function grantFailed(grant, proofText) {
      if (grant.reason === 'device_limit_reached') {
        const of = grant.limit != null ? ` (${grant.count ?? grant.limit} of ${grant.limit} in use)` : ''
        return { ok: false, code: 'limit', upgradeUrl: grant.upgradeUrl || null, text: `Your plan's device limit is reached${of}. Nothing was connected.` }
      }
      if (grant.reason === 'device_proof_invalid' || grant.reason === 'device_proof_required') return fail(proofText)
      if (grant.reason === 'signed_out') return await signIn('Your sign-in expired. Sign in again.')
      if (grant.reason === 'role_required') {
        return fail(`${grant.detail || "Your role in this workspace can't link computers. Ask an administrator."} Nothing was connected.`)
      }
      return fail(`Coriqo had a problem (${grant.status}). Try again shortly.`)
    }

    // The release from `from` (CoriqoLink.requestRelease), signed with this browser's key. null: go on and link.
    // A 503 or an expired proof is tried once more. After a release the worker forgets the old key (revoked
    // there), so this workspace gets a fresh one, and so does a later move back.
    async function release(session, tenant, from) {
      const ask = { fetchImpl: deps.fetch, base, accessToken: session.access_token, tenant, fromSlug: from }
      let rel
      for (let attempt = 0; attempt < 2; attempt++) {
        const nonce = await L.requestReleaseNonce(ask)
        const signed = await deps.browser({ type: 'agent.browserReleaseProof', nonce, from })
        if (!signed?.signature_hex || !signed.public_key_hex) return fail("Couldn't sign with this browser's key. Try again. Nothing was moved.")
        rel = await L.requestRelease({ ...ask, publicKeyHex: signed.public_key_hex, nonce, signatureHex: signed.signature_hex })
        if (!['retry', 'device_proof_invalid'].includes(rel.reason)) break
      }
      if (rel.ok) {
        if (rel.outcome !== 'not_linked') await deps.browser({ type: 'agent.browserReleased', from })
        await local.remove(LINK_KEY)
        return null
      }
      if (rel.reason === 'held_by_someone_else') return { ok: false, code: 'held', from, to: tenant, text: L.heldText(from) }
      if (rel.reason === 'signed_out') return await signIn('Your sign-in expired. Sign in again.')
      if (rel.reason === 'device_proof_invalid' || rel.reason === 'device_proof_required') {
        return fail("Coriqo couldn't confirm this browser's key. Try again. Nothing was moved.")
      }
      if (rel.reason === 'retry') return fail("Coriqo couldn't check this browser's key just now. Try again shortly. Nothing was moved.")
      return fail(`Coriqo had a problem (${rel.status}). Try again shortly. Nothing was moved.`)
    }

    // This browser on its own (no Shield app): the worker's key signs Coriqo's nonce and redeems the token.
    async function linkBrowser() {
      const got = await L.extensionSession(deps.chrome, { needToken: true })
      if (got.stale) return fail(OFFLINE_TEXT)
      const session = got.session
      if (!session?.access_token) return await signIn('Sign in again to connect this computer.')
      const tenant = opts.tenant || session.tenant_slug
      // Linked to another workspace: ask first, then that workspace gives up its place before this one is asked.
      const from = await linkedElsewhereIn(tenant, deps)
      if (from) {
        if (opts.move !== true) return { ok: false, code: 'move', from, to: tenant, text: L.moveQuestion(from, tenant) }
        await step('asking')
        const refused = await release(session, tenant, from)
        if (refused) return refused
      }
      await step('asking')
      const key = await deps.browser({ type: 'agent.browserKey' })
      if (!key?.public_key_hex) return fail("Couldn't create this browser's key. Reload the extension and try again.")
      const device = { publicKey: key.public_key_hex, label: `${deps.platform || 'computer'} browser`, platform: deps.platform,
        extensionVersion: deps.chrome.runtime.getManifest().version }
      let grant
      for (let attempt = 0; attempt < 2; attempt++) {
        const nonce = await L.requestProofNonce({ fetchImpl: deps.fetch, base, accessToken: session.access_token, tenant })
        // A browser link always carries the proof; a Coriqo without the nonce route cannot take one.
        if (!nonce) return fail('This Coriqo server cannot link a browser without the Shield app yet. Nothing was connected.')
        const signed = await deps.browser({ type: 'agent.browserProof', nonce, tenant })
        if (!signed?.signature || signed.public_key_hex !== key.public_key_hex) return fail("Couldn't sign with this browser's key. Try again.")
        grant = await L.requestEnrolGrant({ fetchImpl: deps.fetch, base, accessToken: session.access_token, tenant, device,
          proof: { nonce, signature: signed.signature }, deviceKind: 'browser' })
        if (grant.reason !== 'device_proof_invalid' || attempt === 1) break
      }
      if (!grant.ok) return grantFailed(grant, "Coriqo couldn't confirm this browser's key. Try again. Nothing was connected.")
      await step('connecting')
      const done = await deps.browser({ type: 'agent.browserRedeem', base, token: grant.token, tenant, share: opts.share })
      if (!done?.ok) return fail(`Couldn't finish connecting (${done?.error || 'no answer'}). Try again.`)
      // The id Coriqo gave this browser (kept by the worker when it redeemed the token).
      const browserDevice = (await local.get('coriqo_browser_device'))?.coriqo_browser_device
      const deviceId = typeof browserDevice?.device_id === 'string' ? browserDevice.device_id : undefined
      return await linked({ tenant, device_index: grant.deviceIndex, device_limit: grant.deviceLimit, device_id: deviceId, kind: 'browser', ...seat(grant), at: Date.now() })
    }
  }

  // The workspace this browser on its own is linked to, when it is not `tenant` and Coriqo has not removed it.
  async function linkedElsewhereIn(tenant, deps) {
    const s = await deps.chrome.storage.local.get([LINK_KEY, 'coriqo_browser_device', 'coriqo_browser_state'])
    if (s.coriqo_browser_state?.stopped === 'disconnected') return null // removed there: a fresh key links anew
    const from = s[LINK_KEY]?.tenant || s.coriqo_browser_device?.tenant
    return root.CoriqoLink.isTenantSlug(from) && from !== tenant ? from : null
  }

  // One link at a time: a second ask while one runs gets the same answer. The job's end is recorded, so a
  // page opened later (or the popup) can say how it went.
  let current = null
  function run(deps, opts) {
    if (current) return current
    const local = deps.chrome.storage.local
    current = (async () => {
      let r
      try { r = await link(deps, opts) } catch { r = { ok: false, code: 'fail', text: "Couldn't connect. Check your connection and try again." } }
      const end = r.ok ? { state: 'done', tenant: r.link?.tenant || opts.tenant || null, at: Date.now(), ...(r.monitoring ? { monitoring: r.monitoring } : {}) }
        : r.code === 'move' ? { state: 'ask', code: 'move', from: r.from, to: r.to, text: r.text, tenant: r.to || null, at: Date.now() }
          : { state: 'failed', code: r.code, text: r.text || '', tenant: opts.tenant || null, at: Date.now() }
      try { await local.set({ [JOB_KEY]: end }) } catch { /* the answer still goes back */ }
      return r
    })().finally(() => { current = null })
    return current
  }

  // A link waiting for this computer's administrator to allow the Coriqo address ('host', pending). The worker
  // keeps it with an alarm so it outlives the sign-in page: WAIT_KEY holds only the address, workspace and share
  // choice, never the pairing secret. waitNext says what one alarm tick should do:
  //   'stop'    nothing left to wait for: linked some other way, signed out, or waited WAIT_MAX_MS
  //   'link'    the address is allowed now: run the link
  //   'denied' / 'managed'   the answer is no: record it (`text`) and stop
  //   'keep'    still pending, or Shield is not answering right now: ask again next tick
  const WAIT_KEY = 'coriqo_link_wait' // { base, tenant, share, until }
  const WAIT_MAX_MS = 24 * 60 * 60 * 1000
  function waitRecord(opts, prior, now = Date.now()) {
    return { base: String(opts.base || ''), tenant: opts.tenant || undefined, share: typeof opts.share === 'boolean' ? opts.share : undefined,
      until: prior?.until > now ? prior.until : now + WAIT_MAX_MS }
  }
  async function waitNext(deps, now = Date.now()) {
    const L = root.CoriqoLink
    const s = await deps.chrome.storage.local.get([WAIT_KEY, LINK_KEY, SESSION_KEYS[0]])
    const wait = s[WAIT_KEY]
    if (!wait || !s[SESSION_KEYS[0]] || L.isLinked(s[LINK_KEY]) || !(wait.until > now)) return { action: 'stop' }
    const pairSecret = await deps.pairSecret()
    if (!pairSecret) return { action: 'keep', wait }
    const { endpoint } = await deps.checkServer()
    const state = await L.linkHostState({ fetchImpl: deps.fetch, endpoint, base: wait.base, pairSecret })
    if (state === 'allowed') return { action: 'link', wait }
    if (state === 'denied' || state === 'managed') return { action: state, wait, text: L.hostStateText({ state }) }
    return { action: 'keep', wait }
  }

  const api = { run, link, isRunning, waitRecord, waitNext, JOB_KEY, WAIT_KEY, WAIT_MAX_MS, STEP_TEXT, STALE_MS }
  root.CoriqoLinkJob = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
