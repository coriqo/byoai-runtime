/**
 * Daily counts to Coriqo from the extension alone (no desktop Shield on this
 * computer). Pure functions, no chrome.* calls, so the same file runs in the
 * service worker and under node in the tests.
 *
 * What leaves, and only when the person connected this browser to a Coriqo
 * workspace and left "Share daily counts" ticked: per app, per day, how many
 * messages were checked, how many secrets were stopped, how many personal
 * details were replaced, and how often each rule matched (by rule name). That
 * is Coriqo's closed `DailyIn` row and nothing else: never message text, never
 * a replaced value, never a URL, never the warned count.
 *
 * Separately, only while broad mode is on (discovery.js) and sharing is on,
 * the sites broad mode spotted go in their own signed upload (discoveredOnce):
 * one contract row per host ({v, domain, signal, confidence, first_seen,
 * model?}: host-level facts, never text, a URL or a path), each host at most
 * once per local day. It never shares a request, a batch id or an outcome with
 * the counts, receipts, accounts or anchors.
 *
 * Coriqo adds every daily row it accepts to its total, so what is sent is the
 * increase since the last acknowledged batch (`sent`), and a batch that may
 * have landed is resent unchanged (same rows, same `batch_id`) until Coriqo
 * acknowledges it: a lost reply can then only produce a duplicate, which
 * Coriqo drops, never a count added twice.
 */
;(function (root) {
  'use strict'

  // The shipped ruleset's tiers, mapped onto the tiers Coriqo's contract names
  // (byoai.integrations.shield._TIER_TO_CONTRACT). A rule in any other tier is
  // dropped, not guessed.
  const TIER_TO_CONTRACT = { secret: 'high', pii: 'pii', flag: 'agent' }
  const APPS = ['claude', 'chatgpt', 'gemini', 'copilot']
  const RULE = /^[a-z0-9_]{1,40}$/
  const DAY = /^\d{4}-\d{2}-\d{2}$/
  const MAX_ROWS = 400 // Coriqo's MAX_DAILY_ROWS
  const MAX_N = 10_000_000 // Coriqo's NonNegInt ceiling
  const LINK_PROOF_CONTEXT = 'coriqo-shield-link-v1'
  const NONCE = /^[0-9]{1,12}\.[0-9a-f]{8,64}\.[0-9a-f]{64}$/
  const TENANT = /^[a-z0-9][a-z0-9_-]{0,62}$/
  const HEX_KEY = /^[0-9a-f]{64}$/

  /*
   * RFC 8785 canonical JSON for the values these bodies hold (objects, arrays,
   * strings, numbers, booleans, null): keys sorted by UTF-16 code units, no
   * whitespace, strings escaped as JSON.stringify does. Byte-identical to
   * byoai.recorder.canonical.canonicalize for the same input. Integers must be
   * safe integers (as before); a fraction (only `confidence` in ai_discovered
   * has one) is written as ECMAScript's Number-to-string, which is what RFC 8785
   * specifies. NaN, infinities and undefined are refused.
   */
  function canonicalJson(value) {
    if (value === null || typeof value === 'boolean') return JSON.stringify(value)
    if (typeof value === 'string') return JSON.stringify(value)
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) throw new Error('canonical: finite numbers only')
      if (Number.isInteger(value)) {
        if (!Number.isSafeInteger(value)) throw new Error('canonical: integers must be safe')
        return String(value === 0 ? 0 : value) // -0 is written 0
      }
      return String(value)
    }
    if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
    if (typeof value === 'object') {
      const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort()
      return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`
    }
    throw new Error('canonical: unsupported value')
  }

  /* The exact bytes Coriqo's shield_proof.signed_message builds. */
  function proofMessage(nonce, tenantSlug, publicKeyHex) {
    if (typeof nonce !== 'string' || !NONCE.test(nonce)) throw new Error('bad_nonce')
    if (typeof tenantSlug !== 'string' || !TENANT.test(tenantSlug)) throw new Error('bad_tenant')
    if (typeof publicKeyHex !== 'string' || !HEX_KEY.test(publicKeyHex)) throw new Error('bad_key')
    return new TextEncoder().encode(`${LINK_PROOF_CONTEXT}\n${nonce}\n${tenantSlug}\n${publicKeyHex}`)
  }

  /* The exact bytes Coriqo verifies for a release from workspace `fromSlug` (POST /v1/enroll/self/release). */
  const RELEASE_CONTEXT = 'coriqo-shield-release-v1'
  function releaseMessage(nonce, fromSlug, publicKeyHex) {
    if (typeof nonce !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(nonce)) throw new Error('bad_nonce')
    if (typeof fromSlug !== 'string' || !TENANT.test(fromSlug)) throw new Error('bad_tenant')
    if (typeof publicKeyHex !== 'string' || !HEX_KEY.test(publicKeyHex)) throw new Error('bad_key')
    return new TextEncoder().encode(`${RELEASE_CONTEXT}\n${nonce}\n${fromSlug}\n${publicKeyHex}`)
  }

  /* { <rule name>: <contract tier> } from the shipped ruleset (shield-rules.js). */
  function tierMap(rules) {
    const out = {}
    for (const [tier, contract] of Object.entries(TIER_TO_CONTRACT)) {
      const list = rules && Array.isArray(rules[tier]) ? rules[tier] : []
      for (const r of list) {
        const name = Array.isArray(r) ? r[0] : null
        if (typeof name === 'string' && RULE.test(name) && !(name in out)) out[name] = contract
      }
    }
    return out
  }

  /*
   * Who decides whether counts are shared. The administrator's managed
   * `coriqo_browser_sync`: "daily" forces it on (the box shows ticked and
   * cannot be changed), "off" forces it off (the box is hidden). Unset or any
   * other value: the person's choice, ticked by default.
   */
  function sharePolicy(managedValue, choice) {
    if (managedValue === 'off') return { visible: false, locked: true, on: false }
    if (managedValue === 'daily') return { visible: true, locked: true, on: true }
    const on = choice && typeof choice === 'object' && typeof choice.on === 'boolean' ? choice.on : true
    return { visible: true, locked: false, on }
  }

  const n = (v) => (Number.isSafeInteger(v) && v > 0 ? Math.min(v, MAX_N) : 0)

  /*
   * Today's totals in DailyIn's terms, per day and app, from `local_counts`
   * (shield-stats.js): messages = checked, blocked = secrets stopped,
   * redacted = personal details replaced, flags = rule matches keyed
   * "tier:rule". `warned` has no field and is never read.
   */
  function totalsOf(localCounts, tiers) {
    const out = {}
    const days = localCounts && typeof localCounts === 'object' && localCounts.days && typeof localCounts.days === 'object'
      ? localCounts.days : {}
    for (const day of Object.keys(days).sort()) {
      if (!DAY.test(day) || !days[day] || typeof days[day] !== 'object') continue
      for (const app of APPS) {
        const c = days[day][app]
        if (!c || typeof c !== 'object') continue
        const flags = {}
        for (const [rule, count] of Object.entries(c.rules && typeof c.rules === 'object' ? c.rules : {})) {
          const tier = tiers[rule]
          if (!tier || !RULE.test(rule) || !n(count)) continue
          flags[`${tier}:${rule}`] = n(count)
        }
        ;(out[day] ||= {})[app] = { messages: n(c.checked), redacted: n(c.personal), blocked: n(c.secrets), flags }
      }
    }
    return out
  }

  /* The DailyIn rows for what grew since `sent`, oldest day first. Empty when nothing did. */
  function deltaRows(localCounts, sent, tiers) {
    const now = totalsOf(localCounts, tiers)
    const before = sent && typeof sent === 'object' ? sent : {}
    const rows = []
    for (const day of Object.keys(now).sort()) {
      for (const app of APPS) {
        const cur = now[day][app]
        if (!cur) continue
        const was = before[day]?.[app] || {}
        const d = (k) => Math.max(0, cur[k] - n(was[k]))
        const flags = {}
        for (const [key, count] of Object.entries(cur.flags)) {
          const grew = count - n(was.flags?.[key])
          if (grew > 0) flags[key] = grew
        }
        const row = { date: day, app, messages: d('messages'), flags, redacted: d('redacted'), blocked: d('blocked') }
        if (row.messages || row.redacted || row.blocked || Object.keys(flags).length) rows.push(row)
      }
    }
    return rows.slice(0, MAX_ROWS)
  }

  /* `sent` after Coriqo acknowledged `rows`. Days no longer kept locally are forgotten. */
  function applySent(sent, rows, keepDays) {
    const out = JSON.parse(JSON.stringify(sent && typeof sent === 'object' ? sent : {}))
    for (const r of rows) {
      const was = ((out[r.date] ||= {})[r.app] ||= { messages: 0, redacted: 0, blocked: 0, flags: {} })
      was.messages = n(was.messages) + r.messages
      was.redacted = n(was.redacted) + r.redacted
      was.blocked = n(was.blocked) + r.blocked
      was.flags ||= {}
      for (const [k, v] of Object.entries(r.flags)) was.flags[k] = n(was.flags[k]) + v
    }
    if (Array.isArray(keepDays)) {
      const keep = new Set(keepDays)
      for (const day of Object.keys(out)) if (!keep.has(day)) delete out[day]
    }
    return out
  }

  /* Everything counted so far, as a `sent` state: nothing from before sharing began is ever sent. */
  function snapshot(localCounts, tiers) {
    return applySent({}, deltaRows(localCounts, {}, tiers))
  }

  const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')

  /*
   * sha256(device | rows | the `sent` state they grow from), 64 hex. The same
   * batch always gets the same id, so a retry is a duplicate Coriqo drops; the
   * same increase made again later grows from a different `sent`, so it is a
   * new batch and is counted.
   */
  async function batchId({ deviceId, rows, sent, subtle, receipts, accounts, anchors }) {
    const basis = {}
    for (const r of rows) {
      const was = sent?.[r.date]?.[r.app]
      if (was) (basis[r.date] ||= {})[r.app] = was
    }
    // Receipts join the basis only when present, so a batch without them keeps its old id.
    const extra = receipts && receipts.length ? `|${canonicalJson(receipts.map((r) => r.seq))}` : ''
    // Account rows are state, not a log: they join the basis only when present, like receipts.
    const acc = accounts && accounts.length ? `|a${canonicalJson(accounts)}` : ''
    // Rekor anchors of the receipt head (rekor-anchor.js) likewise, by their log entry uuid.
    const anc = anchors && anchors.length ? `|r${canonicalJson(anchors.map((a) => String(a?.rekor?.uuid)))}` : ''
    const text = `${deviceId}|${canonicalJson(rows)}|${canonicalJson(basis)}${extra}${acc}${anc}`
    return toHex(await subtle.digest('SHA-256', new TextEncoder().encode(text)))
  }

  // RFC 3339 UTC to the second, which Coriqo's sent_at check reads.
  const isoNow = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')

  /* BatchIn, field for field: nothing that model does not name. */
  function batchBody({ deviceId, batchId: id, rows, now, receipts, receiptHead, accounts, anchors }) {
    const body = { device_id: deviceId, sent_at: isoNow(now), level: 'daily', batch_id: id, daily: rows }
    if (receipts && receipts.length && receiptHead) { body.receipts = receipts; body.receipt_head = receiptHead }
    if (accounts && accounts.length) body.accounts = accounts
    if (anchors && anchors.length) body.receipt_anchors = anchors
    return body
  }

  const ACCOUNT_APPS = ['claude', 'chatgpt', 'gemini', 'copilot']

  /* The latest row per app from the account store, each re-validated to the exact 7-key shape; at most 4. */
  function accountRows(store, validate) {
    if (!store || typeof store !== 'object' || typeof validate !== 'function') return []
    const out = []
    for (const a of ACCOUNT_APPS) {
      const r = store[a] && validate(store[a].row)
      if (r && r.app === a) out.push(r)
    }
    return out // one per app, so at most 4
  }

  const MAX_RECEIPTS_PER_BATCH = 100

  /* Oldest unsent first (seq above `acked`), at most 100, plus the head of THIS batch (Coriqo checks it against the
     batch's last receipt, so a backlog goes up in order, 100 at a time). */
  async function receiptBatch({ all, acked, signedBytes, subtle }) {
    const list = Array.isArray(all) ? all.filter((r) => r && Number.isSafeInteger(r.seq)) : []
    if (!list.length) return null
    const floor = Number.isSafeInteger(acked) ? acked : -1
    const batch = list.filter((r) => r.seq > floor).slice(0, MAX_RECEIPTS_PER_BATCH)
    if (!batch.length) return null
    const last = batch[batch.length - 1]
    return { receipts: batch, head: { seq: last.seq, hash: toHex(await subtle.digest('SHA-256', signedBytes(last))) } }
  }

  const MAX_ANCHORS_PER_BATCH = 5

  /* Rekor anchors not sent yet (head `at` above `ackedAt`), oldest first, at most 5. */
  function anchorBatch({ all, ackedAt }) {
    const floor = Number.isSafeInteger(ackedAt) ? ackedAt : -1
    const list = Array.isArray(all) ? all.filter((a) => a && a.head && Number.isSafeInteger(a.head.at) && a.head.at > floor) : []
    return list.slice(0, MAX_ANCHORS_PER_BATCH)
  }

  function policyBody({ now, haveVersion }) {
    const body = { sent_at: isoNow(now) }
    if (Number.isSafeInteger(haveVersion)) body.have_version = haveVersion
    return body
  }

  /*
   * What a Coriqo answer means for the uploader:
   *   ok            accepted (or a duplicate of one already accepted)
   *   admin_off     409 level_mismatch, assigned "seal": the administrator turned sharing off; stop
   *   unsupported   409 level_mismatch, any other level: this browser can only send daily counts; stop
   *   disconnected  the device was removed or refused (401/403/404): stop
   *   clock         refused as stale or future-dated: retry later, and say so
   *   rejected      422: Coriqo refused the shape; that batch is dropped, never retried
   *   not_licensed  402 monitoring_not_licensed: this computer has no monitoring seat. A pause, not a stop
   *                 (never in STOPS): nothing is sent, and the policy is asked again every 6 hours
   *   retry         anything else (offline, 5xx, 429): keep the batch, try again later
   */
  function classify(status, body) {
    if (status >= 200 && status < 300) return 'ok'
    if (status === 402 && body && (body.error === NOT_LICENSED || body.detail?.error === NOT_LICENSED)) return 'not_licensed'
    if (status === 409 && body && body.error === 'level_mismatch') return body.assigned === 'seal' ? 'admin_off' : 'unsupported'
    const detail = body && typeof body.detail === 'string' ? body.detail : ''
    if (status === 401 && /stale|future/i.test(detail)) return 'clock'
    if (status === 401 || status === 403 || status === 404) return 'disconnected'
    if (status === 422) return 'rejected'
    return 'retry'
  }

  /*
   * POST `body` to a device-signed Coriqo route the way byoai's Python shipper
   * does (recorder/shipper.py post_signed_batch): the canonical JSON is signed
   * with the device key, sent as is (Coriqo also accepts it uncompressed), with
   * x-coriqo-device and x-coriqo-signature. No cookies, no redirects.
   */
  async function postSigned({ fetchImpl, base, path, deviceId, body, sign }) {
    const text = canonicalJson(body)
    const signature = await sign(new TextEncoder().encode(text))
    let res
    try {
      res = await fetchImpl(`${base}${path}`, {
        method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store',
        headers: { 'content-type': 'application/json', 'x-coriqo-device': deviceId, 'x-coriqo-signature': signature },
        body: text,
      })
    } catch { return { status: 0, body: null } }
    let parsed = null
    try { parsed = await res.json() } catch { /* not JSON */ }
    const ra = Number(res.headers && typeof res.headers.get === 'function' ? res.headers.get('retry-after') : NaN)
    return { status: res.status, body: parsed, retryAfterMs: Number.isFinite(ra) && ra > 0 ? ra * 1000 : 0 }
  }

  const POLICY_PATH = '/v1/shield/policy'
  const EVENTS_PATH = '/v1/shield/events'
  const STOPS = ['admin_off', 'unsupported', 'disconnected']
  const NOT_LICENSED = 'monitoring_not_licensed'
  // While not monitored, the policy is asked again this often (the hourly alarm checks); the popup opening asks
  // sooner (`recheck`), but never more than once a minute.
  const RECHECK_MS = 6 * 60 * 60 * 1000
  const RECHECK_MIN_MS = 60 * 1000

  /*
   * One upload round. The signed policy is fetched once before the first
   * upload (Coriqo gives a browser device its sync level there). Then the
   * batch waiting for an answer is resent unchanged, or a new one is built
   * from what grew. `save(state)` is called before a new batch goes out, so a
   * worker that dies mid-request resends that same batch, never a new one.
   * Returns { state, outcome } where outcome is a classify() word, 'nothing',
   * 'stopped' or 'resumed'.
   *
   * Monitoring seats: a policy answer `monitoring: "off"` or a 402
   * monitoring_not_licensed pauses (`paused: 'not_licensed'`, `monitoring: 'off'`):
   * the batch waiting is dropped (Coriqo refused it, so nothing was counted) and
   * only the policy is asked again, every 6 hours, or a minute apart with
   * `recheck` (the popup opened). When it answers again without "off", sharing
   * starts from that moment: `sent` is reset to everything counted so far, so
   * nothing from the unmonitored time is ever sent, and the round ends 'resumed'
   * (the caller folds unsent receipts the same way, then runs a fresh round).
   */
  /*
   * Which enrolment a stored policy version was read under. State from before this field existed has a version and
   * no `policy_device_id`: it is bound to the current device unless the state already carries another device's mark
   * (`stop_ack_device_id`), so an upgraded install acknowledges once instead of never. A version bound to another
   * device is not this one's: it is neither offered to Coriqo as `have_version` nor acknowledged.
   */
  function bindPolicy(state, device) {
    if (state.policy_device_id === undefined && state.policy_version != null &&
        (state.stop_ack_device_id === undefined || state.stop_ack_device_id === device.device_id)) {
      state.policy_device_id = device.device_id
    }
    return state.policy_device_id === device.device_id
  }

  async function uploadOnce({ fetchImpl, sign, subtle, device, state: was, localCounts, tiers, now, save = async () => {}, receipts, accountStore, validateAccount, anchors, recheck = false }) {
    const state = { ...(was || {}) }
    if (state.stopped) return { state, outcome: 'stopped' }
    const bound = bindPolicy(state, device)
    const call = (path, body) => postSigned({ fetchImpl, base: device.base, path, deviceId: device.device_id, body, sign })
    const settle = (outcome) => {
      if (STOPS.includes(outcome)) { state.stopped = outcome; state.inflight = null }
      state.last_error = outcome === 'ok' ? null : outcome
      return { state, outcome }
    }
    const pause = () => {
      state.paused = 'not_licensed'
      state.monitoring = 'off'
      state.policy_at = null
      state.policy_checked_at = now
      state.inflight = null
      state.discovered_inflight = null
      state.last_error = null
      return { state, outcome: 'not_licensed' }
    }
    if (state.paused === 'not_licensed') {
      const last = Number.isFinite(state.policy_checked_at) ? state.policy_checked_at : 0
      if (now - last < (recheck ? RECHECK_MIN_MS : RECHECK_MS)) return { state, outcome: 'not_licensed' }
      state.policy_at = null
    }
    if (!state.policy_at) {
      const r = await call(POLICY_PATH, policyBody({ now, haveVersion: bound ? state.policy_version : undefined }))
      const c = r.status === 0 ? 'retry' : classify(r.status, r.body)
      if (c === 'not_licensed' || (c === 'ok' && r.body?.monitoring === 'off')) return pause()
      if (c !== 'ok') return settle(c)
      state.policy_at = now
      state.policy_checked_at = now
      const v = r.body?.version ?? r.body?.envelope?.document?.version
      const prevVersion = state.policy_version
      state.policy_version = Number.isSafeInteger(v) ? v : null
      state.policy_device_id = device.device_id // the enrolment this version was read under
      // When this version was first seen, kept for the stop acknowledgement's `applied_at`.
      if (!bound || state.policy_version !== prevVersion || !state.policy_version_at) state.policy_version_at = isoNow(now)
      if (state.paused === 'not_licensed') {
        // Monitoring is on again: from this moment, never the time before it.
        state.paused = null
        state.monitoring = 'on'
        state.resumed_at = now
        state.sent = snapshot(localCounts, tiers)
        state.inflight = null
        state.anchors_acked_at = now
        state.last_error = null
        return { state, outcome: 'resumed' }
      }
      if (r.body?.monitoring === 'on') state.monitoring = 'on'
    }
    if (!state.inflight) {
      const rows = deltaRows(localCounts, state.sent, tiers)
      let rb = null
      // After Coriqo refuses a receipts part, leave receipts out for an hour so counts keep flowing.
      const held = Number.isFinite(state.receipts_hold_until) && state.receipts_hold_until > now
      try { rb = receipts && !held ? await receiptBatch({ ...receipts, subtle }) : null } catch { rb = null }
      // Account rows ride along with an upload that is happening anyway; a refused part holds them for an hour.
      const heldA = Number.isFinite(state.accounts_hold_until) && state.accounts_hold_until > now
      let ar = []
      try { ar = heldA ? [] : accountRows(accountStore, validateAccount) } catch { ar = [] }
      // Anchors ride along like accounts; a refused part holds them for a day (Coriqo may not take them yet).
      const heldR = Number.isFinite(state.anchors_hold_until) && state.anchors_hold_until > now
      let an = []
      try { an = heldR || !anchors ? [] : anchorBatch(anchors) } catch { an = [] }
      if (!rows.length && !rb && !an.length) { state.last_error = null; return { state, outcome: 'nothing' } }
      state.inflight = { batch_id: await batchId({ deviceId: device.device_id, rows, sent: state.sent, subtle, receipts: rb?.receipts, accounts: ar, anchors: an }), rows }
      if (ar.length) state.inflight.accounts = ar
      if (an.length) state.inflight.receipt_anchors = an
      if (rb) { state.inflight.receipts = rb.receipts; state.inflight.receipt_head = rb.head }
      await save(state)
    }
    const { batch_id: id, rows, receipts: sentReceipts, receipt_head: head, accounts: sentAccounts, receipt_anchors: sentAnchors } = state.inflight
    const r = await call(EVENTS_PATH, batchBody({ deviceId: device.device_id, batchId: id, rows, now, receipts: sentReceipts, receiptHead: head, accounts: sentAccounts, anchors: sentAnchors }))
    const c = r.status === 0 ? 'retry' : classify(r.status, r.body)
    if (c === 'not_licensed') return pause()
    const holdFor = 60 * 60 * 1000
    const hasA = sentAccounts && sentAccounts.length
    const hasR = sentAnchors && sentAnchors.length
    if (c === 'rejected' && hasR) {
      // The anchors are the newest part, so they are held first (for a day); the rest is retried without them.
      state.inflight = null
      state.anchors_hold_until = now + 24 * holdFor
      return settle('retry')
    }
    if (c === 'rejected' && ((sentReceipts && sentReceipts.length) || hasA)) {
      // A refusal of the shape may be the receipts or accounts part, so keep the counts for a retry and hold those back.
      state.inflight = null
      // Either part may be the culprit, so both are held; counts keep flowing.
      if (hasA) state.accounts_hold_until = now + holdFor
      if (sentReceipts && sentReceipts.length) state.receipts_hold_until = now + holdFor
      return settle('retry')
    }
    if (c === 'ok' || c === 'rejected') {
      // A refused shape is dropped (and its counts with it): resending it would be refused forever.
      const keep = localCounts?.days && typeof localCounts.days === 'object' ? Object.keys(localCounts.days) : null
      state.sent = applySent(state.sent, rows, keep)
      state.inflight = null
      if (c === 'ok') {
        state.last_ok_at = now
        if (hasA) {
          const ast = r.body && r.body.accounts && r.body.accounts.status
          if (ast === 'rejected') state.accounts_hold_until = now + holdFor
          else state.accounts_hold_until = null
        }
        if (hasR) {
          const st = r.body && r.body.receipt_anchors && r.body.receipt_anchors.status
          if (st === 'accepted' || st === 'duplicate') {
            state.anchors_acked_at = sentAnchors[sentAnchors.length - 1].head.at
            state.anchors_hold_until = null
          } else state.anchors_hold_until = now + 24 * holdFor
        }
        if (sentReceipts && sentReceipts.length) {
          // Only an accepted (or already stored) receipts part moves the ack; a 200 can still carry a refusal.
          const st = r.body && r.body.receipts && r.body.receipts.status
          if (st === 'accepted' || st === 'duplicate') {
            state.receipts_acked = sentReceipts[sentReceipts.length - 1].seq
            state.receipts_hold_until = null
            state.receipts_rejected = null
          } else {
            state.receipts_hold_until = now + holdFor
            state.receipts_rejected = typeof (r.body && r.body.receipts && r.body.receipts.reason) === 'string'
              ? r.body.receipts.reason.slice(0, 32) : 'unknown'
          }
        }
      }
    }
    return settle(c)
  }

  const MAX_DISCOVERED_PER_BATCH = 50

  /* Contract rows (discovery.js wireRows) for hosts not yet sent on local day `day`, at most 50. */
  function discoveredBatch({ all, sentDays, day }) {
    const sent = sentDays && typeof sentDays === 'object' ? sentDays : {}
    return (Array.isArray(all) ? all : []).filter((r) => r && typeof r.domain === 'string' && sent[r.domain] !== day)
      .slice(0, MAX_DISCOVERED_PER_BATCH)
  }

  /* `discovered_sent` after Coriqo took `rows` on `day`: only today's hosts are kept. */
  function markDiscoveredSent(sentDays, rows, day) {
    const out = {}
    for (const [h, d] of Object.entries(sentDays && typeof sentDays === 'object' ? sentDays : {})) if (d === day) out[h] = d
    for (const r of rows) out[r.domain] = day
    return out
  }

  /* The spotted-sites upload's body: the BatchIn envelope with no daily rows, and ai_discovered. */
  async function discoveredBody({ deviceId, rows, day, now, subtle }) {
    const basis = `${deviceId}|ai_discovered|${day}|${canonicalJson(rows.map((d) => [d.domain, d.first_seen]))}`
    const id = toHex(await subtle.digest('SHA-256', new TextEncoder().encode(basis)))
    return { device_id: deviceId, sent_at: isoNow(now), level: 'daily', batch_id: id, daily: [], ai_discovered: rows }
  }

  /*
   * The spotted sites (discovery.js wireRows, passed only while broad mode is on), in their own signed upload to the
   * same route, after the counts' round and only once Coriqo gave this device its policy. Hosts already sent this
   * local day are left out; nothing new means no request. Like the counts batch, a batch sent without a definite
   * answer (`discovered_inflight`) is resent with the same rows and batch_id until it gets one (only sent_at is
   * fresh, as Coriqo refuses a stale one); hosts spotted meanwhile wait for the next batch. Its outcome touches only
   * its own state:
   *   accepted (and not refused in the reply)    the hosts are marked sent for the day (`discovered_sent`)
   *   any 4xx, or a 2xx whose ai_discovered is refused   held for a day (`discovered_hold_until`)
   *   offline or 5xx                              nothing changes; tried again on the next tick
   */
  async function discoveredOnce({ fetchImpl, sign, subtle, device, state: was, discovered, localDay, now }) {
    const state = { ...(was || {}) }
    if (state.stopped || !state.policy_at) return { state, outcome: 'nothing' }
    if (Number.isFinite(state.discovered_hold_until) && state.discovered_hold_until > now) return { state, outcome: 'held' }
    let pending = state.discovered_inflight
    if (!(pending && Array.isArray(pending.rows) && pending.rows.length && typeof pending.batch_id === 'string' && typeof pending.day === 'string')) {
      if (!Array.isArray(discovered) || typeof localDay !== 'function') return { state, outcome: 'nothing' }
      const day = localDay(now)
      const rows = discoveredBatch({ all: discovered, sentDays: state.discovered_sent, day })
      if (!rows.length) return { state, outcome: 'nothing' }
      const fresh = await discoveredBody({ deviceId: device.device_id, rows, day, now, subtle })
      pending = { day, rows, batch_id: fresh.batch_id }
      state.discovered_inflight = pending
    }
    const { day, rows } = pending
    const body = { device_id: device.device_id, sent_at: isoNow(now), level: 'daily', batch_id: pending.batch_id, daily: [], ai_discovered: rows }
    const r = await postSigned({ fetchImpl, base: device.base, path: EVENTS_PATH, deviceId: device.device_id, body, sign })
    const day24 = 24 * 60 * 60 * 1000
    if (r.status >= 200 && r.status < 500) state.discovered_inflight = null // a definite answer
    if (r.status >= 200 && r.status < 300) {
      if (r.body && r.body.ai_discovered && r.body.ai_discovered.status === 'rejected') {
        state.discovered_hold_until = now + day24
        return { state, outcome: 'held' }
      }
      state.discovered_sent = markDiscoveredSent(state.discovered_sent, rows, day)
      state.discovered_hold_until = null
      return { state, outcome: 'ok' }
    }
    if (r.status >= 400 && r.status < 500) {
      state.discovered_hold_until = now + day24
      return { state, outcome: 'held' }
    }
    return { state, outcome: 'retry' }
  }

  const STOP_ACK_RETRY_CAP_MS = 6 * 60 * 60 * 1000

  /*
   * Stop acknowledgement (ESP-5): once per policy version, the browser tells Coriqo which version it now works under,
   * as its own signed upload to the events route: `stop_ack: {policy_version, applied_at}`, never text. A version
   * is queued (`stop_ack_pending`, frozen with its batch_id and the time the version was first seen, so a resend is
   * the same batch) when the policy answer names one this browser has not acknowledged; `stop_acked_version` is kept
   * in the saved state, so a restart or a later round never sends it twice. Outcomes touch only their own fields:
   *   2xx            acknowledged: `stop_acked_version` moves, whatever Coriqo says about the version
   *   422            Coriqo refused the shape; the same bytes get the same answer, so it is dropped, never resent
   *   409            level_mismatch: Coriqo names the level it assigned; the same acknowledgement is sent once more at
   *                  it. `seal` means sharing is off: kept, tried again in 6 hours
   *   anything else  (offline, 5xx, 429, 408, 401/403, other 4xx) kept and resent with the same batch_id, no sooner
   *                  than Retry-After (at most 6 hours) and never faster than the round's own hourly tick
   * The standalone extension cannot block a site, so this confirms nothing about enforcement; Coriqo shows it
   * observe-only. Nothing is sent while stopped, paused (no monitoring seat) or before the first policy answer.
   */
  async function stopAckOnce({ fetchImpl, sign, subtle, device, state: was, now }) {
    const state = { ...(was || {}) }
    if (state.stopped || state.paused || !state.policy_at) return { state, outcome: 'nothing' }
    const v = state.policy_version
    if (!Number.isSafeInteger(v) || v < 1) return { state, outcome: 'nothing' }
    // A version read under another enrolment (another workspace) is not this one's to acknowledge.
    if (!bindPolicy(state, device)) return { state, outcome: 'nothing' }
    // What was acknowledged under another enrolment says nothing about this one.
    const mine = state.stop_ack_device_id === device.device_id
    state.stop_ack_device_id = device.device_id
    const acked = mine && Number.isSafeInteger(state.stop_acked_version) ? state.stop_acked_version : 0
    let pending = mine ? state.stop_ack_pending : null
    if (pending && pending.version !== v) pending = null // a newer version replaces a waiting older one
    if (!pending) {
      if (v <= acked) { state.stop_ack_pending = null; return { state, outcome: 'nothing' } }
      const applied = typeof state.policy_version_at === 'string' ? state.policy_version_at : isoNow(now)
      const basis = `${device.device_id}|stop_ack|${v}|${applied}`
      pending = { version: v, applied_at: applied, batch_id: toHex(await subtle.digest('SHA-256', new TextEncoder().encode(basis))).slice(0, 32) }
    }
    state.stop_ack_pending = pending
    if (Number.isFinite(state.stop_ack_retry_at) && state.stop_ack_retry_at > now) return { state, outcome: 'later' }
    const send = (level) => postSigned({ fetchImpl, base: device.base, path: EVENTS_PATH, deviceId: device.device_id, sign,
      body: { device_id: device.device_id, sent_at: isoNow(now), level, batch_id: pending.batch_id, daily: [],
        stop_ack: { policy_version: pending.version, applied_at: pending.applied_at } } })
    let r = await send(state.stop_ack_level === 'events' ? 'events' : 'daily')
    if (r.status === 409 && r.body && r.body.error === 'level_mismatch') {
      if (r.body.assigned === 'daily' || r.body.assigned === 'events') {
        state.stop_ack_level = r.body.assigned
        r = await send(r.body.assigned)
      } else {
        state.stop_ack_retry_at = now + STOP_ACK_RETRY_CAP_MS // sharing is off for now
        return { state, outcome: 'retry' }
      }
    }
    if (r.status >= 200 && r.status < 300) {
      state.stop_acked_version = Math.max(acked, pending.version)
      state.stop_ack_pending = null
      state.stop_ack_retry_at = null
      state.stop_ack_outcome = r.body && r.body.stop_ack && typeof r.body.stop_ack.status === 'string' ? r.body.stop_ack.status : 'accepted'
      return { state, outcome: 'ok' }
    }
    if (r.status === 422) {
      state.stop_acked_version = Math.max(acked, pending.version)
      state.stop_ack_pending = null
      state.stop_ack_retry_at = null
      state.stop_ack_outcome = 'refused'
      return { state, outcome: 'refused' }
    }
    if (r.retryAfterMs) state.stop_ack_retry_at = now + Math.min(r.retryAfterMs, STOP_ACK_RETRY_CAP_MS)
    return { state, outcome: 'retry' }
  }

  /* Redeem the one-time token for this browser's key on Coriqo's unchanged POST /v1/enroll. */
  async function redeem({ fetchImpl, base, token, publicKeyHex }) {
    if (typeof token !== 'string' || !token || token.length > 512) throw new Error('bad_token')
    if (!HEX_KEY.test(String(publicKeyHex))) throw new Error('bad_key')
    const res = await fetchImpl(`${base}/v1/enroll`, {
      method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ public_key: publicKeyHex, token }),
    })
    if (!res.ok) throw new Error(`http:${res.status}`)
    let b = null
    try { b = await res.json() } catch { /* below */ }
    const id = b?.device_id
    if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) throw new Error('bad_enroll_reply')
    return { device_id: id, tenant_slug: typeof b.tenant_slug === 'string' ? b.tenant_slug : null }
  }

  const api = { redeem, TIER_TO_CONTRACT, canonicalJson, proofMessage, releaseMessage, tierMap, sharePolicy, totalsOf, deltaRows, applySent,
    snapshot, batchId, batchBody, policyBody, classify, toHex, isoNow, postSigned, uploadOnce, stopAckOnce, receiptBatch, anchorBatch, accountRows,
    discoveredBatch, markDiscoveredSent, discoveredBody, discoveredOnce, POLICY_PATH, EVENTS_PATH, STOPS, RECHECK_MS, RECHECK_MIN_MS }
  root.BrowserSync = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
