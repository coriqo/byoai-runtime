// What the popup says about the sealed record, from Shield's /api/verify.
//
// Three states, never less strict than Shield's own verdict:
//   ok      tamper_evident is true: the green "On" pill, "all verified".
//   notice  tamper_evident is false only because of past incidents, and every
//           check that can be made now passes (signature valid, checkpoint
//           matches, no broken entry). This includes past tampering
//           evidence, by the owner's choice (2026-12-01): the dashboard stays, an amber pill says
//           "Check record", and the incidents sit behind the bell. It never
//           says "verified": Shield cannot tell a test that edited the log
//           from tampering, so the incidents stay on the record for good.
//   bad     a check fails now, or the answer is missing or unclear (no
//           verdict at all is red too): the red
//           card, with words for the actual cause.
// Loaded before popup.js; the tests load it on its own.
(function () {
  const INCIDENT_TEXT = {
    chain_unreadable: ['The record was reset', 'Shield could not read its record file and started a new one. The old file was kept.'],
    chain_broken: ['An entry did not check out', 'Shield set the damaged log aside and kept the entries that checked out.'],
    chain_changed: ['The record was changed', 'The record file was changed while Shield was running.'],
    checkpoint_mismatch: ['The record did not match its checkpoint', 'Entries were edited or removed while Shield was off.'],
    migrated: ['The record was upgraded', 'Shield moved the record to a newer format.'],
  }
  function incidentText(i) {
    return INCIDENT_TEXT[i && i.what] || ['Something happened to the record', (i && i.detail) || 'Open the Shield app for details.']
  }
  function latestIncident(incidents) {
    return Array.isArray(incidents) && incidents.length ? incidents[incidents.length - 1] : null
  }

  // A failure that is true now. Fails closed on anything missing or unclear.
  // Shield reports checkpoint_matches_entries as null when there is nothing to
  // compare (a height-0 checkpoint, or none yet), so null is only fine then.
  // No checkpoint yet is normal: Shield signs one every few entries.
  function currentFailure(v) {
    const why = v.reason ? ` Shield says: ${v.reason}.` : ''
    // Shield gives a reason only for a failure that is true now.
    if (v.broken_at == null && v.reason && v.tamper_evident !== true) return ['The record failed verification', `Shield says: ${v.reason}.`]
    if (v.broken_at != null) return ['The record failed verification', `Entry ${v.broken_at} no longer matches its seal.${why}`]
    const cp = v.checkpoint
    if (cp) {
      if (cp.sig_valid !== true) return ['The record failed verification', `The checkpoint's signature does not check out.${why}`]
      const empty = cp.height === 0 && v.checkpoint_matches_entries === null
      if (v.checkpoint_matches_entries !== true && !empty) {
        return ['The record failed verification', `An entry no longer matches the signed checkpoint.${why}`]
      }
    } else if (v.checkpoint_matches_entries === false) {
      return ['The record failed verification', `An entry no longer matches the signed checkpoint.${why}`]
    }
    return null
  }

  // What the signature covers, said plainly for the amber state.
  function coverage(v) {
    const cp = v.checkpoint
    const n = v.entries
    if (!cp || !cp.height) return 'No checkpoint is signed yet; the next entry signs one.'
    if (typeof n === 'number' && cp.height < n) return `The signed checkpoint checks out and covers ${cp.height} of ${n} entries.`
    return 'The signed checkpoint checks out.'
  }

  // -> { kind: 'ok' | 'notice' | 'bad', title, detail }
  function recordState(v) {
    v = v || {}
    const incidents = Array.isArray(v.incidents) ? v.incidents : []
    const n = v.entries
    const count = typeof n === 'number' ? `${n} sealed ${n === 1 ? 'entry' : 'entries'}` : null
    const now = currentFailure(v)
    if (now) return { kind: 'bad', title: now[0], detail: now[1] }
    if (v.tamper_evident === true && !incidents.length) {
      return { kind: 'ok', title: 'Shield is on', detail: count ? `${count}, all verified.` : 'The record is intact.' }
    }
    // A malformed incident list is an unclear answer, not history.
    if (incidents.some((i) => !i || typeof i !== 'object' || typeof i.at !== 'string' || typeof i.what !== 'string')) {
      return { kind: 'bad', title: 'The record could not be checked', detail: 'Shield sent a notice this version cannot read.' }
    }
    if (v.tamper_evident == null) {
      return { kind: 'bad', title: 'The record could not be checked', detail: 'Shield did not say whether the record is intact.' }
    }
    if (v.tamper_evident !== false || !incidents.length) {
      return { kind: 'bad', title: 'The record could not be verified', detail: v.reason ? `Shield says: ${v.reason}.` : 'Shield gave an unclear answer.' }
    }
    const last = latestIncident(incidents)
    return {
      kind: 'notice', title: 'Shield is on. Check the record',
      detail: `${count ? `${count}. ` : ''}${coverage(v)} The record has ${incidents.length === 1 ? 'a notice' : `${incidents.length} notices`}, the latest from ${last.at}, so it is not shown as verified.`,
    }
  }

  // The bell: newest incident, red dot until dismissed. Dismissing only clears
  // the dot; the record's state above does not change.
  const NOTICE_KEY = 'notice_dismissed_key'
  function showNotices(el, storage, incidents) {
    const btn = el('notice-btn')
    const latest = latestIncident(incidents)
    btn.hidden = !latest
    el('notice').hidden = true
    btn.setAttribute('aria-expanded', 'false')
    if (!latest) return
    const [title, text] = incidentText(latest)
    const earlier = incidents.length - 1
    el('notice-title').textContent = title
    el('notice-ask').textContent = NEXT_STEP.notice
    el('notice-text').textContent = `${latest.at}: ${text}` +
      (earlier ? ` ${earlier} earlier ${earlier === 1 ? 'notice' : 'notices'} in the Shield app.` : '')
    const key = `${latest.at}|${latest.what}|${incidents.length}`
    const setUnread = (unread) => {
      el('notice-dot').hidden = !unread
      el('notice-dismiss').hidden = !unread
      el('notice-label').textContent = unread ? 'New notice about your record' : 'Notices about your record'
    }
    setUnread(true)
    storage.get(NOTICE_KEY).then((got) => setUnread(got[NOTICE_KEY] !== key)).catch(() => {})
    btn.onclick = () => {
      const open = el('notice').hidden
      el('notice').hidden = !open
      btn.setAttribute('aria-expanded', String(open))
    }
    el('notice-dismiss').onclick = () => {
      storage.set({ [NOTICE_KEY]: key }).catch(() => {})
      setUnread(false)
      el('notice').hidden = true
      btn.setAttribute('aria-expanded', 'false')
    }
  }

  // What the person is asked to do, per state, in the popup.
  const NEXT_STEP = {
    ok: null,
    notice: 'Was this you, for example testing or restoring a backup? Then dismiss it. If not, open the record and tell your admin.',
    bad: "Don't delete or edit Shield's files. Open the record and tell your admin.",
  }

  globalThis.ShieldNotices = { recordState, showNotices, incidentText, NEXT_STEP }
})()
