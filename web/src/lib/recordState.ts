/**
 * What the app says about the sealed record, from Shield's /verify. The same
 * rules as the browser extension's popup-notices.js; both are tested against
 * __fixtures__/record-state.json so they cannot drift apart.
 *
 *   ok      Shield's own verdict is tamper_evident: "verified".
 *   notice  Only past incidents keep that verdict false and every check that
 *           can be made now passes. Never called verified: Shield can't tell
 *           a test that edited the log from tampering, so the incidents stay.
 *   bad     A check fails now, or the answer is missing or unclear.
 */
export interface Incident { at: string; what: string; detail?: string | null }
export interface VerifyLike {
  tamper_evident?: boolean | null
  entries?: number | null
  broken_at?: number | null
  reason?: string | null
  checkpoint?: { height?: number | null; sig_valid?: boolean | null } | null
  checkpoint_matches_entries?: boolean | null
  incidents?: Incident[] | null
}
export type RecordKind = 'ok' | 'notice' | 'bad'
export interface RecordState { kind: RecordKind; title: string; detail: string }

const INCIDENT_TEXT: Record<string, [string, string]> = {
  chain_unreadable: ['The record was reset', 'Shield could not read its record file and started a new one. The old file was kept.'],
  chain_broken: ['An entry did not check out', 'Shield set the damaged log aside and kept the entries that checked out.'],
  chain_changed: ['The record was changed', 'The record file was changed while Shield was running.'],
  checkpoint_mismatch: ['The record did not match its checkpoint', 'Entries were edited or removed while Shield was off.'],
  migrated: ['The record was upgraded', 'Shield moved the record to a newer format.'],
}

export function incidentText(i: Incident): [string, string] {
  return INCIDENT_TEXT[i.what] ?? ['Something happened to the record', i.detail || 'Open the Shield app for details.']
}

function currentFailure(v: VerifyLike): [string, string] | null {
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
  // No checkpoint yet is normal: Shield signs one every few entries.
  return null
}

function coverage(v: VerifyLike): string {
  const cp = v.checkpoint
  const n = v.entries
  if (!cp || !cp.height) return 'No checkpoint is signed yet; the next entry signs one.'
  if (typeof n === 'number' && cp.height < n) return `The signed checkpoint checks out and covers ${cp.height} of ${n} entries.`
  return 'The signed checkpoint checks out.'
}

export function recordState(input: VerifyLike | null | undefined): RecordState {
  const v = input ?? {}
  const incidents = Array.isArray(v.incidents) ? v.incidents : []
  const n = v.entries
  const count = typeof n === 'number' ? `${n} sealed ${n === 1 ? 'entry' : 'entries'}` : null
  const now = currentFailure(v)
  if (now) return { kind: 'bad', title: now[0], detail: now[1] }
  if (v.tamper_evident === true && !incidents.length) {
    return { kind: 'ok', title: 'Shield is on', detail: count ? `${count}, all verified.` : 'The record is intact.' }
  }
  // A malformed incident list is an unclear answer, not history.
  if (incidents.some(i => !i || typeof i !== 'object' || typeof i.at !== 'string' || typeof i.what !== 'string')) {
    return { kind: 'bad', title: 'The record could not be checked', detail: 'Shield sent a notice this version cannot read.' }
  }
  if (v.tamper_evident == null) {
    return { kind: 'bad', title: 'The record could not be checked', detail: 'Shield did not say whether the record is intact.' }
  }
  if (v.tamper_evident !== false || !incidents.length) {
    return { kind: 'bad', title: 'The record could not be verified', detail: v.reason ? `Shield says: ${v.reason}.` : 'Shield gave an unclear answer.' }
  }
  const last = incidents[incidents.length - 1] as Incident
  return {
    kind: 'notice', title: 'Shield is on. Check the record',
    detail: `${count ? `${count}. ` : ''}${coverage(v)} The record has ${incidents.length === 1 ? 'a notice' : `${incidents.length} notices`}, the latest from ${last.at}, so it is not shown as verified.`,
  }
}

/** Short badge text per state, for headers and tags. */
export const LABEL: Record<RecordKind, string> = {
  ok: 'Record verified',
  notice: 'Record has notices',
  bad: 'Record failed verification',
}

/** What the person is asked to do, per state. */
export const NEXT_STEP: Record<RecordKind, string | null> = {
  ok: null,
  notice: 'Was this you, for example testing or restoring a backup? Then there is nothing to do. If not, keep the set-aside files, use Export chain state and send both to your admin.',
  bad: "Don't delete or edit Shield's files. Use Export chain state and send it to your admin or whoever looks after this Mac.",
}
