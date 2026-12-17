/**
 * Sync: when this computer last sent its record to Coriqo, what each job is
 * doing, and which programs are connected to AI services right now.
 */
import { queryOptions, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { fetchCoriqo, fetchNetwork, publishSeal } from '@/api/shield'
import type { ShieldCoriqo, ShieldNetwork } from '@/api/shield'
import { Banner, SectionHead, plural } from './shared'

/** Shared with Settings, so both screens always show the same answer. */
export const CORIQO_QUERY = queryOptions({
  queryKey: ['shield-coriqo'], queryFn: fetchCoriqo,
  // Every 5 s while something is waiting to send, so sends show as they happen; 30 s otherwise.
  refetchInterval: q => (q.state.data?.has_new || (q.state.data?.sync?.pending ?? 0) > 0 ? 5_000 : 30_000),
})

function ago(epochSeconds: number) {
  const mins = Math.max(0, Math.round((Date.now() / 1000 - epochSeconds) / 60))
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins} min ago`
  const h = Math.round(mins / 60)
  return h < 48 ? `${h} h ago` : `${Math.round(h / 24)} days ago`
}

function whenNext(epochSeconds: number) {
  const mins = Math.round((epochSeconds - Date.now() / 1000) / 60)
  if (mins <= 1) return 'within a minute'
  if (mins < 60) return `in about ${mins} min`
  return `in about ${Math.round(mins / 60)} h`
}

type JobState = { tag: 'ok' | 'warn' | 'bad' | 'info' | 'unknown'; word: string }

/** What each sync job is doing right now: its schedule, its state, the last
 * send and the next one. Read every few seconds, so it moves as sends happen. */
export function SyncJobs({ ci }: { ci: ShieldCoriqo }) {
  const sealState: JobState = ci.needs_attention ? { tag: 'bad', word: 'Needs attention' }
    : ci.last_error ? { tag: 'warn', word: 'Retrying' }
      : ci.has_new ? { tag: 'info', word: 'Waiting to send' }
        : { tag: 'ok', word: 'Up to date' }
  const sync = ci.sync
  // Off only when Shield says so; an older Shield or an unreadable policy is unknown.
  const level = sync?.level ?? 'unknown'
  const actState: JobState = level === 'seal' ? { tag: 'unknown', word: 'Off' }
    : sync?.last_error || (sync?.failures ?? 0) > 0 ? { tag: 'warn', word: 'Retrying' }
      : (sync?.pending ?? 0) > 0 ? { tag: 'info', word: `${plural(sync!.pending, 'event')} waiting` }
        : { tag: 'ok', word: 'Up to date' }
  const jobs = [
    {
      name: 'Seal', state: sealState,
      schedule: `Scheduled, at most every ${ci.every_hours} hours`,
      what: 'Root, entry count and signature. No activity.',
      last: ci.last_sent_at ? `${ago(ci.last_sent_at)}, ${plural(ci.last_height, 'entry', 'entries')}` : 'Not yet',
      next: !ci.has_new ? 'When there is something new' : ci.next_attempt_at ? whenNext(ci.next_attempt_at) : 'Within a minute',
    },
    {
      name: 'Activity', state: actState,
      schedule: level === 'events' ? 'Live, about every minute' : level === 'daily' ? 'Daily totals, sent hourly'
        : level === 'seal' ? 'Not shared' : 'Unknown',
      what: level === 'events' ? "Each message's app, time, length and verdict. Never the words."
        : level === 'daily' ? 'Messages per app per day, and how many were caught.'
          : level === 'seal' ? 'Your policy shares no activity, only the seal.'
            : "Shield didn't say what it shares. Update Shield, or check its policy.",
      last: level === 'seal' ? '—' : sync?.last_sent_at ? ago(sync.last_sent_at) : 'Not yet',
      next: level === 'seal' ? '—' : sync?.next_attempt_at ? whenNext(sync.next_attempt_at) : 'When there is something new',
    },
  ]
  return (
    <div className="sync-jobs" aria-live="polite">
      <p className="muted setting-help">
        Connected to {ci.tenant ?? 'your tenant'} · <span className="mono">{ci.base_url}</span>
      </p>
      <div className="sync-scroll"><table className="shield-table sync-table">
        <thead>
          <tr><th scope="col">Job</th><th scope="col">State</th><th scope="col">Schedule</th><th scope="col">Last sent</th><th scope="col">Next</th></tr>
        </thead>
        <tbody>
          {jobs.map(j => (
            <tr key={j.name}>
              <th scope="row">{j.name}<span className="muted sync-what">{j.what}</span></th>
              <td><span className={`tag ${j.state.tag}`}>{j.state.word}</span></td>
              <td>{j.schedule}</td>
              <td>{j.last}</td>
              <td>{j.next}</td>
            </tr>
          ))}
        </tbody>
      </table></div>
      {sync?.last_error && (
        <Banner tone="warn" role="status"><span>Activity: {sync.last_error}</span></Banner>
      )}
    </div>
  )
}

const when = (epochSeconds: number) => new Date(epochSeconds * 1000).toLocaleString()

function LastSync({ ci }: { ci: ShieldCoriqo }) {
  const qc = useQueryClient()
  const send = useMutation({
    mutationFn: publishSeal,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['shield-coriqo'] }),
  })
  const last = Math.max(ci.last_sent_at ?? 0, ci.sync?.last_sent_at ?? 0)
  return (
    <>
      <p>
        <b>{last ? `Last synced ${ago(last)}` : 'Not synced yet'}</b>
        {last > 0 && <span className="muted"> · {when(last)}</span>}
      </p>
      <SyncJobs ci={ci} />
      {ci.last_error && (
        <Banner tone={ci.needs_attention ? 'bad' : 'warn'} role={ci.needs_attention ? 'alert' : 'status'}>
          <span>{ci.last_error}</span>
        </Banner>
      )}
      <div className="coriqo-row">
        <button className="btn" disabled={send.isPending || !ci.has_new} onClick={() => send.mutate()}>
          {send.isPending ? 'Sending…' : 'Sync now'}
        </button>
        {!ci.has_new && <span className="muted setting-help">Everything sealed so far has been sent.</span>}
      </div>
      {send.isError && <p className="setting-help" role="alert">Not sent: {send.error.message}</p>}
      {ci.sync?.level === 'seal' && (
        <p className="muted setting-help">
          Coriqo receives only the seal from this computer, so the apps and messages here do not
          appear there. A Coriqo admin can turn activity sharing on in the policy.
        </p>
      )}
    </>
  )
}

const STATE_WORDS: Record<ShieldNetwork['state'], string> = {
  starting: 'Starting. The first look takes a few seconds.',
  watching: 'No program is connected to an AI service right now.',
  off: 'Off. Your policy turns discovery off.',
  unsupported: 'Shield can\'t read network connections on this computer.',
  error: 'The last look failed. Shield will try again.',
}
const MATCH_LABEL = {
  program: ['info', 'Known AI program'],
  address: ['info', 'AI service address'],
  shared_address: ['warn', 'Possible: shared address'],
} as const

function NetworkNow() {
  const q = useQuery({ queryKey: ['shield-network'], queryFn: fetchNetwork, refetchInterval: 10_000 })
  const n = q.data
  return (
    <section className="settings-block" aria-labelledby="net-h">
      <SectionHead id="net-h" title="Connected to AI now"
        help="Programs with a connection open to an AI service. No proxy is used and nothing is decrypted, so Shield knows who is connected, not what was sent." />
      {q.isPending && <p className="muted setting-help" role="status">Looking…</p>}
      {q.isError && <p className="setting-help" role="alert">Can't read network activity: {q.error.message}</p>}
      {n && (n.current.length === 0
        ? <p className="muted setting-help">{STATE_WORDS[n.state]}</p>
        : (
          <div className="sync-scroll"><table className="shield-table" aria-label="Programs connected to AI services">
            <thead><tr><th scope="col">Program</th><th scope="col">Service</th><th scope="col">How it was matched</th><th scope="col">Last seen</th></tr></thead>
            <tbody>
              {n.current.map(c => (
                <tr key={`${c.program} ${c.host} ${c.match}`}>
                  <th scope="row">{c.label}</th>
                  <td className="mono">{c.host}</td>
                  <td><span className={`tag ${MATCH_LABEL[c.match][0]}`}>{MATCH_LABEL[c.match][1]}</span></td>
                  <td>{ago(c.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        ))}
      <p className="muted setting-help">
        {n?.checked_at ? `Checked ${ago(n.checked_at)}, every ${n.every_s} seconds. ` : ''}
        Web browsers are covered by the Shield extension and are not listed here.
      </p>
    </section>
  )
}

export function Sync() {
  const info = useQuery(CORIQO_QUERY)
  const ci = info.data
  return (
    <div className="shield-main">
      <section className="settings-block" aria-labelledby="sync-h">
        <SectionHead id="sync-h" title="Sync to Coriqo" accent
          help="When this computer last sent its record, and when it sends next." />
        {info.isPending && <p className="muted setting-help" role="status">Checking the connection…</p>}
        {info.isError && <p className="setting-help" role="alert">Can't reach Shield: {info.error.message}</p>}
        {ci?.connected && <LastSync ci={ci} />}
        {ci && !ci.connected && (
          <>
            <p className="muted setting-help">This computer is not connected to Coriqo, so nothing is sent.</p>
            <div className="coriqo-row">
              <button className="btn primary" onClick={() => window.open('/coriqo/connect', '_blank', 'noopener')}>
                Connect to Coriqo
              </button>
            </div>
          </>
        )}
      </section>
      <NetworkNow />
    </div>
  )
}
