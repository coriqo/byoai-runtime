/**
 * Applications: the AI apps this Mac's Shield has seen, each with the evidence
 * level its rows carry and the collector that saw it. Names are matched to the
 * app catalog; hosts and names it does not list sit in "Unknown / unclassified".
 * An app seen at several levels shows the weakest, with the rest listed.
 */
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { fetchSeenApps } from '@/api/shield'
import type { ShieldApp } from '@/api/shield'
import { Banner, OutcomeTag, SectionHead, humanize, plural, reasonLabel } from './shared'
import type { SeenAppsQuery } from '@/api/shield'

export const EVIDENCE_LABEL: Record<string, string> = {
  observed: 'Observed',
  observed_requested: 'Observed, requested',
  inferred: 'Inferred',
  verified: 'Verified',
  unobservable_payload: 'Seen, content not readable',
  unattested: 'Not attested',
}
export const COLLECTOR_LABEL: Record<string, string> = {
  browser_extension: 'Browser extension',
  desktop_proxy: 'Desktop proxy',
  mcp_interposer: 'MCP interposer',
  recorder: 'Recorder',
  governed_tool: 'Governed tool',
  scanner: 'Scanner',
  network_watch: 'Network connections',
}
const evidenceLabel = (e: string) => EVIDENCE_LABEL[e] ?? humanize(e)

const APPROVAL_LABEL: Record<string, string> = {
  approved: 'Approved', unapproved: 'Unapproved', unreviewed: 'Unreviewed',
}
const day = (d: string | null | undefined) => (d ? d.slice(0, 10) : '—')

function Row({ app, installed }: { app: ShieldApp; installed?: boolean }) {
  const mixed = app.evidence_levels.length > 1
  const gaps = [...(app.coverage?.gaps ?? []), ...(app.policy?.reasons ?? []).map(reasonLabel)]
  return (
    <tr>
      <td>
        <b>{app.vendor ?? app.name}</b>
        {app.vendor && <><br /><span className="mono">{app.name}</span></>}
        {app.programs && app.programs.length > 0 && (
          <><br /><span className="verdict-facts">Connected from {app.programs.join(', ')}</span></>
        )}
        {installed && <><br /><span className="verdict-facts">{app.status ?? 'Found installed, not seen in traffic'}</span></>}
      </td>
      <td>{app.category ? humanize(app.category) : '—'}</td>
      <td>
        <span className={`tag ${app.approval === 'approved' ? 'ok' : app.approval === 'unapproved' ? 'bad' : 'warn'}`}>
          {APPROVAL_LABEL[app.approval ?? 'unreviewed']}
        </span>
      </td>
      <td>
        {installed ? '—' : (
          <>
            <span className={`tag ${app.evidence === 'observed' || app.evidence === 'verified' ? 'info' : 'warn'}`}>
              {evidenceLabel(app.evidence)}
            </span>
            {mixed && (
              <><br /><span className="verdict-facts">Weakest of {app.evidence_levels.map(evidenceLabel).join(', ')}</span></>
            )}
          </>
        )}
      </td>
      <td>
        {[...app.collectors.map(c => COLLECTOR_LABEL[c] ?? humanize(c)),
          ...(installed && !app.collectors.includes('scanner') ? ['Found by scanner'] : [])].join(', ') || '—'}
      </td>
      <td>{installed ? '—' : app.collectors.every(c => c === 'network_watch')
        ? 'Connected, not counted' : plural(app.messages ?? app.events, 'message', 'messages')}</td>
      <td>{installed ? day(app.found_at) : day(app.first_seen)}</td>
      <td>{installed ? '—' : day(app.last_seen)}</td>
      <td>
        {app.policy ? <OutcomeTag item={{ outcome: app.policy.outcome, outcome_reasons: app.policy.reasons }} /> : '—'}
        {app.policy && app.policy.outcome !== 'no_violation_observed' && gaps.length > 0 && (
          <><br /><span className="verdict-facts">{gaps.join('; ')}</span></>
        )}
      </td>
    </tr>
  )
}

function Table({ apps, label, installed }: { apps: ShieldApp[]; label: string; installed?: boolean }) {
  return (
    <div className="table-scroll">
      <table className="shield-table" aria-label={label}>
        <thead>
          <tr>
            <th>App</th><th>Kind</th><th>Approval</th><th>Evidence</th><th>Seen by</th>
            <th>Activity</th><th>{installed ? 'Found' : 'First seen'}</th><th>Last seen</th><th>Policy</th>
          </tr>
        </thead>
        <tbody>{apps.map(a => <Row key={a.key} app={a} installed={installed} />)}</tbody>
      </table>
    </div>
  )
}

const PERIODS: readonly (readonly [string, string, number | null])[] = [
  ['all', 'All time', null], ['7', 'Last 7 days', 7], ['30', 'Last 30 days', 30],
]
const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toLocaleDateString('en-CA')

export function Applications() {
  const [app, setApp] = useState('')
  const [vendor, setVendor] = useState('')
  const [approval, setApproval] = useState('')
  const [period, setPeriod] = useState('all')
  const days = PERIODS.find(p => p[0] === period)?.[2] ?? null
  const query: SeenAppsQuery = { app, vendor, approval, since: days ? daysAgo(days) : '' }
  const q = useQuery({
    queryKey: ['shield-apps', query], queryFn: () => fetchSeenApps(query),
    refetchInterval: 15_000, placeholderData: prev => prev,
  })
  const d = q.data
  const filtered = Boolean(app || vendor || approval || days)
  const installedOnly = d?.installed_only ?? []
  const empty = d && d.apps.length === 0 && d.unclassified.length === 0 && installedOnly.length === 0
  return (
    <div className="shield-main">
      <SectionHead id="apps-h" title="AI apps on this Mac" accent
        help="Apps Shield has seen here, from its own record. Evidence is what the collector could show: an app seen at more than one level shows the weakest." />
      <p className="ledger-note">
        This is this computer only. Employee, department and device filters need the whole
        organisation's record, which lives in Coriqo. Approval comes from a local list
        (<span className="mono">app_approval.json</span>); until you set one, every app is Unreviewed.
        "Insufficient evidence" means Shield could not look, not that nothing happened.
      </p>
      <div className="filterbar">
        <label className="fkey">App <input type="search" aria-label="Filter by app" value={app} onChange={e => setApp(e.target.value)} /></label>
        <label className="fkey">Vendor <input type="search" aria-label="Filter by vendor" value={vendor} onChange={e => setVendor(e.target.value)} /></label>
        <label className="fkey">Approval{' '}
          <select aria-label="Filter by approval" value={approval} onChange={e => setApproval(e.target.value)}>
            <option value="">Any</option>
            {Object.entries(APPROVAL_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </label>
        <div className="group" role="group" aria-label="Time period">
          {PERIODS.map(([key, label]) => (
            <button key={key} className={`filter ${period === key ? 'on' : ''}`} aria-pressed={period === key}
              onClick={() => setPeriod(key)}>{label}</button>
          ))}
        </div>
      </div>
      {q.isError && (
        <p className="empty-row" role="alert">
          <b>Can't read the app list from Shield on this Mac.</b>
          <button className="btn sm" onClick={() => void q.refetch()}>Try again</button>
        </p>
      )}
      {q.isPending && <p className="empty-row" role="status">Loading apps…</p>}
      {d?.catalog_error && (
        <Banner tone="warn" role="status">
          The app catalog could not be read, so every app below is unclassified.
        </Banner>
      )}
      {d?.approval_error && (
        <Banner tone="warn" role="status">
          The approval list could not be read ({d.approval_error}), so every app is Unreviewed.
        </Banner>
      )}
      {empty && (
        <p className="empty-row">
          {filtered ? 'No apps match these filters.' : 'No AI apps seen yet. They appear here once a collector sees one.'}
        </p>
      )}
      {d && d.apps.length > 0 && <Table apps={d.apps} label="Recognised apps" />}
      {d && d.unclassified.length > 0 && (
        <section aria-labelledby="unk-h">
          <SectionHead id="unk-h" title="Unknown / unclassified"
            help="Seen by a collector but not in the app catalog. Not a judgement on the app." />
          <Table apps={d.unclassified} label="Unclassified apps" />
        </section>
      )}
      {installedOnly.length > 0 && (
        <section aria-labelledby="inst-h">
          <SectionHead id="inst-h" title="Found installed, not seen in traffic"
            help="Found on this computer by byoai-shield discover. Installed is not the same as used: no traffic from these was observed." />
          <Table apps={installedOnly} label="Installed apps not seen in traffic" installed />
        </section>
      )}
    </div>
  )
}
