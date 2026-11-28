/**
 * Applications: the AI apps this Mac's Shield has seen, each with the evidence
 * level its rows carry and the collector that saw it. Names are matched to the
 * app catalog; hosts and names it does not list sit in "Unknown / unclassified".
 * An app seen at several levels shows the weakest, with the rest listed.
 */
import { useQuery } from '@tanstack/react-query'
import { fetchSeenApps } from '@/api/shield'
import type { ShieldApp } from '@/api/shield'
import { Banner, SectionHead, humanize, plural } from './shared'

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
}
const evidenceLabel = (e: string) => EVIDENCE_LABEL[e] ?? humanize(e)

function Row({ app }: { app: ShieldApp }) {
  const mixed = app.evidence_levels.length > 1
  return (
    <tr>
      <td>
        <b>{app.vendor ?? app.name}</b>
        {app.vendor && <><br /><span className="mono">{app.name}</span></>}
      </td>
      <td>{app.category ? humanize(app.category) : '—'}</td>
      <td>
        <span className={`tag ${app.evidence === 'observed' || app.evidence === 'verified' ? 'info' : 'warn'}`}>
          {evidenceLabel(app.evidence)}
        </span>
        {mixed && (
          <><br /><span className="verdict-facts">Weakest of {app.evidence_levels.map(evidenceLabel).join(', ')}</span></>
        )}
      </td>
      <td>{app.collectors.map(c => COLLECTOR_LABEL[c] ?? humanize(c)).join(', ') || '—'}</td>
      <td>{plural(app.events, 'event', 'events')}</td>
      <td>{app.last_seen ?? '—'}</td>
    </tr>
  )
}

function Table({ apps, label }: { apps: ShieldApp[]; label: string }) {
  return (
    <div className="table-scroll">
      <table className="shield-table" aria-label={label}>
        <thead>
          <tr><th>App</th><th>Kind</th><th>Evidence</th><th>Seen by</th><th>Activity</th><th>Last seen</th></tr>
        </thead>
        <tbody>{apps.map(a => <Row key={a.key} app={a} />)}</tbody>
      </table>
    </div>
  )
}

export function Applications() {
  const q = useQuery({ queryKey: ['shield-apps'], queryFn: fetchSeenApps, refetchInterval: 15_000 })
  const d = q.data
  return (
    <div className="shield-main">
      <SectionHead id="apps-h" title="AI apps on this Mac" accent
        help="Apps Shield has seen here, from its own record. Evidence is what the collector could show: an app seen at more than one level shows the weakest." />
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
      {d && d.apps.length === 0 && d.unclassified.length === 0 && (
        <p className="empty-row">No AI apps seen yet. They appear here once a collector sees one.</p>
      )}
      {d && d.apps.length > 0 && <Table apps={d.apps} label="Recognised apps" />}
      {d && d.unclassified.length > 0 && (
        <section aria-labelledby="unk-h">
          <SectionHead id="unk-h" title="Unknown / unclassified"
            help="Seen by a collector but not in the app catalog. Not a judgement on the app." />
          <Table apps={d.unclassified} label="Unclassified apps" />
        </section>
      )}
    </div>
  )
}
