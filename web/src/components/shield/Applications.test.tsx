// @vitest-environment jsdom
import { cleanup, render, screen, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Applications } from './Applications'

const app = (o: object) => ({
  key: 'k', name: 'claude-web', catalog_id: 'app.anthropic.claude-web', vendor: 'Anthropic', category: 'chatbot',
  nature: 'ai-native', tier: 'listed', verified: true, evidence: 'observed', evidence_levels: ['observed'],
  collectors: ['browser_extension'], events: 3, first_seen: null, last_seen: '2026-11-28 10:00:00', ...o,
})
let reply: unknown
vi.mock('@/api/shield', async orig => ({ ...(await orig<object>()), fetchSeenApps: async () => reply }))

function mount() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(<QueryClientProvider client={qc}><Applications /></QueryClientProvider>)
}
afterEach(cleanup)

describe('Applications', () => {
  it('lists recognised apps with evidence and collector', async () => {
    reply = { apps: [app({})], unclassified: [], catalog_error: null }
    mount()
    const t = await screen.findByRole('table', { name: 'Recognised apps' })
    expect(within(t).getByText('Anthropic')).toBeTruthy()
    expect(within(t).getByText('Observed')).toBeTruthy()
    expect(within(t).getByText('Browser extension')).toBeTruthy()
    expect(screen.queryByText('Unknown / unclassified')).toBeNull()
  })
  it('shows the weakest level as the headline and lists the rest', async () => {
    reply = {
      apps: [app({ evidence: 'observed_requested', evidence_levels: ['observed_requested', 'observed'] })],
      unclassified: [], catalog_error: null,
    }
    mount()
    await screen.findByText('Observed, requested')
    expect(screen.getByText(/Weakest of Observed, requested, Observed/)).toBeTruthy()
  })
  it('puts apps outside the catalog in the unclassified bucket', async () => {
    reply = {
      apps: [],
      unclassified: [app({ key: 'u', name: 'mystery', catalog_id: null, vendor: null, category: null, evidence: 'inferred', evidence_levels: ['inferred'], collectors: ['desktop_proxy'] })],
      catalog_error: null,
    }
    mount()
    const t = await screen.findByRole('table', { name: 'Unclassified apps' })
    expect(within(t).getByText('Inferred')).toBeTruthy()
    expect(within(t).getByText('Desktop proxy')).toBeTruthy()
    expect(screen.getByText('Unknown / unclassified')).toBeTruthy()
  })
  it('says so when nothing was seen, and never says compliant', async () => {
    reply = { apps: [], unclassified: [], catalog_error: null }
    mount()
    await screen.findByText(/No AI apps seen yet/)
    expect(document.body.textContent?.toLowerCase()).not.toContain('compliant')
  })
})
