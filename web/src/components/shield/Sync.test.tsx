// @vitest-environment jsdom
import { cleanup, render, screen, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Sync } from './Sync'

const now = Date.now() / 1000
const base = {
  connected: true, base_url: 'https://app.coriqo.io', tenant: 'acme', last_sent_at: now - 600, last_height: 137,
  has_new: false, next_attempt_at: null, every_hours: 6, last_error: null, needs_attention: false,
  sync: { level: 'seal', every_s: null, pending: 0, last_sent_at: null, next_attempt_at: null, failures: 0, last_error: null },
}
let coriqo: unknown
let network: unknown
vi.mock('@/api/shield', async orig => ({
  ...(await orig<object>()), fetchCoriqo: async () => coriqo, fetchNetwork: async () => network,
}))
const quiet = { state: 'watching', checked_at: now, every_s: 20, current: [] }

function mount() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(<QueryClientProvider client={qc}><Sync /></QueryClientProvider>)
}
afterEach(cleanup)

describe('Sync', () => {
  it('says when the computer last synced, and that only the seal is shared', async () => {
    coriqo = base; network = quiet
    mount()
    expect(await screen.findByText('Last synced 10 min ago')).toBeTruthy()
    expect(screen.getByText(/receives only the seal/)).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Sync now' })).toHaveProperty('disabled', true)
  })
  it('uses the newest of the two jobs', async () => {
    coriqo = { ...base, sync: { ...base.sync, level: 'events', last_sent_at: now - 120 } }; network = quiet
    mount()
    expect(await screen.findByText('Last synced 2 min ago')).toBeTruthy()
    expect(screen.queryByText(/receives only the seal/)).toBeNull()
  })
  it('offers to connect when not connected', async () => {
    coriqo = { ...base, connected: false, last_sent_at: null }; network = quiet
    mount()
    const open = vi.spyOn(window, 'open').mockReturnValue(null)
    ;(await screen.findByRole('button', { name: 'Connect to Coriqo' })).click()
    expect(open).toHaveBeenCalledWith('/coriqo/connect', '_blank', 'noopener')
    expect(screen.queryByText(/Last synced/)).toBeNull()
  })
  it('lists connected programs and marks a shared address as only possible', async () => {
    coriqo = base
    network = { ...quiet, current: [
      { program: 'claude_code', label: 'Claude Code', host: 'api.anthropic.com', match: 'program', last_seen: now },
      { program: 'python3', label: 'python3', host: 'api.openai.com', match: 'shared_address', last_seen: now },
    ] }
    mount()
    const t = await screen.findByRole('table', { name: 'Programs connected to AI services' })
    expect(within(t).getByText('Claude Code')).toBeTruthy()
    expect(within(t).getByText('Possible: shared address')).toBeTruthy()
  })
  it('does not call it quiet when Shield cannot look', async () => {
    coriqo = base; network = { ...quiet, state: 'unsupported', checked_at: null }
    mount()
    expect(await screen.findByText(/can't read network connections/)).toBeTruthy()
  })
})
