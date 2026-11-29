// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it } from 'vitest'
import { ModelChip } from './shared'
import { Row } from './Trust'
import { Sheet } from './Sheet'
import { row } from './feedFixtures'

afterEach(cleanup)
const m = (provider: string | null, model_id: string | null, identification: string) => ({ model: { provider, model_id, identification } })

describe('ModelChip', () => {
  it.each([
    ['Claude Sonnet', m('anthropic', 'claude-sonnet-4-5', 'observed')],
    ['gpt-4.1', m('openai', 'gpt-4.1', 'observed')],
    ['Provider only: OpenAI', m('openai', null, 'inferred')],
    ['Not identified', m(null, null, 'unknown')],
  ])('shows %s', (label, extra) => {
    render(<ModelChip item={row(1, extra) as never} />)
    expect(screen.getByTestId('model').textContent).toBe(label)
  })

  it('explains Not identified in a tooltip, and only then', () => {
    render(<ModelChip item={row(1, m(null, null, 'unknown')) as never} />)
    expect(screen.getByTestId('model').title).toMatch(/did not show the model/)
    cleanup()
    render(<ModelChip item={row(1, m('openai', 'gpt-4.1', 'observed')) as never} />)
    expect(screen.getByTestId('model').title).toBe('')
  })

  it('shows nothing for tool rows', () => {
    const { container } = render(<ModelChip item={row(1, { source: 'mcp', tool: 'x' }) as never} />)
    expect(container.textContent).toBe('')
  })
})

describe('where the chip appears', () => {
  it('is on a Trust row for a chat message but not a tool row', () => {
    render(<Row item={row(1, m('anthropic', 'claude-sonnet-4-5', 'observed')) as never} onOpen={() => {}} />)
    expect(screen.getByTestId('model').textContent).toBe('Claude Sonnet')
    cleanup()
    render(<Row item={row(2, { source: 'mcp', tool_stages: { requested: true, executed: false, result: false } }) as never} onOpen={() => {}} />)
    expect(screen.queryByTestId('model')).toBeNull()
  })

  it('is in the detail sheet with the honest explanation', () => {
    render(<QueryClientProvider client={new QueryClient()}><Sheet item={row(1, m(null, null, 'unknown')) as never} onClose={() => {}} /></QueryClientProvider>)
    expect(screen.getAllByTestId('model')[0]?.textContent).toBe('Not identified')
    expect(screen.getByText(/not the same as no model being used/)).toBeTruthy()
  })
})
