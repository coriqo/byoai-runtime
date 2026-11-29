import { describe, expect, it } from 'vitest'
import { modelLabel } from './shared'

const m = (provider: string | null, model_id: string | null, identification: 'observed' | 'inferred' | 'unknown') =>
  ({ model: { provider, model_id, identification } })

describe('modelLabel', () => {
  it('names the Claude family when observed', () => {
    expect(modelLabel(m('anthropic', 'claude-sonnet-4-5', 'observed'))).toBe('Claude Sonnet')
    expect(modelLabel(m('anthropic', 'claude-3-5-haiku-20241022', 'observed'))).toBe('Claude Haiku')
  })
  it('shows other observed ids as sent', () => {
    expect(modelLabel(m('openai', 'gpt-4o', 'observed'))).toBe('gpt-4o')
  })
  it('says provider only when inferred', () => {
    expect(modelLabel(m('anthropic', null, 'inferred'))).toBe('Provider only: Anthropic')
  })
  it('never invents a name', () => {
    expect(modelLabel(m(null, null, 'unknown'))).toBe('Not identified')
    expect(modelLabel({ model: null })).toBe('Not identified')
    expect(modelLabel({})).toBe('Not identified')
  })
})
