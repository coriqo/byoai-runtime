import { describe, expect, it } from 'vitest'
import vectors from './__fixtures__/record-state.json'
import { incidentText, recordState } from './recordState'
import type { VerifyLike } from './recordState'

describe('recordState (shared cases with the extension popup)', () => {
  for (const c of vectors.cases) {
    it(c.name, () => expect(recordState(c.verify as VerifyLike).kind).toBe(c.kind))
  }
  it('amber never says verified, and says what the signature covers', () => {
    const r = recordState({ tamper_evident: false, checkpoint: { sig_valid: true, height: 3 }, checkpoint_matches_entries: true, entries: 50, incidents: [{ at: 't', what: 'chain_changed' }] })
    expect(r.detail).not.toContain('all verified')
    expect(r.detail).toContain('covers 3 of 50 entries')
  })
  it('tampering never reads as a reset; unknown kinds pass on the detail', () => {
    expect(incidentText({ at: 't', what: 'chain_changed' })[0]).toBe('The record was changed')
    expect(incidentText({ at: 't', what: 'new_kind', detail: 'said by Shield' })[1]).toBe('said by Shield')
  })
})
