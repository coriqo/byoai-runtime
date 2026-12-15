import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { actionLabel, esc, flagLabels, receiptFileName, renderReceiptHtml } from './receiptHtml'
import { ReceiptButton } from './shared'

const SEAL = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90'
const HMAC = 'deadbeefcafe0123456789secrethmac'

function receipt(payload: Record<string, unknown> = {}) {
  return {
    kind: 'byoai.receipt.v2' as const, seal: SEAL, height: 115,
    payload: {
      chars: 2155, date: '2026-12-12', ts: '11:32:09', flags: ['pii:emails', 'secret:api_keys'],
      identity: {}, interaction: '7882c56e77', surface: 'Claude · browser', status: 'answered',
      verdict: 'redacted(1)', text_hmac: HMAC, usage: {},
      model: { identification: 'inferred', provider: 'anthropic', model_id: null },
      ...payload,
    },
    merkle: { proof: { leaf_index: 114, leaf_hash: 'ab', steps: [], root_hex: 'cd' }, checkpoint: null },
    self_check: { entry_hash_ok: true, chain_intact: true, chain_height: 125, verified_at: '2026-12-14T23:59:50Z' },
  }
}

describe('readable receipt', () => {
  it('says what happened in the app\'s words', () => {
    const html = renderReceiptHtml(receipt())
    expect(html).toContain('Personal details replaced before sending (1).')
    expect(html).toContain('email address')
    expect(html).toContain('API key')
    expect(html).toContain('Provider only: Anthropic')
    expect(html).toContain('2026-12-12 at 11:32:09')
    expect(html).toContain('Verified.')
    expect(html).toContain('115 of 125')
    expect(html).toContain(SEAL)
    expect(html).toContain('The message text is not kept.')
    expect(html).toMatch(/--paper:/)
  })

  it('names each outcome', () => {
    expect(actionLabel({ status: 'blocked', verdict: 'blocked' })).toMatch(/^Blocked/)
    expect(actionLabel({ verdict: 'allowed' })).toBe('Sent unchanged.')
    expect(actionLabel({ verdict: 'observe' })).toBe('Sent unchanged.')
    expect(flagLabels(['pii:emails', 'pii:emails', { rule: 'cards' }])).toEqual(['email address', 'card number'])
  })

  it('says so when the record does not verify', () => {
    const r = receipt()
    r.self_check.chain_intact = false
    expect(renderReceiptHtml(r)).toContain('Did not verify.')
  })

  it('escapes hostile values and runs no script', () => {
    const evil = '<img src=x onerror=alert(1)></script><script>alert(2)</script>'
    const html = renderReceiptHtml(receipt({ surface: evil, date: evil, ts: evil, flags: [evil] }))
    expect(html).not.toContain('<img')
    expect(html).not.toContain('<script>')
    expect(html.match(/<script/g)).toHaveLength(1)
    expect(html).toContain('<script type="application/json"')
    expect(html).not.toMatch(/https?:\/\//)
    expect(esc('"&\'')).toBe('&quot;&amp;&#39;')
    const doc = new DOMParser().parseFromString(html, 'text/html')
    expect(doc.querySelectorAll('img, iframe, link, script:not([type="application/json"])')).toHaveLength(0)
    expect(JSON.parse(doc.getElementById('byoai-receipt')!.textContent!).payload.surface).toBe(evil)
  })

  it('never carries message text or the text_hmac', () => {
    const html = renderReceiptHtml(receipt({ text: 'my secret words', preview: 'my secret words' }))
    expect(html).not.toContain(HMAC)
    expect(html).not.toContain('text_hmac')
    expect(html).not.toContain('my secret words')
  })

  it('names the file by date and short seal', () => {
    expect(receiptFileName(receipt())).toBe('coriqo-receipt-2026-12-12-a1b2c3d4.html')
  })
})

describe('ReceiptButton', () => {
  afterEach(() => { cleanup(); vi.restoreAllMocks() })

  it('offers the readable receipt and the JSON, each with its own file', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(receipt()))))
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    const names: string[] = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { names.push(this.download) })
    render(<QueryClientProvider client={new QueryClient()}><ReceiptButton seal={SEAL} /></QueryClientProvider>)
    fireEvent.click(screen.getByRole('button', { name: 'Receipt' }))
    await waitFor(() => expect(names).toEqual(['coriqo-receipt-2026-12-12-a1b2c3d4.html']))
    fireEvent.click(screen.getByRole('button', { name: 'Download JSON (for verification)' }))
    await waitFor(() => expect(names[1]).toBe(`byoai-receipt-${SEAL}.json`))
  })
})
