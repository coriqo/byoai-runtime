import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { actionLabel, esc, flagLabels, receiptFileName, receiptTime, renderReceiptHtml } from './receiptHtml'
import { ReceiptButton, ReceiptPreviewButton } from './shared'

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
    const html = renderReceiptHtml(receipt(), { timeZone: 'America/Chicago' })
    expect(html).toContain('Personal details replaced before sending (1).')
    expect(html).toContain('b-replaced">Personal details replaced<')
    expect(html).toContain('On 12 December 2026 at 05:32, a message to Claude was checked and sent with personal details replaced.')
    expect(html).toContain('email address')
    expect(html).toContain('API key')
    expect(html).toContain('Provider only: Anthropic')
    expect(html).toContain('<strong>Verified</strong>')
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
    expect(renderReceiptHtml(r)).toContain('<strong>Did not verify</strong>')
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

  it('names the file by local date and short seal', () => {
    expect(receiptFileName(receipt(), 'UTC')).toBe('coriqo-receipt-2026-12-12-a1b2c3d4.html')
    expect(receiptFileName(receipt({ ts: '03:00:00' }), 'America/Chicago')).toBe('coriqo-receipt-2026-12-11-a1b2c3d4.html')
  })

  it('shows local time with the zone named, and UTC in small print', () => {
    const t = receiptTime({ date: '2026-12-14', ts: '18:28:07' }, 'America/Chicago')!
    expect(`${t.time} ${t.zone}`).toBe('12:28:07 CST (UTC\u22126)')
    expect(t.utc).toBe('2026-12-14 18:28:07 UTC')
    expect(t.day).toBe('14 December 2026')
    expect(receiptTime({ date: '2026-12-14', ts: '18:28:07' }, 'UTC')!.zone).toBe('UTC')
    expect(receiptTime({ date: '2026-06-01', ts: '12:00:00' }, 'Asia/Kolkata')!.zone).toBe('UTC+5:30')
    expect(receiptTime({ date: 'junk', ts: '' })).toBeNull()
    const html = renderReceiptHtml(receipt({ date: '2026-12-14', ts: '18:28:07' }), { timeZone: 'America/Chicago' })
    expect(html).toContain('14 December 2026, 12:28:07 CST (UTC\u22126)')
    expect(html).toContain('2026-12-14 18:28:07 UTC')
    expect(html).toContain('14 December 2026, 17:59:50 CST (UTC\u22126)')
  })

  it('badges each outcome', () => {
    expect(renderReceiptHtml(receipt({ verdict: 'allowed' }))).toContain('b-unchanged">Sent unchanged<')
    expect(renderReceiptHtml(receipt({ verdict: 'blocked', status: 'blocked' }))).toContain('b-blocked">Blocked<')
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
    await waitFor(() => expect(names[0]).toMatch(/^coriqo-receipt-2026-12-1[12]-a1b2c3d4\.html$/))
    fireEvent.click(screen.getByRole('button', { name: 'Download JSON (for verification)' }))
    await waitFor(() => expect(names[1]).toBe(`byoai-receipt-${SEAL}.json`))
  })
})

describe('ReceiptPreview', () => {
  afterEach(() => { cleanup(); vi.restoreAllMocks() })

  it('opens in a sandboxed frame, offers every action, closes on Esc and returns focus', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(receipt()))))
    const onSheetEsc = vi.fn()
    window.addEventListener('keydown', onSheetEsc)
    render(<QueryClientProvider client={new QueryClient()}><ReceiptPreviewButton seal={SEAL} /></QueryClientProvider>)
    const open = screen.getByRole('button', { name: 'Preview receipt' })
    open.focus()
    fireEvent.click(open)
    const dialog = await screen.findByRole('dialog', { name: 'Receipt preview' })
    expect(dialog.getAttribute('aria-modal')).toBe('true')
    const frame = screen.getByTitle('Receipt') as HTMLIFrameElement
    expect(frame.getAttribute('sandbox')).toBe('')
    expect(frame.getAttribute('srcdoc')).toContain('Receipt for one AI message')
    expect(frame.getAttribute('srcdoc')).not.toContain(HMAC)
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close preview' }))
    for (const name of ['Download receipt', 'Print / Save as PDF', 'Download JSON (for verification)'])
      expect(screen.getByRole('button', { name })).toBeTruthy()
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(onSheetEsc).not.toHaveBeenCalled()
    expect(document.activeElement).toBe(open)
    window.removeEventListener('keydown', onSheetEsc)
  })
})
