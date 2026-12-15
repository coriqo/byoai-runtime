/**
 * The readable receipt: one self-contained HTML page a compliance officer can
 * open, print or save as PDF without help. Inline CSS, no scripts that run, no
 * outside requests. It reuses the app's own labels so both say the same thing.
 *
 * It never carries message text or the `text_hmac` value. Every value put into
 * the page is escaped. The full receipt rides along as inert JSON data for
 * machines, minus `text_hmac`; the JSON download stays the file to verify.
 */
import type { ShieldReceipt } from '@/api/shield'
import type { z } from 'zod'
import { APP_NAME, modelLabel, ruleLabel } from './shared'
import TOKENS from '@/styles/tokens.css?raw'

type Receipt = z.infer<typeof ShieldReceipt>

const ESC: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
export const esc = (v: unknown) => String(v ?? '').replace(/[&<>"']/g, c => ESC[c]!)

/** Payload fields safe to embed: facts about the message, never its words. */
const EMBED_KEYS = new Set(['chars', 'date', 'flags', 'identity', 'interaction', 'model', 'status', 'surface', 'ts', 'usage', 'verdict'])

const str = (v: unknown) => (typeof v === 'string' ? v : '')

/** What Shield did with the message, in the app's plain words. */
export function actionLabel(p: Record<string, unknown>): string {
  const verdict = str(p.verdict)
  if (p.status === 'blocked' || verdict === 'blocked') return 'Blocked. The message did not leave this Mac.'
  const n = /^redacted\((\d+)\)$/.exec(verdict)?.[1]
  if (n || verdict === 'redacted')
    return n ? `Personal details replaced before sending (${n}).` : 'Personal details replaced before sending.'
  return 'Sent unchanged.'
}

/** A flag as stored ("pii:emails") read with the app's rule labels. */
export function flagLabels(flags: unknown): string[] {
  if (!Array.isArray(flags)) return []
  const out = flags.map(f => {
    const rule = typeof f === 'string' ? f.split(':').pop()! : str((f as { rule?: unknown })?.rule)
    return rule ? ruleLabel(rule) : ''
  }).filter(Boolean)
  return [...new Set(out)]
}

function appLabel(surface: string) {
  const [app = '', via] = surface.split(' · ')
  return { app: APP_NAME[app.toLowerCase()] ?? app, via }
}

export function receiptFileName(r: Receipt) {
  const date = str(r.payload.date).replace(/[^0-9-]/g, '') || 'undated'
  return `coriqo-receipt-${date}-${r.seal.replace(/[^0-9a-f]/gi, '').slice(0, 8)}.html`
}

export function renderReceiptHtml(r: Receipt): string {
  const p = r.payload
  const { app, via } = appLabel(str(p.surface))
  const model = p.model && typeof p.model === 'object' ? modelLabel({ model: p.model as never }) : 'Not identified'
  const flags = flagLabels(p.flags)
  const ok = r.self_check.entry_hash_ok && r.self_check.chain_intact
  const when = [str(p.date), str(p.ts)].filter(Boolean).join(' at ') || 'Not recorded'
  const chars = typeof p.chars === 'number' ? `${p.chars.toLocaleString('en-US')} characters` : null

  // Data only, never executed. Only known fields go in (never text or text_hmac);
  // "<" is escaped so no tag can close the block.
  const safePayload = Object.fromEntries(Object.entries(p).filter(([k]) => EMBED_KEYS.has(k)))
  const data = JSON.stringify({ ...r, payload: safePayload }).replace(/</g, '\\u003c')

  const row = (k: string, v: string) => `<tr><th scope="row">${esc(k)}</th><td>${v}</td></tr>`
  const rows = [
    row('When', esc(when)),
    row('AI app', esc(app || 'Not recorded') + (via ? ` <span class="soft">(${esc(via)})</span>` : '')),
    row('Model', esc(model)),
    row('What Shield did', `<strong>${esc(actionLabel(p))}</strong>`),
    row('Details found', flags.length
      ? `<ul>${flags.map(f => `<li>${esc(f)}</li>`).join('')}</ul>`
      : 'None'),
    chars ? row('Message length', esc(chars)) : '',
    row('Sealed record', ok
      ? '<span class="ok">Verified.</span> The record matches its seal and the sealed chain is intact.'
      : '<span class="bad">Did not verify.</span> Check the JSON receipt with coriqo-verify.'),
    row('Record number', esc(`${r.height} of ${r.self_check.chain_height}`)),
    row('Seal', `<code>${esc(r.seal.slice(0, 12))}</code>`),
  ].join('')

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Coriqo Shield receipt ${esc(when)}</title>
<style>
${TOKENS}
:root{color-scheme:light}
body{font-family:var(--font-ui);font-size:var(--text-base);line-height:1.5;color:var(--ink);background:var(--paper);max-width:680px;margin:var(--space-xxl) auto;padding:0 var(--space-lg)}
h1{font-family:var(--font-display);font-size:var(--text-title);margin:0 0 var(--space-xs)}p{margin:0 0 var(--space-md)}.soft{color:var(--ink-soft)}
table{width:100%;border-collapse:collapse;margin:var(--space-lg) 0}th,td{text-align:left;vertical-align:top;padding:var(--space-sm) 0;border-top:1px solid var(--line)}
th{width:34%;font-weight:var(--weight-semibold);padding-right:var(--space-md)}ul{margin:0;padding-left:var(--space-lg)}
.ok{color:var(--validated-ink);font-weight:var(--weight-semibold)}.bad{color:var(--off-scope);font-weight:var(--weight-semibold)}
code{font-family:var(--font-mono);font-size:var(--text-sm)}.full{font-size:var(--text-xs);color:var(--ink-soft);word-break:break-all}
@media print{body{margin:0;max-width:none}}
</style></head><body>
<h1>Coriqo Shield receipt</h1>
<p class="soft">A record of one message sent to an AI app from this Mac.</p>
<table>${rows}</table>
<p>The message text is not kept. Shield records what it found and what it did, not your words.</p>
<p class="full">Full seal: <code>${esc(r.seal)}</code><br>Checked on this Mac at ${esc(r.self_check.verified_at)}. To verify independently, use the JSON receipt with coriqo-verify.</p>
<script type="application/json" id="byoai-receipt">${data}</script>
</body></html>
`
}
