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
export type Outcome = 'unchanged' | 'replaced' | 'blocked'

export function outcomeOf(p: Record<string, unknown>): { kind: Outcome; count?: number } {
  const verdict = str(p.verdict)
  if (p.status === 'blocked' || verdict === 'blocked') return { kind: 'blocked' }
  const n = /^redacted\((\d+)\)$/.exec(verdict)?.[1]
  if (n) return { kind: 'replaced', count: Number(n) }
  if (verdict === 'redacted') return { kind: 'replaced' }
  return { kind: 'unchanged' }
}

const BADGE: Record<Outcome, string> = {
  unchanged: 'Sent unchanged', replaced: 'Personal details replaced', blocked: 'Blocked',
}

export function actionLabel(p: Record<string, unknown>): string {
  const o = outcomeOf(p)
  if (o.kind === 'blocked') return 'Blocked. The message did not leave this Mac.'
  if (o.kind === 'replaced')
    return o.count ? `Personal details replaced before sending (${o.count}).` : 'Personal details replaced before sending.'
  return 'Sent unchanged.'
}

/**
 * The sealed date and time are UTC. People read local time, so the receipt
 * shows local time with the zone named, and UTC in small print.
 */
export function receiptTime(p: Record<string, unknown>, timeZone?: string) {
  const date = str(p.date), ts = str(p.ts)
  const at = /^\d{4}-\d{2}-\d{2}$/.test(date) && /^\d{2}:\d{2}(:\d{2})?$/.test(ts)
    ? new Date(`${date}T${ts}Z`) : null
  if (!at || Number.isNaN(at.getTime())) return null
  const opt = (o: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat('en-GB', { timeZone, ...o })
  const zoneOf = (style: 'short' | 'shortOffset') => new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: style })
    .formatToParts(at).find(x => x.type === 'timeZoneName')?.value ?? ''
  const offset = zoneOf('shortOffset').replace(/^GMT/, 'UTC').replace(/^UTC[+-]0$/, 'UTC').replace('-', '\u2212') || 'UTC'
  const name = zoneOf('short')
  const zone = !name || /^(GMT|UTC)/.test(name) ? offset : `${name} (${offset})`
  const ymd = opt({ year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(at)
  const get = (t: string) => ymd.find(x => x.type === t)?.value ?? ''
  return {
    day: opt({ day: 'numeric', month: 'long', year: 'numeric' }).format(at),
    isoDay: `${get('year')}-${get('month')}-${get('day')}`,
    short: opt({ hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(at),
    time: opt({ hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).format(at),
    zone,
    utc: `${date} ${ts.length === 5 ? `${ts}:00` : ts} UTC`,
  }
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

/** When this Mac last checked the chain, in local time with the zone. */
export function checkedAt(iso: string, timeZone?: string) {
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/.exec(iso)
  const t = m ? receiptTime({ date: m[1], ts: m[2] }, timeZone) : null
  return t ? `${t.day}, ${t.time} ${t.zone}` : iso
}

export function receiptFileName(r: Receipt, timeZone?: string) {
  const date = receiptTime(r.payload, timeZone)?.isoDay || str(r.payload.date).replace(/[^0-9-]/g, '') || 'undated'
  return `coriqo-receipt-${date}-${r.seal.replace(/[^0-9a-f]/gi, '').slice(0, 8)}.html`
}

const MARK = '<svg class="mark" viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="11" fill="none" stroke="currentColor" stroke-width="3.6"/><circle cx="16" cy="16" r="4.6" fill="currentColor"/></svg>'
const TICK = '<svg class="glyph" viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="13" fill="currentColor"/><path d="M10.6 16.6l3.6 3.6 7.2-7.6" fill="none" stroke="var(--on-status)" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>'
const CROSS = '<svg class="glyph" viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="13" fill="currentColor"/><path d="M12 12l8 8M20 12l-8 8" fill="none" stroke="var(--on-status)" stroke-width="3" stroke-linecap="round"/></svg>'

const CSS = `
:root{color-scheme:light}
*{box-sizing:border-box}
html{background:var(--paper-2)}
body{margin:0;padding:var(--space-xl) var(--space-md);font-family:var(--font-ui);font-size:var(--text-base);line-height:1.55;color:var(--ink);-webkit-print-color-adjust:exact;print-color-adjust:exact}
.sheet{max-width:720px;margin:0 auto;background:var(--field);border:var(--hairline);border-radius:var(--radius-lg);box-shadow:var(--shadow-md);overflow:hidden}
.top{display:flex;align-items:center;gap:var(--space-sm);padding:var(--space-md) var(--space-xl);border-bottom:var(--hairline);color:var(--ink-soft);font-size:var(--text-sm)}
.top .brand{display:flex;align-items:center;gap:var(--space-sm);color:var(--ink);font-weight:var(--weight-semibold)}
.top .kind{margin-left:auto}
.mark{width:22px;height:22px;color:var(--seal);flex:none}
.hero{padding:var(--space-xl) var(--space-xl) var(--space-lg);border-bottom:var(--hairline)}
.badge{display:inline-flex;align-items:center;gap:var(--space-xs);padding:var(--space-xs) var(--space-md);border-radius:var(--radius-pill);font-size:var(--text-sm);font-weight:var(--weight-semibold);border:1px solid}
.badge::before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor}
.b-unchanged{color:var(--validated-ink);background:var(--validated-bg);border-color:var(--validated-line)}
.b-replaced{color:var(--brand-strong);background:var(--brand-tint);border-color:var(--brand-line)}
.b-blocked{color:var(--off-scope);background:var(--off-scope-bg);border-color:var(--off-scope-line)}
h1{font-family:var(--font-display);font-size:var(--text-xxl);font-weight:var(--weight-regular);line-height:1.2;margin:var(--space-md) 0 var(--space-sm)}
.summary{margin:0;font-size:var(--text-md);color:var(--ink-soft);max-width:56ch}
section{padding:var(--space-lg) var(--space-xl);border-bottom:var(--hairline);break-inside:avoid}
h2{margin:0 0 var(--space-md);font-size:var(--text-sm);font-weight:var(--weight-semibold);color:var(--ink-soft)}
dl{display:grid;grid-template-columns:minmax(120px,32%) 1fr;gap:var(--space-sm) var(--space-lg);margin:0}
dt{color:var(--ink-soft)}dd{margin:0;overflow-wrap:anywhere}
.chips{display:flex;flex-wrap:wrap;gap:var(--space-xs);list-style:none;margin:0;padding:0}
.chips li{padding:2px var(--space-sm);border-radius:var(--radius-pill);background:var(--paper);border:var(--hairline);font-size:var(--text-sm)}
.small{display:block;font-size:var(--text-xs);color:var(--ink-soft)}
.proof{display:flex;gap:var(--space-md);align-items:flex-start;padding:var(--space-md) var(--space-lg);border-radius:var(--radius);border:1px solid;margin-bottom:var(--space-md)}
.proof.ok{background:var(--validated-bg);border-color:var(--validated-line)}
.proof.bad{background:var(--off-scope-bg);border-color:var(--off-scope-line)}
.proof .glyph{width:28px;height:28px;flex:none}
.proof.ok .glyph{color:var(--validated)}.proof.bad .glyph{color:var(--off-scope)}
.proof strong{display:block;font-size:var(--text-md)}
.proof p{margin:0;color:var(--ink-soft)}
code{font-family:var(--font-mono);font-size:var(--text-sm)}
.seal{display:block;margin-top:var(--space-xs);padding:var(--space-sm) var(--space-md);background:var(--paper);border:var(--hairline);border-radius:var(--radius-sm);font-size:var(--text-xs);word-break:break-all}
footer{padding:var(--space-lg) var(--space-xl);font-size:var(--text-sm);color:var(--ink-soft)}
footer p{margin:0 0 var(--space-xs)}
@media (max-width:560px){
 body{padding:0}
 .sheet{border:0;border-radius:0;box-shadow:none}
 .top,.hero,section,footer{padding-left:var(--space-md);padding-right:var(--space-md)}
 .top .kind{display:none}
 h1{font-size:var(--text-xl)}
 dl{grid-template-columns:1fr;gap:0}
 dd{margin-bottom:var(--space-sm)}
}
@page{margin:14mm}
@media print{
 html,body{background:var(--field)}
 body{padding:0}
 .sheet{max-width:none;border:0;border-radius:0;box-shadow:none}
 .top,.hero,section,footer{padding-left:0;padding-right:0}
}
`

export function renderReceiptHtml(r: Receipt, opts: { timeZone?: string } = {}): string {
  const p = r.payload
  const { app, via } = appLabel(str(p.surface))
  const model = p.model && typeof p.model === 'object' ? modelLabel({ model: p.model as never }) : 'Not identified'
  const flags = flagLabels(p.flags)
  const ok = r.self_check.entry_hash_ok && r.self_check.chain_intact
  const t = receiptTime(p, opts.timeZone)
  const out = outcomeOf(p)
  const chars = typeof p.chars === 'number' ? `${p.chars.toLocaleString('en-US')} characters` : null
  const appName = app || 'an AI app'
  const did = out.kind === 'blocked' ? 'blocked before it left this Mac'
    : out.kind === 'replaced' ? 'sent with personal details replaced' : 'sent unchanged'
  const summary = `${t ? `On ${t.day} at ${t.short}, a` : 'A'} message to ${appName} was checked and ${did}.`

  // Data only, never executed. Only known fields go in (never text or text_hmac);
  // "<" is escaped so no tag can close the block.
  const safePayload = Object.fromEntries(Object.entries(p).filter(([k]) => EMBED_KEYS.has(k)))
  const data = JSON.stringify({ ...r, payload: safePayload }).replace(/</g, '\\u003c')

  const item = (k: string, v: string) => `<dt>${esc(k)}</dt><dd>${v}</dd>`
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Coriqo Shield receipt · ${esc(t ? `${t.day} ${t.time}` : str(p.date))}</title>
<style>
${TOKENS}
${CSS}
</style></head><body>
<main class="sheet">
<header class="top"><span class="brand">${MARK}Coriqo Shield</span><span class="kind">Record receipt</span></header>
<div class="hero">
<span class="badge b-${out.kind}">${esc(BADGE[out.kind])}</span>
<h1>Receipt for one AI message</h1>
<p class="summary">${esc(summary)}</p>
</div>
<section aria-labelledby="s-what"><h2 id="s-what">What happened</h2><dl>
${item('What Shield did', `<strong>${esc(actionLabel(p))}</strong>`)}
${item('Details found', flags.length ? `<ul class="chips">${flags.map(f => `<li>${esc(f)}</li>`).join('')}</ul>` : 'None')}
${chars ? item('Message length', esc(chars)) : ''}
${item('When', t ? `${esc(`${t.day}, ${t.time} ${t.zone}`)}<span class="small">${esc(t.utc)}</span>` : 'Not recorded')}
</dl></section>
<section aria-labelledby="s-where"><h2 id="s-where">Where</h2><dl>
${item('AI app', esc(app || 'Not recorded'))}
${via ? item('Used through', esc(via)) : ''}
${item('Model', esc(model))}
</dl></section>
<section aria-labelledby="s-proof"><h2 id="s-proof">Proof</h2>
${ok
    ? `<div class="proof ok">${TICK}<div><strong>Verified</strong><p>This record matches its seal, and the sealed chain on this Mac is intact.</p></div></div>`
    : `<div class="proof bad">${CROSS}<div><strong>Did not verify</strong><p>Check the JSON receipt with coriqo-verify before relying on this record.</p></div></div>`}
<dl>
${item('Record number', esc(`${r.height} of ${r.self_check.chain_height}`))}
${item('Seal', `<code>${esc(r.seal.slice(0, 12))}</code><code class="seal">${esc(r.seal)}</code>`)}
${item('Checked on this Mac', esc(checkedAt(r.self_check.verified_at, opts.timeZone)))}
</dl></section>
<footer>
<p>The message text is not kept. Shield records what it found and what it did, not your words.</p>
<p>To verify this record independently, use the JSON receipt with coriqo-verify.</p>
</footer>
</main>
<script type="application/json" id="byoai-receipt">${data}</script>
</body></html>
`
}
