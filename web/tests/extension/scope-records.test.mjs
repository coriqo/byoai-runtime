// @vitest-environment node
/**
 * FINRA P-6 in the extension: the signed policy's `scope_records` (shield-register.js) sets how long the activity
 * log keeps entries about that app (shield-stats.js). Same rules as shield_scope_records.py.
 */
import { describe, expect, it } from 'vitest'
import path from 'node:path'
import { createRequire } from 'node:module'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const require = createRequire(import.meta.url)
const R = require(path.join(EXT, 'shield-register.js'))
const S = require(path.join(EXT, 'shield-stats.js'))
const SCOPE = { keep_text: true, retention_days: 90, set_by: 'Dana Okafor' }
const DAY = 24 * 3600 * 1000

describe('scope_records in the extension', () => {
  it('cleans like the Python side', () => {
    expect(R.cleanScope({ Claude: { ...SCOPE, extra: 1 }, '': SCOPE, x: 'bad', a: { ...SCOPE, retention_days: 31 }, b: { ...SCOPE, keep_text: 'y' } }))
      .toEqual({ Claude: SCOPE })
    expect(R.cleanScope({ n: { keep_text: false, retention_days: 7 } }).n.set_by).toBe('a Coriqo approver')
    expect(R.cleanScope(null)).toBeNull()
    expect(R.cleanScope([])).toBeNull()
    expect(Object.keys(R.cleanScope(Object.fromEntries(Array.from({ length: 520 }, (_, i) => ['app' + String(i).padStart(4, '0'), SCOPE])))).length).toBe(500)
  })

  it('matches by app id, label or host, never an unrelated host', () => {
    const b = { Perplexity: SCOPE, Chat: SCOPE, Claude: SCOPE }
    expect(R.scopeFor(b, R.appNames('claude', 'claude.ai')).scope).toBe('Claude')
    expect(R.scopeFor(b, R.appNames('', 'chat.perplexity.ai')).scope).toBe('Perplexity')
    for (const h of ['perplexityfake.ai', 'perplexity.ai.evil.com', 'chat.openai.com']) expect(R.scopeFor(b, R.appNames('', h)).scope).toBeNull()
    expect(R.scopeFor(b, R.appNames('gemini', 'gemini.google.com'))).toEqual({ keep_text: false, scope_keep_text: false, retention_days: 30, scope: null, set_by: null })
  })

  it('takes the stricter entry when two names are alike and never stores page text', () => {
    const r = R.scopeFor({ 'Claude.ai': { keep_text: true, retention_days: 7 }, 'claude ai': { keep_text: false, retention_days: 365 } }, ['claude.ai'])
    expect(r.scope).toBe('claude ai')
    expect(r.keep_text).toBe(false) // the extension never keeps text
    expect(R.scopeFor({ Claude: SCOPE }, ['claude']).scope_keep_text).toBe(true)
  })

  it('stores the values on the entry and keeps it for the scope\'s days', () => {
    const now = Date.now()
    const row = { verdict: 'blocked', flags: [], chars: 5 }
    const facts = { app: 'claude' }
    const short = S.logEntry(row, facts, now - 10 * DAY, R.scopeFor({ Claude: { keep_text: false, retention_days: 7, set_by: 'Dana' } }, ['claude']))
    expect(short.records).toEqual({ keep_text: false, retention_days: 7, scope: 'Claude', set_by: 'Dana' })
    const long = S.logEntry(row, facts, now - 60 * DAY, R.scopeFor({ Claude: SCOPE }, ['claude']))
    const plain = S.logEntry(row, facts, now - 10 * DAY, R.scopeFor(null, ['claude']))
    expect(plain.records).toEqual({ keep_text: false, retention_days: 30 })
    const kept = S.cleanLog({ entries: [short, long, plain] }, now).entries
    expect(kept.map((e) => e.records.retention_days)).toEqual([90, 30]) // 10 days old under 7 days: gone; 60 under 90: kept
    // an entry made with no records decision (older build) keeps today's 30 days and gains no field
    const old = { at: now - 5 * DAY, app: 'claude', chars: 1, outcome: 'checked', rules: [] }
    expect(S.cleanLog({ entries: [old] }, now).entries).toEqual([old])
  })

  it('keeps entries for the shorter of the stored and the current days', () => {
    const now = Date.now()
    const mk = (days, at) => ({ at, app: 'claude', chars: 1, outcome: 'checked', rules: [], records: { keep_text: false, retention_days: days } })
    const log = { entries: [mk(90, now - 20 * DAY), mk(7, now - 5 * DAY), { at: now - 20 * DAY, app: 'claude', chars: 1, outcome: 'checked', rules: [] }] }
    // no current policy given: stored days apply (90 and 30 keep, the 7-day one is still inside its 7)
    expect(S.cleanLog(log, now).entries.length).toBe(3)
    // the signed scope now says 7 for this app: the 20-day-old entries go, whatever they stored
    expect(S.cleanLog(log, now, () => 7).entries.map((e) => e.records?.retention_days)).toEqual([7])
    // a scope that lengthened later cannot lengthen what was stored
    expect(S.cleanLog({ entries: [mk(7, now - 10 * DAY)] }, now, () => 365).entries).toEqual([])
    expect(S.appendLog(log, null, now, () => 7).entries.length).toBe(1)
    // another app is not touched by the scope of this one
    const other = { entries: [{ at: now - 20 * DAY, app: 'chatgpt', chars: 1, outcome: 'checked', rules: [] }] }
    expect(S.cleanLog(other, now, (a) => (a === 'claude' ? 7 : 30)).entries.length).toBe(1)
  })
})
