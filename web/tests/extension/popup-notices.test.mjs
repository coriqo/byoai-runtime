// @vitest-environment jsdom
/**
 * popup-notices.js: what the popup says about the sealed record. Green only
 * when Shield's own verdict is tamper_evident; past incidents give the amber
 * "Check record" state with the dashboard kept; a check failing now is red.
 * Never less strict than Shield's verdict. Offline: stubbed storage.
 */
import { beforeEach, describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const html = readFileSync(path.join(EXT, 'popup.html'), 'utf8')
// eslint-disable-next-line no-new-func
new Function(readFileSync(path.join(EXT, 'popup-notices.js'), 'utf8'))()
const { recordState, showNotices } = globalThis.ShieldNotices
const tick = () => new Promise((r) => setTimeout(r, 0))
const $ = (id) => document.getElementById(id)

const good = { checkpoint_matches_entries: true, checkpoint: { sig_valid: true, height: 3 }, entries: 3 }
const inc = (what, at = '2026-10-01 09:25:04', detail = 'd') => ({ at, what, detail })

// The shape a real Shield returned on 2026-12-01 (incident details shortened).
const REAL = {
  tamper_evident: false, checkpoint_matches_entries: true, sealed_total: 1220, entries: 1220,
  checkpoint: { root: 'r', height: 1220, device_id: 'dev', sig_valid: true },
  incidents: [
    inc('chain_changed', '2026-10-01 09:25:04'),
    inc('checkpoint_mismatch', '2026-10-01 09:25:33'),
    inc('chain_broken', '2026-10-05 15:24:30', 'entry 460 does not match its own hash; the log was kept as x'),
    inc('checkpoint_mismatch', '2026-10-05 15:24:30'),
  ],
}

const vectors = JSON.parse(readFileSync(path.join(REPO, 'web', 'src', 'lib', '__fixtures__', 'record-state.json'), 'utf8'))

describe('recordState: the cases shared with the Shield app', () => {
  for (const c of vectors.cases) {
    it(c.name, () => expect(recordState(c.verify).kind).toBe(c.kind))
  }
})

describe('recordState', () => {
  it('green only on Shield\'s own verdict', () => {
    expect(recordState({ tamper_evident: true, ...good, incidents: [] }).kind).toBe('ok')
    expect(recordState({ tamper_evident: true, ...good, incidents: [] }).detail).toContain('all verified')
    expect(recordState({}).kind).toBe('bad') // no verdict: never green
  })

  it('past incidents with every check passing today: amber, never "verified"', () => {
    const r = recordState(REAL)
    expect(r.kind).toBe('notice')
    expect(r.detail).not.toContain("all verified")
    expect(r.detail).toContain('2026-10-05 15:24:30')
    // any kind, including chain_changed: it is never green
    expect(recordState({ tamper_evident: false, ...good, incidents: [inc('chain_changed')] }).kind).toBe('notice')
  })

  it('a check failing now is red, with words for the cause', () => {
    const bad = (o) => recordState({ tamper_evident: false, incidents: [inc('chain_unreadable')], ...good, ...o })
    expect(bad({ broken_at: 7 }).kind).toBe('bad')
    expect(bad({ broken_at: 7 }).detail).toContain('Entry 7')
    expect(bad({ checkpoint_matches_entries: false }).detail).toContain('no longer matches the signed checkpoint')
    expect(bad({ checkpoint: { sig_valid: false } }).detail).toContain('signature')
    expect(bad({ broken_at: 7, reason: 'content hash mismatch' }).detail).toContain('Shield says: content hash mismatch')
  })

  it('null match is fine only when there is nothing to compare', () => {
    const e = { tamper_evident: false, incidents: [inc('chain_unreadable')] }
    expect(recordState({ ...e, checkpoint: { sig_valid: true, height: 0 }, checkpoint_matches_entries: null, entries: 0 }).kind).toBe('notice')
    expect(recordState({ ...e, checkpoint: { sig_valid: true, height: 5 }, checkpoint_matches_entries: null, entries: 5 }).kind).toBe('bad')
  })

  it('no checkpoint yet is amber with incidents, never red on its own', () => {
    const r = recordState({ tamper_evident: false, incidents: [inc('migrated')], checkpoint: null, checkpoint_matches_entries: null, entries: 5 })
    expect(r.kind).toBe('notice')
    expect(r.detail).toContain('No checkpoint is signed yet')
    expect(recordState({ tamper_evident: false, incidents: [inc('chain_unreadable')], checkpoint: null, checkpoint_matches_entries: null, entries: 5 }).kind).toBe('notice')
    expect(recordState({ tamper_evident: true, incidents: [], checkpoint: null, checkpoint_matches_entries: null, entries: 3 }).kind).toBe('ok')
  })

  it('amber says what the signature covers', () => {
    const r = recordState({ tamper_evident: false, incidents: [inc('chain_changed')], checkpoint: { sig_valid: true, height: 3 }, checkpoint_matches_entries: true, entries: 50 })
    expect(r.detail).toContain('covers 3 of 50 entries')
  })

  it('missing or unclear answers fail closed', () => {
    expect(recordState({ checkpoint: { sig_valid: false }, checkpoint_matches_entries: false }).kind).toBe('bad')
    expect(recordState({ tamper_evident: false, incidents: [inc('x')], checkpoint: { sig_valid: null }, checkpoint_matches_entries: true }).kind).toBe('bad')
    expect(recordState({ tamper_evident: false, incidents: [inc('x')], checkpoint: { sig_valid: true } }).kind).toBe('bad')
    expect(recordState({ tamper_evident: 'no', incidents: [] }).kind).toBe('bad')
    expect(recordState({ incidents: [inc('chain_changed')], ...good }).kind).toBe('bad')
    expect(recordState({ tamper_evident: false, ...good, incidents: [] }).kind).toBe('bad')
    expect(recordState({ tamper_evident: true, ...good, incidents: [inc('migrated')] }).kind).toBe('bad')
  })
})

describe('the bell', () => {
  let store, storage
  beforeEach(() => {
    document.body.innerHTML = html.slice(html.indexOf('<body>') + 6, html.indexOf('<script'))
    store = {}
    storage = { get: async (k) => ({ [k]: store[k] }), set: async (o) => { Object.assign(store, o) } }
  })
  const show = (incidents) => showNotices($, storage, incidents)

  it('no incidents: no bell', async () => {
    show([])
    expect($('notice-btn').hidden).toBe(true)
  })

  it('unread: red dot; the bell opens the newest incident in its own words', async () => {
    show(REAL.incidents)
    await tick()
    expect($('notice-dot').hidden).toBe(false)
    expect($('notice').hidden).toBe(true)
    $('notice-btn').click()
    expect($('notice').hidden).toBe(false)
    expect($('notice-title').textContent).toBe('The record did not match its checkpoint')
    expect($('notice-text').textContent).toContain('3 earlier notices')
  })

  it('tampering never reads as a reset', () => {
    show([inc('chain_changed')])
    expect($('notice-title').textContent).toBe('The record was changed')
    expect($('notice-text').textContent).not.toContain('could not read')
  })

  it('dismiss clears the dot and survives a reopen; a newer incident brings it back', async () => {
    show([inc('chain_unreadable')])
    await tick()
    $('notice-dismiss').click()
    await tick()
    expect($('notice-dot').hidden).toBe(true)
    show([inc('chain_unreadable')])
    await tick()
    expect($('notice-dot').hidden).toBe(true)
    show([inc('chain_unreadable'), inc('chain_unreadable', '2026-12-01 10:00:00')])
    await tick()
    expect($('notice-dot').hidden).toBe(false)
  })

  it('a re-render closes the panel and resets aria-expanded', () => {
    show([inc('chain_unreadable')])
    $('notice-btn').click()
    expect($('notice-btn').getAttribute('aria-expanded')).toBe('true')
    show([inc('chain_unreadable')])
    expect($('notice').hidden).toBe(true)
    expect($('notice-btn').getAttribute('aria-expanded')).toBe('false')
  })
})
