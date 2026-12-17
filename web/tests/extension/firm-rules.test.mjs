// @vitest-environment node
/**
 * The firm's sensitive terms in the extension's rule engine (shield-core.js): the same cases the Python side runs
 * (tests/fixtures/shield_firm_rules_cases.json, digests made by Coriqo), so both matchers agree on a fixed vector.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const FIX = JSON.parse(readFileSync(path.join(REPO, 'tests', 'fixtures', 'shield_firm_rules_cases.json'), 'utf8'))
const CORE = readFileSync(path.join(EXT, 'shield-core.js'), 'utf8')

function engine(config) {
  const window = {}
  window.window = window
  vm.runInNewContext(CORE, { window, TextEncoder, TextDecoder, performance, crypto })
  return window.__shieldCore.engine({ secret: [], pii: [], flag: [], validators: {}, placeholder: {}, rule_actions: {}, default_actions: {} },
    () => config)
}
const cfg = (extra = {}) => ({ mode: 'redact', actions: {}, files: {}, firm_rules: FIX.block, ...extra })
const firmIds = (e, text) => e.scan(text).filter((h) => h.tier === 'firm').map((h) => h.name)

describe('firm rules in the page engine', () => {
  it('HMAC and normalisation equal the Coriqo vectors', () => {
    const e = engine(cfg())
    for (const v of FIX.digest_vectors) {
      expect(e.firmHmacHex(Uint8Array.from(v.key.match(/../g), (x) => parseInt(x, 16)), new TextEncoder().encode(v.token))).toBe(v.digest)
    }
    for (const v of FIX.normalise_vectors) expect(e.firmNormalise(v.text)).toEqual(v.tokens)
  })

  for (const c of FIX.cases) {
    it(`matches ${JSON.stringify(c.text)}`, () => expect(firmIds(engine(cfg()), c.text)).toEqual(c.rules))
  }

  it('applies the rule action and records only the id', () => {
    const e = engine(cfg())
    const hits = e.scan('project falcon and ABC-123 and atlas migration')
    expect(Object.fromEntries(hits.map((h) => [h.name, h.action]))).toEqual(
      { fr_00000001: 'block', fr_00000002: 'redact', fr_00000004: 'log' })
    expect(JSON.stringify(hits)).not.toMatch(/falcon|atlas/i)
    expect(engine(cfg({ mode: 'observe' })).scan('project falcon').map((h) => h.action)).toEqual(['log'])
  })

  it('redacts with a numbered placeholder', () => {
    const e = engine(cfg())
    const hit = new Set()
    expect(e.redactWithRules('send ABC-123 to x', new Set(['fr_00000002']), {}, hit)).toBe('send [FIRM_1] to x')
    expect([...hit]).toEqual(['firm:fr_00000002'])
  })

  it('does nothing without a block, or with a bad one', () => {
    expect(engine(cfg({ firm_rules: null })).scan('project falcon')).toEqual([])
    expect(engine(cfg({ firm_rules: { ...FIX.block, key: 'zz' } })).scan('project falcon')).toEqual([])
  })

  it('skips and records a pattern that runs over its time', () => {
    const block = { ...FIX.block, regex_timeout_ms: 1, rules: FIX.block.rules.filter((r) => r.match.type === 'regex') }
    let t = 0
    // A clock that jumps 10 ms per read stands in for a pattern that ran long.
    const w = {}
    w.window = w
    vm.runInNewContext(CORE, { window: w, TextEncoder, performance: { now: () => (t += 10) } })
    const e2 = w.__shieldCore.engine({ secret: [], pii: [], flag: [] }, () => cfg({ firm_rules: block }))
    expect(e2.scan('ACCT-123456').map((h) => `${h.tier}:${h.name}:${h.action}`)).toEqual(['firm:timeout:fr_00000003:warn'])
    expect(e2.scan('ACCT-123456').map((h) => h.name)).toEqual(['timeout:fr_00000003'])
  })

  // A clock that jumps 10 ms per read stands in for a pattern that ran long.
  function slowEngine(block) {
    let t = 0
    const w = {}
    w.window = w
    vm.runInNewContext(CORE, { window: w, TextEncoder, performance: { now: () => (t += 10) } })
    return w.__shieldCore.engine({ secret: [], pii: [], flag: [] }, () => cfg({ firm_rules: block }))
  }
  const regexBlock = (action) => ({ ...FIX.block, regex_timeout_ms: 1, rules: [
    { ...FIX.block.rules.find((r) => r.match.type === 'regex'), action }] })

  it('a block or redact rule that ran over its time blocks; a warn rule warns; a flag-only rule logs', () => {
    for (const [action, want] of [['block', 'block'], ['redact', 'block'], ['warn', 'warn'], ['flag', 'log']]) {
      expect(slowEngine(regexBlock(action)).scan('ACCT-123456').map((h) => h.action)).toEqual([want])
    }
    expect(engine(cfg({ firm_rules: regexBlock('block'), mode: 'observe' })).scan('ACCT-123456').map((h) => h.action)).toEqual(['log'])
  })

  it('one overrun never switches the rule off: the next text is checked again', () => {
    let t = 0
    let slow = true
    const w = {}
    w.window = w
    vm.runInNewContext(CORE, { window: w, TextEncoder, performance: { now: () => (slow ? (t += 10) : t) } })
    const e = w.__shieldCore.engine({ secret: [], pii: [], flag: [] }, () => cfg({ firm_rules: regexBlock('block') }))
    expect(e.scan('ACCT-123456').map((h) => h.name)).toEqual(['timeout:fr_00000003'])
    slow = false
    expect(e.scan('ACCT-123456').map((h) => `${h.name}:${h.action}`)).toEqual(['fr_00000003:block'])
  })

  describe('long text is read in full or reported (never silently cut)', () => {
    const rx = (action = 'block') => ({ ...FIX.block, rules: [{ ...FIX.block.rules.find((r) => r.match.type === 'regex'), action }] })
    const pad = (n) => 'a '.repeat(n)
    it('a regex match past the first 200,000 characters, and one straddling a window edge, is found', () => {
      const e = engine(cfg({ firm_rules: rx() }))
      expect(e.firmHits(`${pad(150_000)} ACCT-123456`).map((h) => h.name)).toEqual(['fr_00000003'])
      for (const edge of [199_990, 199_995, 200_000, 391_995]) {
        expect(e.firmHits(`${'a'.repeat(edge)} ACCT-123456`).map((h) => h.name), String(edge)).toEqual(['fr_00000003'])
      }
    })
    it('a term past 200,000 tokens is found; past 1,000,000 tokens the text is unchecked, with the rules\' own action', () => {
      const e = engine(cfg())
      expect(e.firmHits(`${pad(250_000)}project falcon`).map((h) => h.name)).toEqual(['fr_00000001'])
      expect(e.firmHits(`${pad(1_100_000)}project falcon`).map((h) => `${h.name}:${h.action}`)).toEqual(['unchecked:block'])
      const warnOnly = engine(cfg({ firm_rules: { ...FIX.block, rules: FIX.block.rules.filter((r) => r.action === 'warn') } }))
      expect(warnOnly.firmUnchecked()).toEqual([{ tier: 'firm', name: 'unchecked', action: 'warn' }])
      const flagOnly = engine(cfg({ firm_rules: { ...FIX.block, rules: FIX.block.rules.filter((r) => r.action === 'flag') } }))
      expect(flagOnly.firmUnchecked().map((h) => h.action)).toEqual(['log'])
    })
    it('observe mode only logs an unchecked text, and no rules means nothing to be unchecked about', () => {
      expect(engine(cfg({ mode: 'observe' })).firmUnchecked().map((h) => h.action)).toEqual(['log'])
      expect(engine(cfg({ firm_rules: null })).firmUnchecked()).toEqual([])
    })
    it('assessFiles: a stream, an oversize text file and an unreadable part are unchecked; binary is not; text under a binary name is read', async () => {
      const e = engine(cfg({ files: {} }))
      const enc = (t) => new TextEncoder().encode(t).buffer
      const a = await e.assessFiles('claude', [
        { stream: true, raw: true },
        { bytes: new Uint8Array(5 * 1024 * 1024 + 1).fill(97).buffer, name: 'big.txt' },
        { bytes: new Uint8Array([0x89, 0x50, 0xff, 0xd8, 0xc3, 0x28]).buffer, name: 'p.bin' },
        { bytes: enc('project falcon'), name: 'x.bin', mime: 'application/octet-stream' },
        { blob: { arrayBuffer: () => Promise.reject(new Error('no')), size: 3, type: '' }, name: 'u.txt' },
      ])
      expect(a.facts.map((f) => f.hits.filter((h) => h.tier === 'firm').map((h) => h.name))).toEqual(
        [['unchecked'], ['unchecked'], [], ['fr_00000001'], ['unchecked']])
      expect(a.top).toBe(2)
    })
    it('redaction removes a whole match seen from two windows (a greedy match cut at a window edge)', () => {
      const block = { ...FIX.block, rules: [{ id: 'fr_0000000a', name: 'Acme', kind: 'x', action: 'redact', reason: '',
        match: { type: 'regex', pattern: 'ACME-\\d+' } }] }
      const e = engine(cfg({ firm_rules: block }))
      for (const at of [199_990, 199_995, 391_990]) {
        const text = `${'a'.repeat(at)}ACME-${'1234567890'.repeat(3)} tail`
        const hit = new Set()
        const out = e.redactWithRules(text, new Set(['fr_0000000a']), {}, hit)
        expect(out.slice(at - 3)).toBe('aaa[FIRM_1] tail')
        expect([...hit]).toEqual(['firm:fr_0000000a'])
      }
    })
    it('the register hit stands alone, whatever the text', () => {
      const e = engine(cfg({ register_app: { action: 'block' } }))
      expect(e.registerHits()).toEqual([{ tier: 'flag', name: 'register_app', action: 'block' }])
      expect(engine(cfg({ register_app: { action: 'block' }, mode: 'observe' })).registerHits()[0].action).toBe('log')
    })
  })
})
