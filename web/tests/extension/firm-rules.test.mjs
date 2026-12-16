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
  vm.runInNewContext(CORE, { window, TextEncoder, performance })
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
})
