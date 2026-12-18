// @vitest-environment node
/**
 * FINRA P-4b in the extension: the register's decisions from the signed policy (shield-register.js) and the engine
 * hit that stops or warns a send for a registered app (shield-core.js). Same rules as shield_register_apps.py.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import { createRequire } from 'node:module'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const R = createRequire(import.meta.url)(path.join(EXT, 'shield-register.js'))
const CORE = readFileSync(path.join(EXT, 'shield-core.js'), 'utf8')
const ENTRY = { action: 'block', reason: 'Sends customer files to an unknown host.', decided_by: 'Dana Okafor' }

function engine(config) {
  const window = {}
  window.window = window
  vm.runInNewContext(CORE, { window, TextEncoder, performance, crypto, TextDecoder })
  return window.__shieldCore.engine({ secret: [], pii: [], flag: [], validators: {}, placeholder: {}, rule_actions: {}, default_actions: {} },
    () => config)
}

describe('shield-register.js', () => {
  it('cleans like the Python side: unknown action warns, text cut, bad entries dropped, 500 cap', () => {
    expect(R.clean({ Claude: { ...ENTRY, action: 'wat', extra: 1 }, '': ENTRY, x: 'bad' }))
      .toEqual({ Claude: { action: 'warn', reason: ENTRY.reason, decided_by: 'Dana Okafor' } })
    expect(R.clean(null)).toBeNull()
    expect(R.clean({})).toBeNull()
    expect(R.clean([])).toBeNull()
    const cut = R.clean({ a: { action: 'warn', reason: 'r'.repeat(300), decided_by: 'd'.repeat(300) } }).a
    expect([cut.reason.length, cut.decided_by.length]).toEqual([200, 100])
    const big = Object.fromEntries(Array.from({ length: 600 }, (_, i) => [`app${String(i).padStart(4, '0')}`, ENTRY]))
    expect(Object.keys(R.clean(big))).toHaveLength(500)
  })

  it('matches the app id, its label or the host, ignoring case and punctuation; a block beats a warn', () => {
    expect(R.match({ 'Claude.ai': ENTRY }, ['claude', 'Claude', 'claude.ai']).name).toBe('Claude.ai')
    expect(R.match({ ChatGPT: ENTRY }, ['claude', 'Claude', 'claude.ai'])).toBeNull()
    const both = R.match({ 'claude ai': { ...ENTRY, action: 'warn' }, Claude: ENTRY }, ['claude', 'Claude', 'claude.ai'])
    expect(both.entry.action).toBe('block')
  })

  it('matches hosts by domain, with www and subdomains, never by substring', () => {
    expect(R.hostNames('www.perplexity.ai')).toEqual(['perplexity.ai', 'perplexity'])
    for (const host of ['perplexity.ai', 'www.perplexity.ai', 'chat.perplexity.ai']) {
      expect(R.decide({ consented: true, policy: { register_apps: { Perplexity: ENTRY } }, app: '', host })?.name).toBe('Perplexity')
    }
    expect(R.decide({ consented: true, policy: { register_apps: { 'perplexity.ai': ENTRY } }, app: '', host: 'www.perplexity.ai' })?.action).toBe('block')
    expect(R.match({ Chat: ENTRY }, ['chat.openai.com'])).toBeNull()
    for (const host of ['perplexityfake.ai', 'notperplexity.ai', 'perplexity.ai.evil.com']) {
      expect(R.match({ Perplexity: ENTRY, Per: ENTRY }, ['', '', host])).toBeNull()
    }
  })

  it('decides what the card says: reason and the decider, never an id', () => {
    const d = R.decide({ consented: true, policy: { register_apps: { Claude: ENTRY } }, app: 'claude', host: 'claude.ai' })
    expect(d).toMatchObject({ action: 'block', name: 'Claude', decided_by: 'Dana Okafor' })
    expect(d.text).toContain(ENTRY.reason)
    expect(d.text).toContain('Dana Okafor')
    const w = R.decide({ consented: true, policy: { register_apps: { Claude: { action: 'warn', reason: '', decided_by: '' } } }, app: 'claude', host: 'claude.ai' })
    expect(w.decided_by).toBe('a Coriqo approver')
    expect(R.decide({ consented: false, policy: { register_apps: { Claude: ENTRY } }, app: 'claude', host: 'claude.ai' })).toBeNull()
    expect(R.decide({ consented: true, policy: { register_apps: { Claude: ENTRY } }, app: 'gemini', host: 'gemini.google.com' })).toBeNull()
    expect(R.decide({ consented: true, policy: {}, app: 'claude', host: 'claude.ai' })).toBeNull()
  })
})

describe('the engine hit for a registered app', () => {
  const cfg = (extra = {}) => ({ mode: 'redact', actions: {}, files: {}, ...extra })
  it('blocks or warns whatever the text holds, and the record names only the rule', () => {
    expect(engine(cfg({ register_app: { action: 'block' } })).scan('hello there'))
      .toEqual([{ tier: 'flag', name: 'register_app', action: 'block' }])
    expect(engine(cfg({ register_app: { action: 'warn' } })).scan('hello there')[0].action).toBe('warn')
  })
  it('does nothing without the config, with an unknown action, and only logs in observe mode', () => {
    expect(engine(cfg()).scan('hello')).toEqual([])
    expect(engine(cfg({ register_app: { action: 'allow' } })).scan('hello')).toEqual([])
    expect(engine(cfg({ mode: 'observe', register_app: { action: 'block' } })).scan('hello')[0].action).toBe('log')
  })
})

describe('files to a registered app', () => {
  const cfg = (extra = {}) => ({ mode: 'redact', actions: {}, files: {}, ...extra })
  const png = () => [{ name: 'a.png', mime: 'image/png', bytes: new Uint8Array([1, 2, 3]).buffer }]
  it('a block stops an unread file, a warn warns, and the record names only the rule', async () => {
    const b = await engine(cfg({ register_app: { action: 'block' } })).assessFiles('claude', png())
    expect(b.top).toBe(2)
    expect(b.labels).toEqual(['register_app'])
    expect(b.flagsOf(b.facts[0])).toEqual(['flag:register_app'])
    expect((await engine(cfg({ register_app: { action: 'warn' } })).assessFiles('claude', png())).top).toBe(1)
  })
  it('nothing without the register, and only a log in observe mode', async () => {
    expect((await engine(cfg()).assessFiles('claude', png())).top).toBe(0)
    expect((await engine(cfg({ mode: 'observe', register_app: { action: 'block' } })).assessFiles('claude', png())).top).toBe(0)
  })
  it('a file that cannot be read is still stopped', async () => {
    const bad = [{ name: 'b.png', blob: { type: 'image/png', size: 3, arrayBuffer: () => Promise.reject(new Error('x')) } }]
    expect((await engine(cfg({ register_app: { action: 'block' } })).assessFiles('claude', bad)).top).toBe(2)
  })
})

describe('register lock and exception in the extension', () => {
  it('cleanException needs observe_allowed === true; anything else is no exception', () => {
    expect(R.cleanException({ observe_allowed: true, reason: ' Pilot  until   January ' })).toEqual({ reason: 'Pilot until January' })
    expect(R.cleanException({ observe_allowed: true })).toEqual({ reason: '' })
    for (const bad of [null, undefined, 'x', [], {}, { observe_allowed: false }, { observe_allowed: 'true' }, { enabled: true }, { enabled: true, reason: 'x' }]) expect(R.cleanException(bad)).toBeNull()
    expect(R.cleanException({ observe_allowed: true, reason: 'r'.repeat(900) }).reason).toHaveLength(500)
  })

  it('the notice names the exception and the reason; an absent key shows none', () => {
    const n = R.exceptionNotice({ register_exception: { observe_allowed: true, reason: 'Pilot with the desk' } })
    expect(n.title).toBe('Tool register is not enforced on computers in observe mode')
    expect(n.text).toContain('Pilot with the desk')
    expect(R.exceptionNotice({ register_exception: { observe_allowed: true } }).text).toContain('not recorded a reason')
    expect(R.exceptionNotice({})).toBeNull()
    expect(R.exceptionNotice(null)).toBeNull()
    expect(R.exceptionNotice({ register_exception: { observe_allowed: false } })).toBeNull()
  })

  it('registerLocked: a registered page is locked unless the exception is signed', () => {
    const hit = { action: 'block' }
    expect(R.registerLocked({}, hit)).toBe(true)
    expect(R.registerLocked({}, null)).toBe(false)
    expect(R.registerLocked({ register_exception: { observe_allowed: true } }, hit)).toBe(false)
    expect(R.registerLocked({ register_exception: { enabled: true } }, hit)).toBe(true)
  })

  it('registerLockedFor (popup and worker): on the register with no signed exception', () => {
    const reg = { register_apps: { Claude: { action: 'warn' } } }
    expect(R.registerLockedFor(reg, 'claude', '')).toBe(true)
    expect(R.registerLockedFor(reg, 'chatgpt', '')).toBe(false)
    expect(R.registerLockedFor({ ...reg, register_exception: { observe_allowed: true } }, 'claude', '')).toBe(false)
    expect(R.registerLockedFor(null, 'claude', '')).toBe(false)
  })
})
