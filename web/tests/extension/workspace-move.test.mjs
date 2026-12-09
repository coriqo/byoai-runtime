/**
 * Moving a browser linked on its own from workspace A to workspace B (coriqo feat/shield-monitoring-seats):
 * ask first, then A gives up its place (POST /v1/enroll/self/release, signed over a one-time nonce with this
 * browser's key), then link in B as usual with a fresh key. Someone else's computer in A (409) is never moved.
 */
import { describe, expect, it, beforeEach, afterEach } from 'vitest'
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import { webcrypto } from 'node:crypto'
import path from 'node:path'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const req = createRequire(import.meta.url)
const S = req(path.join(EXT, 'browser-sync.js'))
const L = req(path.join(EXT, 'coriqo-link.js'))
const J = req(path.join(EXT, 'link-job.js'))
const read = (f) => readFileSync(path.join(EXT, f), 'utf8')
const HOUR = 60 * 60 * 1000
const A = 'coriqo_msp_uk'
const B = 'coriqo_msp_usa'
const OLD_KEY = 'ab'.repeat(32)
const NEW_KEY = 'cd'.repeat(32)

describe('the release message and route', () => {
  it('signs exactly "coriqo-shield-release-v1\\n{nonce}\\n{A}\\n{pubkey hex}" and refuses bad parts', () => {
    expect(new TextDecoder().decode(S.releaseMessage('17.abcdef01.' + 'e'.repeat(64), A, OLD_KEY)))
      .toBe(`coriqo-shield-release-v1\n17.abcdef01.${'e'.repeat(64)}\n${A}\n${OLD_KEY}`)
    expect(() => S.releaseMessage('a\nb', A, OLD_KEY)).toThrow('bad_nonce')
    expect(() => S.releaseMessage('n', 'Bad Slug', OLD_KEY)).toThrow('bad_tenant')
    expect(() => S.releaseMessage('n', A, 'AB')).toThrow('bad_key')
  })
  it('maps every answer to one word', async () => {
    const rel = (status, body) => L.requestRelease({ fetchImpl: async () => ({ status, ok: status < 300, json: async () => body }),
      base: 'https://app.coriqo.io', accessToken: 't', tenant: B, fromSlug: A, publicKeyHex: OLD_KEY, nonce: 'n', signatureHex: '00' })
    expect(await rel(200, { released: true, from_workspace: A, device_index: 2 })).toEqual({ ok: true, outcome: 'released', fromWorkspace: A, deviceIndex: 2 })
    expect(await rel(200, { released: false, reason: 'not_held' })).toEqual({ ok: true, outcome: 'not_held' })
    expect(await rel(404, {})).toEqual({ ok: true, outcome: 'not_linked' })
    expect(await rel(409, { error: 'held_by_someone_else' })).toEqual({ ok: false, reason: 'held_by_someone_else' })
    expect(await rel(409, { detail: { error: 'held_by_someone_else' } })).toEqual({ ok: false, reason: 'held_by_someone_else' })
    expect(await rel(400, { error: 'device_proof_invalid' })).toEqual({ ok: false, reason: 'device_proof_invalid' })
    expect(await rel(503, { error: 'device_proof_unavailable' })).toMatchObject({ ok: false, reason: 'retry' })
    expect(await rel(401, {})).toEqual({ ok: false, reason: 'signed_out' })
  })
})

describe('moving with the link job', () => {
  let store, requests, worker, answers
  const realFetch = globalThis.fetch
  afterEach(() => { globalThis.fetch = realFetch })
  beforeEach(() => {
    store = {
      coriqo_session: { access_token: 'tokB', refresh_token: 'rt', expires_at: Date.now() + 10 * HOUR, tenant_slug: B },
      coriqo_link: { tenant: A, device_id: 'dev-a', kind: 'browser', at: 1 },
      coriqo_browser_device: { base: 'https://app.coriqo.io', device_id: 'dev-a', tenant: A },
    }
    requests = []
    worker = []
    answers = {}
  })
  const chrome = () => ({
    runtime: { getManifest: () => ({ version: '9.9.9' }) },
    storage: {
      managed: { get: async () => ({}) },
      local: {
        get: async (keys) => {
          const list = keys == null ? Object.keys(store) : [].concat(keys)
          return Object.fromEntries(list.filter((k) => k in store).map((k) => [k, store[k]]))
        },
        set: async (o) => { Object.assign(store, JSON.parse(JSON.stringify(o))) },
        remove: async (keys) => { for (const k of [].concat(keys)) delete store[k] },
      },
    },
  })
  async function run(opts = {}) {
    const fetchImpl = async (url, init) => {
      const p = new URL(url).pathname
      requests.push({ path: p, headers: init?.headers || {}, body: init?.body ? JSON.parse(init.body) : null })
      const queue = answers[p]
      const a = (Array.isArray(queue) ? queue.shift() : queue)
        ?? (p.endsWith('/nonce') ? { status: 200, body: { nonce: `n${requests.length}`, expires_in: 60 } }
          : { status: 200, body: { token: 'tok', device_index: 1, device_limit: 3, monitoring: 'on' } })
      return { status: a.status, ok: a.status >= 200 && a.status < 300, json: async () => a.body }
    }
    globalThis.fetch = fetchImpl
    let key = OLD_KEY
    const deps = {
      chrome: chrome(), fetch: fetchImpl, crypto: webcrypto, platform: 'MacIntel',
      policyEnabled: async () => true,
      checkServer: async () => ({ state: 'unreachable', endpoint: 'http://127.0.0.1:7323/api/browser' }),
      pairSecret: async () => null,
      browser: async (m) => {
        worker.push(m.type)
        if (m.type === 'agent.browserReleaseProof') return { public_key_hex: key, signature_hex: 'aa'.repeat(64) }
        if (m.type === 'agent.browserReleased') { key = NEW_KEY; delete store.coriqo_browser_device; return { ok: true } }
        if (m.type === 'agent.browserKey') return { public_key_hex: key }
        if (m.type === 'agent.browserProof') return { public_key_hex: key, signature: 'ed25519:s' }
        if (m.type === 'agent.browserRedeem') { store.coriqo_browser_device = { device_id: 'dev-b', tenant: B }; return { ok: true } }
        return null
      },
    }
    return J.run(deps, { base: 'https://app.coriqo.io', tenant: B, ...opts })
  }
  const paths = () => requests.map((r) => r.path)

  it('asks first: "Move this computer from A to B?", and sends nothing', async () => {
    const r = await run()
    expect(r).toEqual({ ok: false, code: 'move', from: A, to: B, text: 'Move this computer from Coriqo MSP, United Kingdom to Coriqo MSP, United States?' })
    expect(requests).toEqual([])
    expect(worker).toEqual([])
    expect(store[J.JOB_KEY]).toMatchObject({ state: 'ask', code: 'move', from: A, to: B })
    expect(store.coriqo_link.tenant).toBe(A) // nothing changed
  })
  it('on yes: A releases (signed, with B\'s sign-in), then B links with a fresh key', async () => {
    answers['/v1/enroll/self/release'] = { status: 200, body: { released: true, from_workspace: A, device_index: 2 } }
    const r = await run({ move: true })
    expect(paths()).toEqual(['/v1/enroll/self/release/nonce', '/v1/enroll/self/release', '/v1/enroll/self/nonce', '/v1/enroll/self'])
    const [nonceReq, releaseReq, , enrol] = requests
    for (const q of [nonceReq, releaseReq]) {
      expect(q.headers.authorization).toBe('Bearer tokB')
      expect(q.headers['x-tenant-slug']).toBe(B)
    }
    expect(nonceReq.body).toEqual({ from_slug: A })
    expect(releaseReq.body).toEqual({ from_slug: A, device_public_key: OLD_KEY, device_nonce: 'n1', device_proof: 'aa'.repeat(64) })
    expect(worker).toEqual(['agent.browserReleaseProof', 'agent.browserReleased', 'agent.browserKey', 'agent.browserProof', 'agent.browserRedeem'])
    expect(enrol.body.device_public_key).toBe(NEW_KEY) // the released key is revoked in A: B gets a new one
    expect(r.ok).toBe(true)
    expect(store.coriqo_link).toMatchObject({ tenant: B, device_id: 'dev-b', kind: 'browser' })
  })
  it('A\'s place already lapsed (not_held): carries on and links in B', async () => {
    answers['/v1/enroll/self/release'] = { status: 200, body: { released: false, reason: 'not_held' } }
    const r = await run({ move: true })
    expect(r.ok).toBe(true)
    expect(worker).toContain('agent.browserReleased')
  })
  it('not linked in A (404): nothing to release, links in B with the same key', async () => {
    answers['/v1/enroll/self/release'] = { status: 404, body: {} }
    const r = await run({ move: true })
    expect(r.ok).toBe(true)
    expect(worker).not.toContain('agent.browserReleased')
    expect(requests.at(-1).body.device_public_key).toBe(OLD_KEY)
  })
  it('someone else linked it in A (409): says A\'s admin must remove it, and links nothing', async () => {
    answers['/v1/enroll/self/release'] = { status: 409, body: { error: 'held_by_someone_else' } }
    const r = await run({ move: true })
    expect(r).toEqual({ ok: false, code: 'held', from: A, to: B, text: L.heldText(A) })
    expect(r.text).toMatch(/An administrator of Coriqo MSP, United Kingdom must remove it/)
    expect(paths()).not.toContain('/v1/enroll/self')
    expect(worker).not.toContain('agent.browserReleased')
    expect(store.coriqo_link.tenant).toBe(A)
  })
  it('a 503 (proof check unavailable) is tried once more with a fresh nonce', async () => {
    answers['/v1/enroll/self/release'] = [{ status: 503, body: { error: 'device_proof_unavailable' } }, { status: 200, body: { released: true } }]
    const r = await run({ move: true })
    expect(r.ok).toBe(true)
    expect(paths().filter((p) => p === '/v1/enroll/self/release/nonce')).toHaveLength(2)
  })
  it('B\'s sign-in refused (401): back to sign in, nothing moved', async () => {
    answers['/v1/enroll/self/release/nonce'] = { status: 401, body: {} }
    const r = await run({ move: true })
    expect(r.code).toBe('sign_in')
    expect(store.coriqo_link.tenant).toBe(A)
  })
  it('moved into B without a monitoring seat: connected, local-only, not an error', async () => {
    answers['/v1/enroll/self/release'] = { status: 200, body: { released: true } }
    answers['/v1/enroll/self'] = { status: 200, body: { token: 'tok', device_index: 4, device_limit: null, monitoring: 'off', seats_used: 3, seats_licensed: 3, can_upgrade: false } }
    const r = await run({ move: true })
    expect(r).toMatchObject({ ok: true, monitoring: 'off', text: L.linkedNotMonitoredText(B) })
    expect(store[L.MONITORING_KEY]).toMatchObject({ state: 'off' })
  })
  it('no move when the link is already in B, or Coriqo removed it from A', async () => {
    store.coriqo_link.tenant = B
    store.coriqo_browser_device.tenant = B
    expect(await run()).toMatchObject({ ok: true })
    store.coriqo_link = { tenant: A, kind: 'browser' }
    store.coriqo_browser_device = { tenant: A }
    store.coriqo_browser_state = { stopped: 'disconnected' }
    store.coriqo_session = { access_token: 'tokB', refresh_token: 'rt', expires_at: Date.now() + 10 * HOUR, tenant_slug: B }
    requests = []
    expect(await run()).toMatchObject({ ok: true })
    expect(paths()).not.toContain('/v1/enroll/self/release')
  })
})

describe('the sign-in page and worker carry the move', () => {
  it('asks with Move / Keep, and the worker signs and forgets the released key', () => {
    expect(read('login.html')).toContain('id="move-yes"')
    expect(read('login.js')).toContain("case 'move':")
    expect(read('background.js')).toContain("case 'agent.browserReleaseProof'")
    expect(read('background.js')).toMatch(/case 'agent.browserReleased'[\s\S]{0,400}K\.forget\(\)/)
  })
})
