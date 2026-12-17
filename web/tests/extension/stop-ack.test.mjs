/**
 * Stop acknowledgement (ESP-5), extension side: the browser tells Coriqo which policy version it works under, once
 * per version, as `stop_ack: {policy_version, applied_at}` in its own upload. Never text, never a list.
 */
import { describe, expect, it } from 'vitest'
import { createRequire } from 'node:module'
import { webcrypto } from 'node:crypto'
import path from 'node:path'
import { REPO } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const S = createRequire(import.meta.url)(path.join(EXT, 'browser-sync.js'))
const subtle = webcrypto.subtle
const DEVICE = { base: 'https://app.coriqo.io', device_id: 'dev-123' }
const T0 = Date.UTC(2026, 11, 16, 12, 0, 0)
const sign = async () => 'ed25519:sig'

function coriqo(answers) {
  const calls = []
  const fetchImpl = async (url, init) => {
    calls.push({ url: url.replace(DEVICE.base, ''), body: JSON.parse(init.body) })
    const a = answers.shift() ?? { status: 200, body: { accepted: 0, duplicates: 0 } }
    if (a.throws) throw new TypeError('offline')
    return { status: a.status, ok: a.status >= 200 && a.status < 300, json: async () => a.body, headers: { get: (k) => (a.headers || {})[k] ?? null } }
  }
  return { calls, fetchImpl }
}
const ack = async (answers, state, now = T0) => {
  const c = coriqo(answers)
  const r = await S.stopAckOnce({ fetchImpl: c.fetchImpl, sign, subtle, device: DEVICE, state, now })
  return { ...r, calls: c.calls }
}
const ready = (o = {}) => ({ policy_at: T0, policy_version: 4, policy_device_id: DEVICE.device_id, ...o })

describe('stopAckOnce', () => {
  it('sends the version with two fields and a frozen batch id, then never again', async () => {
    const r = await ack([{ status: 200, body: { stop_ack: { status: 'accepted' } } }], ready())
    expect(r.outcome).toBe('ok')
    const [call] = r.calls
    expect(call.url).toBe('/v1/shield/events')
    expect(Object.keys(call.body.stop_ack).sort()).toEqual(['applied_at', 'policy_version'])
    expect(call.body).toMatchObject({ level: 'daily', daily: [], stop_ack: { policy_version: 4 } })
    expect(call.body.batch_id).toMatch(/^[0-9a-f]{32}$/)
    expect(call.body.stop_ack.applied_at.length).toBeLessThanOrEqual(40)
    expect(r.state).toMatchObject({ stop_acked_version: 4, stop_ack_pending: null, stop_ack_outcome: 'accepted' })
    const again = await ack([], r.state, T0 + 3600_000)       // a restart or a later round, same version
    expect(again.outcome).toBe('nothing')
    expect(again.calls).toEqual([])
  })

  it('a lost reply keeps the acknowledgement and resends the same batch id and applied_at', async () => {
    const first = await ack([{ throws: true }], ready())
    expect(first.outcome).toBe('retry')
    expect(first.state.stop_ack_pending).toMatchObject({ version: 4 })
    const second = await ack([{ status: 200, body: {} }], first.state, T0 + 3600_000)
    expect(second.calls[0].body.batch_id).toBe(first.state.stop_ack_pending.batch_id)
    expect(second.calls[0].body.stop_ack.applied_at).toBe(first.state.stop_ack_pending.applied_at)
    expect(second.state.stop_acked_version).toBe(4)
  })

  it('only a 422 ends the acknowledgement; every other refusal keeps it pending with the same batch id', async () => {
    const r422 = await ack([{ status: 422, body: { error: 'schema' } }], ready())
    expect(r422.outcome).toBe('refused')
    expect(r422.state).toMatchObject({ stop_acked_version: 4, stop_ack_pending: null })
    for (const status of [429, 408, 401, 403, 500, 503]) {
      const r = await ack([{ status, body: null }], ready())
      expect(r.outcome, String(status)).toBe('retry')
      expect(r.state.stop_acked_version, String(status)).toBeUndefined()
      const again = await ack([{ status: 200, body: {} }], r.state, T0 + 3600_000)
      expect(again.calls[0].body.batch_id, String(status)).toBe(r.state.stop_ack_pending.batch_id)
      expect(again.state.stop_acked_version, String(status)).toBe(4)
    }
  })

  it('honours Retry-After (capped at 6 hours) and sends nothing before it', async () => {
    const r = await ack([{ status: 429, body: null, headers: { 'retry-after': '7200' } }], ready())
    expect(r.state.stop_ack_retry_at).toBe(T0 + 7200_000)
    const early = await ack([], r.state, T0 + 3600_000)
    expect(early.outcome).toBe('later')
    expect(early.calls).toEqual([])
    const capped = await ack([{ status: 503, body: null, headers: { 'retry-after': '999999' } }], ready())
    expect(capped.state.stop_ack_retry_at).toBe(T0 + 6 * 3600_000)
    const due = await ack([{ status: 200, body: {} }], r.state, T0 + 7200_000)
    expect(due.outcome).toBe('ok')
  })

  it('a level mismatch is retried at the level Coriqo assigned, with the same batch id', async () => {
    const r = await ack([{ status: 409, body: { error: 'level_mismatch', assigned: 'events' } },
      { status: 200, body: { stop_ack: { status: 'accepted' } } }], ready())
    expect(r.outcome).toBe('ok')
    expect(r.calls.map((c) => c.body.level)).toEqual(['daily', 'events'])
    expect(r.calls[1].body.batch_id).toBe(r.calls[0].body.batch_id)
    expect(r.state).toMatchObject({ stop_acked_version: 4, stop_ack_level: 'events' })
  })

  it('a mismatch to seal (sharing off) keeps the acknowledgement and waits', async () => {
    const r = await ack([{ status: 409, body: { error: 'level_mismatch', assigned: 'seal' } }], ready())
    expect(r.outcome).toBe('retry')
    expect(r.calls).toHaveLength(1)
    expect(r.state.stop_ack_pending).toMatchObject({ version: 4 })
    expect(r.state.stop_ack_retry_at).toBe(T0 + 6 * 3600_000)
  })

  it('applied_at is when the version was first seen, not the first attempt', async () => {
    const seen = '2026-12-16T09:00:00Z'
    const r = await ack([{ throws: true }], ready({ policy_version_at: seen }))
    expect(r.state.stop_ack_pending.applied_at).toBe(seen)
    const again = await ack([{ status: 200, body: {} }], r.state, T0 + 3600_000)
    expect(again.calls[0].body.stop_ack.applied_at).toBe(seen)
  })

  it('uploadOnce records when a policy version is first seen, and keeps it while the version stands', async () => {
    const answers = () => coriqo([{ status: 200, body: { changed: true, envelope: { document: { version: 6 } } } }])
    const first = answers()
    const a = await S.uploadOnce({ fetchImpl: first.fetchImpl, sign, subtle, device: DEVICE, state: {}, localCounts: { v: 1, days: {} }, tiers: {}, now: T0, save: async () => {} })
    expect(a.state).toMatchObject({ policy_version: 6, policy_version_at: new Date(T0).toISOString().replace('.000Z', 'Z') })
    const second = answers()
    const b = await S.uploadOnce({ fetchImpl: second.fetchImpl, sign, subtle, device: DEVICE, state: { ...a.state, policy_at: null }, localCounts: { v: 1, days: {} }, tiers: {}, now: T0 + 7200_000, save: async () => {} })
    expect(b.state.policy_version_at).toBe(a.state.policy_version_at)
  })

  it('a newer version replaces a waiting older one', async () => {
    const waiting = { ...ready(), stop_ack_pending: { version: 3, applied_at: '2026-12-16T11:00:00Z', batch_id: 'a'.repeat(32) } }
    const r = await ack([{ status: 200, body: {} }], waiting)
    expect(r.calls[0].body.stop_ack.policy_version).toBe(4)
    expect(r.calls[0].body.batch_id).not.toBe('a'.repeat(32))
  })

  it('sends nothing before a policy answer, without a version, while stopped or paused', async () => {
    for (const s of [{ policy_version: 4 }, ready({ policy_version: null }), ready({ stopped: 'admin_off' }), ready({ paused: 'not_licensed' })]) {
      const r = await ack([], s)
      expect(r.outcome).toBe('nothing')
      expect(r.calls).toEqual([])
    }
  })

  it('an acknowledged older version does not block a newer one', async () => {
    const r = await ack([{ status: 200, body: {} }], ready({ policy_version: 5, stop_acked_version: 4 }))
    expect(r.calls[0].body.stop_ack.policy_version).toBe(5)
    expect(r.state.stop_acked_version).toBe(5)
  })

  it('a version read, or acknowledged, under another enrolment is never sent for this one', async () => {
    const other = await ack([], ready({ policy_device_id: 'dev-old' }))
    expect(other.outcome).toBe('nothing')
    expect(other.calls).toEqual([])
    // Acknowledged as the old device: the new one still owes its own acknowledgement.
    const r = await ack([{ status: 200, body: {} }], ready({ stop_acked_version: 9, stop_ack_device_id: 'dev-old',
      stop_ack_pending: { version: 4, applied_at: '2026-12-01T00:00:00Z', batch_id: 'b'.repeat(32) } }))
    expect(r.calls).toHaveLength(1)
    expect(r.calls[0].body.batch_id).not.toBe('b'.repeat(32))
    expect(r.state).toMatchObject({ stop_acked_version: 4, stop_ack_device_id: DEVICE.device_id })
  })

  it('state from before policy_device_id existed is bound to this device, so an upgraded install acknowledges once', async () => {
    const r = await ack([{ status: 200, body: {} }], { policy_at: T0, policy_version: 3 })
    expect(r.calls).toHaveLength(1)
    expect(r.calls[0].body.stop_ack.policy_version).toBe(3)
    expect(r.state).toMatchObject({ policy_device_id: DEVICE.device_id, stop_acked_version: 3 })
    // ... but not when the state already carries another device's mark.
    const foreign = await ack([], { policy_at: T0, policy_version: 3, stop_ack_device_id: 'dev-old' })
    expect(foreign.outcome).toBe('nothing')
  })
})

describe('have_version across enrolments', () => {
  const policyCall = async (state) => {
    const c = coriqo([{ status: 200, body: { changed: false, version: 3 } }])
    await S.uploadOnce({ fetchImpl: c.fetchImpl, sign, subtle, device: DEVICE, state, localCounts: { v: 1, days: {} }, tiers: {}, now: T0, save: async () => {} })
    return c.calls.find((x) => x.url === '/v1/shield/policy').body
  }
  it('offers the stored version only when it was read under this device', async () => {
    expect((await policyCall({ policy_version: 3, policy_device_id: DEVICE.device_id })).have_version).toBe(3)
    expect((await policyCall({ policy_version: 3, policy_device_id: 'dev-old' })).have_version).toBeUndefined()
    expect((await policyCall({ policy_version: 3, stop_ack_device_id: 'dev-old' })).have_version).toBeUndefined()
  })
  it('an install from before the binding existed still offers its version', async () => {
    expect((await policyCall({ policy_version: 3 })).have_version).toBe(3)
  })
})
