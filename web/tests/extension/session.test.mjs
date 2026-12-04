// Staying signed in: CoriqoLink.usableSession renews the session with Coriqo's rotating refresh token.
import { describe, expect, it } from 'vitest'
import { createRequire } from 'node:module'
import { REPO } from './env.mjs'
import path from 'node:path'

const L = createRequire(import.meta.url)(path.join(REPO, 'src/byoai/browser_extension/coriqo-link.js'))
const BASE = 'https://app.coriqo.io'

function store(init) {
  const data = { ...init }
  return {
    data,
    get: async (k) => (k in data ? { [k]: data[k] } : {}),
    set: async (o) => { Object.assign(data, o) },
    remove: async (k) => { for (const x of [].concat(k)) delete data[x] },
  }
}
const session = (o = {}) => ({ access_token: 'at_0', refresh_token: 'rt_0', base: BASE, client_id: L.CLIENT_ID,
  email: 'a@b.test', tenant_slug: 'acme_usa', expires_at: Date.now() + 10 * 60_000, ...o })
const reply = (status, body) => async () => ({ status, ok: status < 300, json: async () => body })
function counted(handler) {
  const calls = []
  const f = async (url, init) => { calls.push({ url, body: new URLSearchParams(init.body) }); return handler(url, init) }
  f.calls = calls
  return f
}
const noLocks = null

describe('usableSession', () => {
  it('returns a valid session without calling Coriqo', async () => {
    const st = store({ coriqo_session: session() })
    const f = counted(reply(500, {}))
    const got = await L.usableSession({ storage: st, fetchImpl: f, base: BASE, locks: noLocks })
    expect(got.reason).toBe('ok')
    expect(got.session.access_token).toBe('at_0')
    expect(f.calls.length).toBe(0)
  })

  it('renews near expiry and stores the rotated refresh token in one write', async () => {
    const st = store({ coriqo_session: session({ expires_at: Date.now() + 60_000 }) })
    const f = counted(reply(200, { access_token: 'at_1', refresh_token: 'rt_1', expires_in: 600 }))
    const got = await L.usableSession({ storage: st, fetchImpl: f, base: BASE, locks: noLocks })
    expect(got.reason).toBe('refreshed')
    expect(f.calls[0].url).toBe(`${BASE}/oauth/token`)
    expect(f.calls[0].body.get('grant_type')).toBe('refresh_token')
    expect(f.calls[0].body.get('refresh_token')).toBe('rt_0')
    expect(f.calls[0].body.get('client_id')).toBe(L.CLIENT_ID)
    expect(st.data.coriqo_session).toMatchObject({ access_token: 'at_1', refresh_token: 'rt_1', email: 'a@b.test' })
    expect(st.data.coriqo_session.expires_at).toBeGreaterThan(Date.now() + 9 * 60_000)
  })

  it('clears the session with a reason when Coriqo refuses (invalid_grant)', async () => {
    const st = store({ coriqo_session: session({ expires_at: 1 }) })
    const got = await L.usableSession({ storage: st, fetchImpl: reply(400, { error: 'invalid_grant' }), base: BASE, locks: noLocks })
    expect(got).toEqual({ session: null, reason: 'ended' })
    expect(st.data.coriqo_session).toBeUndefined()
    expect(st.data[L.ENDED_KEY].reason).toBe('refused')
  })

  it('keeps the session on a network error and tries again next time', async () => {
    const st = store({ coriqo_session: session({ expires_at: 1 }) })
    const got = await L.usableSession({ storage: st, fetchImpl: async () => { throw new TypeError('offline') }, base: BASE, locks: noLocks })
    expect(got.reason).toBe('offline')
    expect(got.stale).toBe(true)
    expect(st.data.coriqo_session.refresh_token).toBe('rt_0')
    expect(st.data[L.ENDED_KEY]).toBeUndefined()
    const again = await L.usableSession({ storage: st, fetchImpl: reply(200, { access_token: 'at_2', refresh_token: 'rt_2', expires_in: 600 }), base: BASE, locks: noLocks })
    expect(again.reason).toBe('refreshed')
  })

  it('a 5xx is not a sign-out', async () => {
    const st = store({ coriqo_session: session({ expires_at: 1 }) })
    const got = await L.usableSession({ storage: st, fetchImpl: reply(503, { error: 'temporarily_unavailable' }), base: BASE, locks: noLocks })
    expect(got.reason).toBe('offline')
    expect(st.data.coriqo_session).toBeDefined()
  })

  it('single-flight: concurrent callers share one refresh', async () => {
    const st = store({ coriqo_session: session({ expires_at: 1 }) })
    const f = counted(async () => { await new Promise((r) => setTimeout(r, 20)); return reply(200, { access_token: 'at_1', refresh_token: 'rt_1', expires_in: 600 })() })
    const [a, b, c] = await Promise.all([1, 2, 3].map(() => L.usableSession({ storage: st, fetchImpl: f, base: BASE, locks: noLocks })))
    expect(f.calls.length).toBe(1)
    expect([a, b, c].every((x) => x.session.access_token === 'at_1')).toBe(true)
  })

  it('across pages: a renewal finished by another holder of the lock is not repeated', async () => {
    const st = store({ coriqo_session: session({ expires_at: 1 }) })
    const f = counted(reply(200, { access_token: 'at_9', refresh_token: 'rt_9', expires_in: 600 }))
    // The lock is held by "another page" that renews first; ours then finds a fresh session.
    const locks = { request: async (_n, fn) => { st.data.coriqo_session = session({ access_token: 'at_x', refresh_token: 'rt_x' }); return fn() } }
    const got = await L.usableSession({ storage: st, fetchImpl: f, base: BASE, locks })
    expect(got.reason).toBe('ok')
    expect(got.session.access_token).toBe('at_x')
    expect(f.calls.length).toBe(0)
  })

  it('sends the refresh token only to the Coriqo it came from', async () => {
    const st = store({ coriqo_session: session({ expires_at: 1 }) })
    const f = counted(reply(200, {}))
    const got = await L.usableSession({ storage: st, fetchImpl: f, base: 'https://evil.test', locks: noLocks })
    expect(got.reason).toBe('ended')
    expect(f.calls.length).toBe(0)
  })

  it('an expired session with no refresh token runs out quietly, as before', async () => {
    const st = store({ coriqo_session: session({ expires_at: 1, refresh_token: undefined }) })
    const got = await L.usableSession({ storage: st, fetchImpl: reply(500, {}), base: BASE, locks: noLocks })
    expect(got).toEqual({ session: null, reason: 'expired' })
    expect(st.data[L.ENDED_KEY]).toBeUndefined()
  })

  it('renewAt is two minutes before expiry, null without a refresh token', () => {
    expect(L.renewAt({ refresh_token: 'r', expires_at: 1_000_000 })).toBe(1_000_000 - L.RENEW_MARGIN_MS)
    expect(L.renewAt({ expires_at: 1_000_000 })).toBeNull()
  })
})

const withoutAccess = (s) => { const rest = { ...s }; delete rest.access_token; return rest }

describe('a session kept with only its refresh token (after a link)', () => {
  it('dropAccessToken keeps the refresh token, email and workspace, and drops the access token', async () => {
    const st = store({ coriqo_session: session() })
    expect(await L.dropAccessToken(st, noLocks)).toBe(true)
    expect(st.data.coriqo_session.access_token).toBeUndefined()
    expect(st.data.coriqo_session).toMatchObject({ refresh_token: 'rt_0', email: 'a@b.test', tenant_slug: 'acme_usa' })
    const none = store({ coriqo_session: session({ refresh_token: undefined }) })
    expect(await L.dropAccessToken(none, noLocks)).toBe(false) // nothing to renew with: left as it is
    expect(none.data.coriqo_session.access_token).toBe('at_0')
  })

  it('reads as signed in without calling Coriqo when no token is needed', async () => {
    const kept = withoutAccess(session())
    const st = store({ coriqo_session: kept })
    const f = counted(reply(500, {}))
    const got = await L.usableSession({ storage: st, fetchImpl: f, base: BASE, locks: noLocks })
    expect(got.reason).toBe('ok')
    expect(got.session.email).toBe('a@b.test')
    expect(f.calls.length).toBe(0)
  })

  it('renews on demand when a token is needed, and stores the result still without the access token', async () => {
    const kept = withoutAccess(session())
    const st = store({ coriqo_session: kept })
    const f = counted(reply(200, { access_token: 'at_1', refresh_token: 'rt_1', expires_in: 600 }))
    const got = await L.usableSession({ storage: st, fetchImpl: f, base: BASE, locks: noLocks, needToken: true })
    expect(got.reason).toBe('refreshed')
    expect(got.session.access_token).toBe('at_1')
    expect(f.calls[0].body.get('refresh_token')).toBe('rt_0')
    expect(st.data.coriqo_session.access_token).toBeUndefined()
    expect(st.data.coriqo_session.refresh_token).toBe('rt_1')
  })

  it('the worker\'s timed renewal keeps it without the access token', async () => {
    const kept = withoutAccess(session({ expires_at: Date.now() + 60_000 }))
    const st = store({ coriqo_session: kept })
    const f = counted(reply(200, { access_token: 'at_1', refresh_token: 'rt_1', expires_in: 600 }))
    expect((await L.usableSession({ storage: st, fetchImpl: f, base: BASE, locks: noLocks })).reason).toBe('refreshed')
    expect(st.data.coriqo_session.access_token).toBeUndefined()
    expect(L.renewAt(st.data.coriqo_session)).toBeGreaterThan(Date.now())
  })
})
