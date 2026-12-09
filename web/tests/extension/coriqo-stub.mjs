// A stub of Coriqo's side of sign-in and linking (OAuth with PKCE and rotating refresh tokens, userinfo,
// the device proof, enrolment), shared by the real-browser link tests. Coriqo's real side is private.
import http from 'node:http'
import { mkdirSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { REPO, pythonPath } from './env.mjs'
import { createHash, createPublicKey, verify as edVerify } from 'node:crypto'

// `grantDelayMs`: the enrolment grant (POST /v1/enroll/self) answers only after this long, as a slow Coriqo would.
export function stubCoriqo(seen, clients, { userinfo = { sub: 'u1', email: 'a@b.test', tenants: ['coriqo_msp_usa', 'coriqo_msp_uk'] }, deviceLimit = 1, grantDelayMs = 0, roleRequired = false } = {}) {
  const refreshes = { n: 0, live: new Set(), used: [] }
  const challenges = new Map()
  const keys = []
  const minted = new Map()
  const nonces = new Set()
  const proofs = []
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x')
    let raw = ''
    req.on('data', (c) => (raw += c))
    req.on('end', () => setTimeout(() => {
      seen.push(`${req.method} ${url.pathname}`)
      const json = (code, body) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }
      if (req.method === 'GET' && url.pathname === '/oauth/authorize') {
        if (url.searchParams.get('scope') !== 'devices:link') return json(400, { error: 'invalid_scope' })
        // Nobody signed in to Coriqo: its sign-in page shows and stays (a silent sign-in cannot finish).
        if (server.signedOut) { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<h1>Sign in to Coriqo</h1>') }
        clients.push(url.searchParams.get('client_id'))
        const code = 'c' + challenges.size
        challenges.set(code, url.searchParams.get('code_challenge'))
        const back = new URL(url.searchParams.get('redirect_uri'))
        back.searchParams.set('code', code)
        back.searchParams.set('state', url.searchParams.get('state'))
        res.writeHead(302, { location: back.toString() }); return res.end()
      }
      if (url.pathname === '/oauth/token') {
        const f = new URLSearchParams(raw)
        if (f.get('grant_type') === 'refresh_token') {
          // Rotating, one use each, as Coriqo's server does
          if (!refreshes.live.has(f.get('refresh_token'))) return json(400, { error: 'invalid_grant' })
          refreshes.live.delete(f.get('refresh_token'))
          refreshes.used.push(f.get('refresh_token'))
          const next = `rt_${refreshes.n++}`
          refreshes.live.add(next)
          return json(200, { access_token: 'at_1', token_type: 'Bearer', expires_in: 600, refresh_token: next })
        }
        const want = challenges.get(f.get('code'))
        const got = createHash('sha256').update(f.get('code_verifier') || '').digest('base64url')
        if (!want || want !== got) return json(400, { error: 'invalid_grant' })
        const rt = `rt_${refreshes.n++}`
        refreshes.live.add(rt)
        return json(200, { access_token: 'at_1', token_type: 'Bearer', expires_in: 600, refresh_token: rt })
      }
      if (url.pathname === '/oauth/userinfo') {
        if (req.headers.authorization !== 'Bearer at_1') return json(401, {})
        return json(200, userinfo)
      }
      if (url.pathname === '/v1/enroll/self/nonce') {
        if (req.headers.authorization !== 'Bearer at_1') return json(401, {})
        const n = `nonce${nonces.size}-x`
        nonces.add(n)
        return json(200, { nonce: n, expires_in: 60 })
      }
      if (url.pathname === '/v1/enroll/self') {
        if (req.headers.authorization !== 'Bearer at_1') return json(401, {})
        if (roleRequired) return json(403, { error: 'role_required', detail: 'Linking a computer needs the shield:manage role in this workspace.' })
        const b = JSON.parse(raw)
        // the device must prove it holds the key: a signature over the agreed bytes, with a one-time nonce
        const hex = Buffer.from(b.device_public_key, 'base64').toString('hex')
        const msg = Buffer.from(`coriqo-shield-link-v1\n${b.device_nonce}\n${req.headers['x-tenant-slug']}\n${hex}`)
        const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(hex, 'hex')])
        const ok = nonces.delete(b.device_nonce) && b.device_proof &&
          edVerify(null, msg, createPublicKey({ key: spki, format: 'der', type: 'spki' }), Buffer.from(b.device_proof, 'base64'))
        if (!ok) return json(400, { error: 'device_proof_invalid' })
        proofs.push(b.device_nonce)
        if (!keys.includes(b.device_public_key)) {
          if (keys.length >= deviceLimit) return json(402, { error: 'device_limit_reached', limit: deviceLimit, count: keys.length, upgrade_url: 'https://billing.test/add' })
          keys.push(b.device_public_key)
        }
        const tok = `cik_live_coriqo_msp_usa.${minted.size}`
        minted.set(tok, b.device_public_key)
        return json(200, { token: tok, device_index: keys.indexOf(b.device_public_key) + 1, device_limit: deviceLimit, billing_state: 'included' })
      }
      if (url.pathname === '/v1/enroll') {
        const b = JSON.parse(raw)
        if (minted.get(b.token) !== b.public_key) return json(404, { detail: 'invalid' })
        minted.delete(b.token)
        return json(200, { device_id: 'dev_1', tenant_slug: 'coriqo_msp_usa' })
      }
      json(404, {})
    }, req.method === 'POST' && url.pathname === '/v1/enroll/self' ? grantDelayMs : 0))
  })
  // `signedOut`: set true to make /oauth/authorize show a sign-in page instead of answering at once.
  return Object.assign(server, { proofs, refreshes, signedOut: false })
}

// Pairing needs the native host's one-time ticket (shield_native): register it for one test profile only,
// with the same scratch HOME as the Shield, so the ticket lands where that Shield looks. Returns the profile dir.
export function nativeHostProfile(dataDir, extId, prefix = 'profile') {
  const profile = path.join(os.tmpdir(), `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`)
  const launcher = path.join(dataDir, 'native-host')
  writeFileSync(launcher, `#!/bin/sh\nHOME=${JSON.stringify(dataDir)} PYTHONPATH=${JSON.stringify(process.env.PYTHONPATH || path.join(REPO, 'src'))} `
    + `exec ${JSON.stringify(pythonPath())} -m byoai.integrations.shield_native "$@"\n`, { mode: 0o755 })
  mkdirSync(path.join(profile, 'NativeMessagingHosts'), { recursive: true })
  writeFileSync(path.join(profile, 'NativeMessagingHosts', 'com.coriqo.shield.json'), JSON.stringify({
    name: 'com.coriqo.shield', description: 'test', path: launcher, type: 'stdio', allowed_origins: [`chrome-extension://${extId}/`] }))
  return profile
}
