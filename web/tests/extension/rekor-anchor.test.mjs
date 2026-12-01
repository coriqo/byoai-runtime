// @vitest-environment node
/**
 * Rekor anchoring of the receipt chain head (rekor-anchor.js): the head
 * builder, the gating, what the log request holds, the 409 path, the upload
 * of anchors with the daily counts, and that byoai's Python verifier accepts
 * what the extension builds. Offline: a fake Rekor, never the real log.
 */
import { describe, expect, it } from 'vitest'
import { createRequire } from 'node:module'
import { execFileSync } from 'node:child_process'
import { webcrypto } from 'node:crypto'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { REPO, pythonPath } from './env.mjs'

const EXT = path.join(REPO, 'src', 'byoai', 'browser_extension')
const req = createRequire(import.meta.url)
const A = req(path.join(EXT, 'rekor-anchor.js'))
const RECEIPTS = req(path.join(EXT, 'shield-receipts.js'))
const S = req(path.join(EXT, 'browser-sync.js'))
const subtle = webcrypto.subtle
const hex = (b) => Buffer.from(b).toString('hex')

async function browserKey() {
  const pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  const pk = hex(await subtle.exportKey('raw', pair.publicKey))
  const sign = async (bytes) => 'ed25519:' + Buffer.from(await subtle.sign({ name: 'Ed25519' }, pair.privateKey, bytes)).toString('base64')
  return { pk, sign, pair }
}

async function anchorKeyFake() {
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  return {
    spkiDer: new Uint8Array(await subtle.exportKey('spki', pair.publicKey)),
    sign: async (b) => A.p1363ToDer(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, b)),
    pair,
  }
}

async function chain(key, n) {
  let rows = []
  const deps = {
    get: async () => rows, set: async (r) => { rows = r }, sign: key.sign, publicKeyHex: async () => key.pk,
    subtle, now: () => 1764400000000, extVersion: () => '0.12.0',
  }
  for (let i = 0; i < n; i++) await RECEIPTS.record({ kind: 'block', app: 'chatgpt', rule_ids: ['aws_access_key'], tier: 'secret', chars: 10 + i }, deps)
  return rows
}

/* Answers like Rekor: 201 with {uuid: entry}, 409 + Location for a duplicate, GET by uuid. */
function fakeRekor({ status, conflict, wrongEntry } = {}) {
  const calls = []
  const entries = {}
  const fetchImpl = async (url, opts) => {
    calls.push({ url, opts })
    const json = (code, body, headers = {}) => ({ status: code, json: async () => body, headers: { get: (k) => headers[k.toLowerCase()] ?? null } })
    if (opts.method === 'GET') {
      const uuid = url.split('/').pop()
      return entries[uuid] ? json(200, { [uuid]: entries[uuid] }) : json(404, {})
    }
    if (status) return json(status, {})
    const request = JSON.parse(opts.body)
    const body = Buffer.from(JSON.stringify({ apiVersion: '0.0.1', kind: 'hashedrekord', spec: (wrongEntry || request).spec })).toString('base64')
    const uuid = 'ab'.repeat(32)
    entries[uuid] = { body, integratedTime: 1, logIndex: 7, logID: 'cd'.repeat(32),
      verification: { signedEntryTimestamp: 'AA==', inclusionProof: { logIndex: 7, treeSize: 9, rootHash: 'ee'.repeat(32), hashes: [], checkpoint: 'x' } } }
    if (conflict) return json(409, { code: 409 }, { location: `/api/v1/log/entries/${uuid}` })
    return json(201, { [uuid]: entries[uuid] })
  }
  return { fetchImpl, calls }
}

const GATE = { managed: undefined, choice: { on: true }, permission: true, consent: true, shield: false }

describe('device id and head', () => {
  it('device id is byoai.recorder.keys.derive_device_id', async () => {
    expect(A.base32(Buffer.from('foobar'))).toBe('MZXW6YTBOI')
    const raw = '11'.repeat(32)
    // python -c "from byoai.recorder.keys import derive_device_id; import base64; print(derive_device_id(base64.b64encode(bytes.fromhex('11'*32)).decode()))"
    const py = execFileSync(pythonPath(), ['-c', `import base64,sys; sys.path.insert(0, 'src'); from byoai.recorder.keys import derive_device_id; print(derive_device_id(base64.b64encode(bytes.fromhex('${raw}')).decode()))`], { cwd: REPO }).toString().trim()
    expect(await A.deviceIdFor(raw, subtle)).toBe(py)
  })

  it('the head names the newest receipt by seq and the hash the next prev would carry', async () => {
    const key = await browserKey()
    const rows = await chain(key, 3)
    const head = await A.headFor({ rows, deviceId: 'dev_X', now: 5, subtle })
    expect(Object.keys(head).sort()).toEqual(['at', 'device_id', 'head_hash', 'kind', 'seq'])
    expect(head).toMatchObject({ kind: 'byoai.receipt_head.v1', device_id: 'dev_X', seq: 2, at: 5 })
    expect(head.head_hash).toBe(hex(await subtle.digest('SHA-256', RECEIPTS.signedBytes(rows[2]))))
    expect(await A.headFor({ rows: [], deviceId: 'dev_X', now: 5, subtle })).toBe(null)
    const subject = await A.headSubject({ ...head, sig: 'ignored' }, subtle)
    expect(hex(subject)).toBe(hex(await subtle.digest('SHA-256', new TextEncoder().encode(RECEIPTS.canon(head)))))
  })

  it('DER encoding of an ECDSA signature verifies with the original raw form', async () => {
    const k = await anchorKeyFake()
    const der = await k.sign(new Uint8Array(32))
    expect(der[0]).toBe(0x30)
    expect(der[1]).toBe(der.length - 2)
    expect(() => A.p1363ToDer(new Uint8Array(10))).toThrow()
    const zeros = A.p1363ToDer(Uint8Array.from([...new Uint8Array(31), 0x80, ...new Uint8Array(31), 1]))
    expect(hex(zeros)).toBe('3007020200800201' + '01')
  })
})

describe('gating', () => {
  const st = { last_seq: 4, last_at: 1000, next_try_at: 0 }
  const day = A.EVERY_MS
  const go = (over = {}, state = st, now = 1000 + day, headSeq = 5) => A.decide({ ...GATE, ...over, headSeq, state, now })
  it('anchors only with the switch on, the permission, consent and no Shield', () => {
    expect(go()).toBe('go')
    expect(go({ managed: 'off' })).toBe('managed_off')
    expect(go({ choice: undefined })).toBe('off')
    expect(go({ choice: { on: false } })).toBe('off')
    expect(go({ managed: 'on', choice: undefined })).toBe('go')
    expect(go({ managed: 'on', choice: { on: false } })).toBe('go')
    expect(go({ managed: 'on', permission: false })).toBe('no_permission')
    expect(go({ managed: 'on', consent: false })).toBe('no_consent')
    expect(go({ permission: false })).toBe('no_permission')
    expect(go({ consent: false })).toBe('no_consent')
    expect(go({ shield: true })).toBe('shield')
  })
  it('at most daily, only when seq grew, and not during backoff', () => {
    expect(go({}, st, 1000 + day - 1)).toBe('later')
    expect(go({}, st, 1000 + day, 4)).toBe('same_seq')
    expect(go({}, st, 1000 + day, null)).toBe('nothing')
    expect(go({}, { ...st, next_try_at: 2000 + day })).toBe('backoff')
    expect(go({}, {}, 0, 0)).toBe('go')
  })
})

describe('one round', () => {
  async function round(over = {}) {
    const key = await browserKey()
    const ak = await anchorKeyFake()
    const rows = over.rows || await chain(key, 3)
    const rekor = fakeRekor(over.rekor)
    const out = await A.runOnce({
      rows, state: over.state, gate: { ...GATE, ...over.gate }, now: over.now ?? 1764400000000, subtle,
      publicKeyHex: async () => key.pk, signWithBrowserKey: key.sign, getAnchorKey: async () => ak, fetchImpl: rekor.fetchImpl,
    })
    return { out, rekor, key, ak, rows }
  }

  it('the request holds only the hash, the anchor signature and the anchor key', async () => {
    const { out, rekor, ak } = await round()
    expect(out.outcome).toBe('anchored')
    expect(rekor.calls).toHaveLength(1)
    const { url, opts } = rekor.calls[0]
    expect(url).toBe('https://rekor.sigstore.dev/api/v1/log/entries')
    expect(opts.credentials).toBe('omit')
    const body = JSON.parse(opts.body)
    expect(body).toEqual({ apiVersion: '0.0.1', kind: 'hashedrekord', spec: {
      data: { hash: { algorithm: 'sha256', value: body.spec.data.hash.value } },
      signature: { content: body.spec.signature.content, publicKey: { content: body.spec.signature.publicKey.content } } } })
    const subject = await A.headSubject(out.anchor.head, subtle)
    expect(body.spec.data.hash.value).toBe(hex(await subtle.digest('SHA-256', subject)))
    expect(Buffer.from(body.spec.signature.publicKey.content, 'base64').toString()).toBe(A.pemOf(ak.spkiDer))
    const flat = opts.body
    for (const leak of [out.anchor.head.device_id, out.anchor.head.head_hash, 'seq', 'chatgpt', 'dev_']) expect(flat).not.toContain(leak)
    expect(out.state).toMatchObject({ last_seq: 2, attempts: 0, last_error: null })
    expect(out.anchor.type).toBe('rekor_hashedrekord_v1')
    expect(out.anchor.rekor.uuid).toBe('ab'.repeat(32))
  })

  it('a gate that says no sends nothing', async () => {
    for (const gate of [{ permission: false }, { consent: false }, { shield: true }, { choice: { on: false } }, { managed: 'off' }]) {
      const { out, rekor } = await round({ gate })
      expect(out.outcome).not.toBe('anchored')
      expect(rekor.calls).toHaveLength(0)
    }
    const { out, rekor } = await round({ state: { last_seq: 2, last_at: 0 } })
    expect(out.outcome).toBe('same_seq')
    expect(rekor.calls).toHaveLength(0)
  })

  it('a failure backs off and never throws', async () => {
    const { out } = await round({ rekor: { status: 503 } })
    expect(out.outcome).toBe('retry')
    expect(out.state.attempts).toBe(1)
    expect(out.state.next_try_at).toBe(1764400000000 + 60000)
    const again = await round({ rekor: { status: 503 }, state: out.state, now: out.state.next_try_at })
    expect(again.out.state.next_try_at).toBe(out.state.next_try_at + 120000)
  })

  it('409: takes the existing entry when it is ours, refuses one that is not', async () => {
    const ok = await round({ rekor: { conflict: true } })
    expect(ok.out.outcome).toBe('anchored')
    expect(ok.rekor.calls.map((c) => c.opts.method)).toEqual(['POST', 'GET'])
    const other = { spec: { data: { hash: { algorithm: 'sha256', value: '00'.repeat(32) } }, signature: { content: 'AA==', publicKey: { content: 'AA==' } } } }
    const bad = await round({ rekor: { conflict: true, wrongEntry: other } })
    expect(bad.out.outcome).toBe('retry')
    expect(bad.out.state.last_error).toBe('rekor_not_our_entry')
  })

  it('anchors are capped, oldest first out', () => {
    let list = []
    for (let i = 0; i < A.MAX_ANCHORS + 3; i++) list = A.addAnchor(list, { i })
    expect(list).toHaveLength(A.MAX_ANCHORS)
    expect(list[0].i).toBe(3)
  })

  it('byoai\'s Python verifier accepts the anchor the extension builds', async () => {
    // The fake log here is tests/recorder/fake_rekor.py: it logs the extension's request and returns a full entry.
    const key = await browserKey()
    const ak = await anchorKeyFake()
    const rows = await chain(key, 4)
    let request
    const capture = async (url, opts) => { request = JSON.parse(opts.body); return { status: 503, json: async () => ({}) } }
    const first = await A.runOnce({ rows, state: {}, gate: GATE, now: 1764400000000, subtle, publicKeyHex: async () => key.pk,
      signWithBrowserKey: key.sign, getAnchorKey: async () => ak, fetchImpl: capture })
    expect(first.outcome).toBe('retry')
    const deviceId = await A.deviceIdFor(key.pk, subtle)
    const head = await A.headFor({ rows, deviceId, now: 1764400000000, subtle })
    head.sig = await key.sign(await A.headSubject(head, subtle))
    const binding = await A.makeBinding({ deviceId, publicKeyHex: key.pk, spkiDer: ak.spkiDer, sign: key.sign, subtle })
    // Ed25519 is deterministic: the head the round built is this head, so its request commits to it.
    const input = JSON.stringify({ rows, head, binding, request, pub: key.pk })
    const script = `
import base64, json, sys
sys.path.insert(0, 'src'); sys.path.insert(0, 'tests/recorder')
from fake_rekor import FakeRekor
from byoai.recorder.rekor_anchor import make_anchor
from byoai.recorder.receipts_verify import verify_receipts
d = json.load(sys.stdin)
rk = FakeRekor()
uuid, entry = rk.add(d['request'])
a = make_anchor({}, d['binding'], uuid, entry); del a['checkpoint']; a['head'] = d['head']
pub = base64.b64encode(bytes.fromhex(d['pub'])).decode()
good = verify_receipts(d['rows'], pinned_key=pub, rekor_anchors=[a], rekor_public_key_pem=rk.public_pem, require_rekor=True)
a['head']['seq'] = 2
bad = verify_receipts(d['rows'], pinned_key=pub, rekor_anchors=[a], rekor_public_key_pem=rk.public_pem, require_rekor=True)
print(json.dumps({'ok': good.ok, 'reasons': good.reasons, 'anchored': good.anchored, 'bad_ok': bad.ok}))
`
    const out = JSON.parse(execFileSync(pythonPath(), ['-c', script], { cwd: REPO, input }).toString())
    expect(out.reasons).toEqual([])
    expect(out).toMatchObject({ ok: true, anchored: 1, bad_ok: false })
  })
})

describe('upload with the daily counts', () => {
  const anchor = (at, uuid) => ({ type: 'rekor_hashedrekord_v1', head: { at }, binding: {}, rekor: { uuid } })
  const device = { base: 'https://coriqo.test', device_id: 'dev_1' }
  const sign = async () => 'ed25519:AA=='

  async function upload({ state = { policy_at: 1 }, all, answer }) {
    const sent = []
    const fetchImpl = async (url, opts) => { sent.push(JSON.parse(opts.body)); return { status: answer.status, json: async () => answer.body } }
    const r = await S.uploadOnce({ fetchImpl, sign, subtle, device, state, localCounts: { v: 1, days: {} }, tiers: {}, now: 1000,
      anchors: { all, ackedAt: state.anchors_acked_at } })
    return { ...r, sent }
  }

  it('anchors not yet acknowledged go as receipt_anchors and move the ack when accepted', async () => {
    const all = [anchor(10, 'a'), anchor(20, 'b')]
    const r = await upload({ all, answer: { status: 200, body: { receipt_anchors: { status: 'accepted' } } } })
    expect(r.sent[0].receipt_anchors.map((a) => a.rekor.uuid)).toEqual(['a', 'b'])
    expect(r.state.anchors_acked_at).toBe(20)
    const again = await upload({ state: r.state, all, answer: { status: 200, body: {} } })
    expect(again.outcome).toBe('nothing')
  })

  it('a refused anchors part is held for a day and the rest goes without it', async () => {
    const r = await upload({ all: [anchor(10, 'a')], answer: { status: 422, body: {} } })
    expect(r.outcome).toBe('retry')
    expect(r.state.anchors_hold_until).toBe(1000 + 24 * 3600 * 1000)
    const held = await upload({ state: r.state, all: [anchor(10, 'a')], answer: { status: 200, body: {} } })
    expect(held.outcome).toBe('nothing')
  })

  it('no anchors: the body has no receipt_anchors field and the batch id is unchanged', async () => {
    const a = await S.batchId({ deviceId: 'd', rows: [], sent: {}, subtle })
    expect(await S.batchId({ deviceId: 'd', rows: [], sent: {}, subtle, anchors: [] })).toBe(a)
    expect(await S.batchId({ deviceId: 'd', rows: [], sent: {}, subtle, anchors: [anchor(1, 'x')] })).not.toBe(a)
    expect('receipt_anchors' in S.batchBody({ deviceId: 'd', batchId: 'x', rows: [], now: 0 })).toBe(false)
  })
})

describe('manifest and managed schema', () => {
  const manifest = JSON.parse(readFileSync(path.join(EXT, 'manifest.json'), 'utf8'))
  const schema = JSON.parse(readFileSync(path.join(EXT, 'managed_schema.json'), 'utf8'))
  it('Rekor is an optional host permission only, never asked at install', () => {
    expect(manifest.optional_host_permissions).toContain(A.ORIGIN)
    expect(manifest.host_permissions).not.toContain(A.ORIGIN)
    expect(manifest.permissions).not.toContain(A.ORIGIN)
  })
  it('an administrator can force it on or off', () => {
    expect(schema.properties.rekor_anchor.enum).toEqual(['on', 'off'])
  })
  it('the worker loads the module after the receipts it reads', () => {
    const bg = readFileSync(path.join(EXT, 'background.js'), 'utf8')
    const line = bg.split('\n').find((l) => l.includes("'rekor-anchor.js'"))
    expect(line.indexOf('shield-receipts.js')).toBeLessThan(line.indexOf('rekor-anchor.js'))
    // The permission is requested from the Settings page's click handler, nowhere in the worker.
    expect(bg).not.toMatch(/permissions\.request/)
    expect(readFileSync(path.join(EXT, 'options.js'), 'utf8')).toMatch(/permissions\.request\(\{ origins: \[REKOR_ORIGIN\] \}\)/)
  })
})
