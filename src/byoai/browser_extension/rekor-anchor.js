/**
 * Anchors the head of this browser's receipt chain (shield-receipts.js) in
 * Sigstore's public Rekor log, for a browser with no Shield app on the
 * computer (with Shield, Shield anchors its own seal chain). Format and
 * checks: docs/extension-receipts.md "Rekor anchors"; verifier:
 * byoai.recorder.receipts_verify.verify_receipt_anchor.
 *
 * Off unless the person switches it on in Settings, which asks for the
 * optional host permission for https://rekor.sigstore.dev/* (never at
 * install). An administrator can force it off (managed `rekor_anchor: "off"`).
 * At most once a day, only when the chain grew, and only while capture is on.
 * A failure is retried with backoff and never blocks anything else.
 *
 * What goes to the log is the hashedrekord entry and nothing more: sha256 of
 * the head's 32 bytes, an ECDSA P-256 signature over them by this browser's
 * anchor key, and that anchor public key. The head itself (device id, seq,
 * hash, time) stays in the extension.
 *
 * The anchor key is a separate ECDSA P-256 WebCrypto key, created
 * non-extractable and kept as a CryptoKey in its own IndexedDB. The browser's
 * Ed25519 key (browser-key.js) binds it with the same statement Shield uses
 * (byoai.recorder.rekor_anchor.binding_statement).
 */
;(function (root) {
  'use strict'
  var R = typeof module !== 'undefined' && module.exports ? require('./shield-receipts.js') : root.ShieldReceipts

  const REKOR_URL = 'https://rekor.sigstore.dev'
  const ORIGIN = 'https://rekor.sigstore.dev/*'
  const HEAD_KIND = 'byoai.receipt_head.v1'
  const ANCHOR_TYPE = 'rekor_hashedrekord_v1'
  const BINDING_KIND = 'byoai.rekor_anchor_binding.v1'
  const BINDING_PREFIX = 'byoai-rekor-anchor-key-v1\n'
  const ANCHORS_KEY = 'receipt_anchors'
  const STATE_KEY = 'receipt_anchor_state'
  const CHOICE_KEY = 'rekor_anchor_choice'
  const EVERY_MS = 24 * 3600 * 1000
  const BACKOFF_BASE_MS = 60 * 1000
  const BACKOFF_MAX_MS = 6 * 3600 * 1000
  const MAX_ANCHORS = 60
  const DEVICE_ID_LEN = 26 // byoai.recorder.keys._DEVICE_ID_LEN

  const enc = new TextEncoder()
  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')
  const b64 = (buf) => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s) }
  const fromHex = (h) => Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16))
  const sha256 = async (bytes, subtle) => new Uint8Array(await subtle.digest('SHA-256', bytes))

  /* RFC 4648 base32, upper case, no padding: Python's base64.b32encode(...).rstrip("="). */
  function base32(bytes) {
    const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    let out = ''
    let bits = 0
    let value = 0
    for (const b of bytes) {
      value = (value << 8) | b
      bits += 8
      while (bits >= 5) { out += A[(value >>> (bits - 5)) & 31]; bits -= 5 }
    }
    if (bits > 0) out += A[(value << (5 - bits)) & 31]
    return out
  }

  /* byoai.recorder.keys.derive_device_id for a raw 32-byte Ed25519 public key. */
  async function deviceIdFor(publicKeyHex, subtle) {
    return 'dev_' + base32(await sha256(fromHex(publicKeyHex), subtle)).slice(0, DEVICE_ID_LEN)
  }

  /* The unsigned head for the newest stored receipt, or null when there is none. */
  async function headFor({ rows, deviceId, now, subtle }) {
    const list = Array.isArray(rows) ? rows.filter((r) => r && Number.isSafeInteger(r.seq)) : []
    if (!list.length) return null
    const last = list[list.length - 1]
    return {
      kind: HEAD_KIND,
      device_id: deviceId,
      seq: last.seq,
      head_hash: hex(await sha256(R.signedBytes(last), subtle)),
      at: Number.isSafeInteger(now) && now >= 0 ? now : 0,
    }
  }

  /* SHA256(C(head without sig)): what the browser key signs and Rekor's entry commits to. */
  async function headSubject(head, subtle) {
    const { sig, ...rest } = head
    return sha256(enc.encode(R.canon(rest)), subtle)
  }

  /* WebCrypto's ECDSA signature (r || s, 64 bytes) as ASN.1 DER, which Rekor and Python expect. */
  function p1363ToDer(sig) {
    const raw = new Uint8Array(sig)
    if (raw.length !== 64) throw new Error('bad_ecdsa_signature')
    const int = (b) => {
      let i = 0
      while (i < b.length - 1 && b[i] === 0) i++
      b = b.slice(i)
      return b[0] & 0x80 ? Uint8Array.from([0, ...b]) : b
    }
    const r = int(raw.slice(0, 32))
    const s = int(raw.slice(32))
    return Uint8Array.from([0x30, r.length + s.length + 4, 0x02, r.length, ...r, 0x02, s.length, ...s])
  }

  function pemOf(spkiDer) {
    const body = b64(spkiDer).match(/.{1,64}/g).join('\n')
    return `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`
  }

  function bindingStatement(deviceId, spkiSha256Hex) {
    return enc.encode(BINDING_PREFIX + deviceId + '\n' + spkiSha256Hex)
  }

  /* The browser key's signed statement that the anchor key with `spkiDer` is its anchor key. */
  async function makeBinding({ deviceId, publicKeyHex, spkiDer, sign, subtle }) {
    const digest = hex(await sha256(spkiDer, subtle))
    return {
      kind: BINDING_KIND,
      device_id: deviceId,
      device_public_key_b64: b64(fromHex(publicKeyHex)),
      anchor_spki_sha256: digest,
      sig: await sign(bindingStatement(deviceId, digest)),
    }
  }

  /* POST /api/v1/log/entries body: the hash, the anchor signature (DER) and the anchor public key. Nothing else. */
  async function buildRequest({ subject, signatureDer, spkiDer, subtle }) {
    if (!(subject instanceof Uint8Array) || subject.length !== 32) throw new Error('subject_not_32_bytes')
    return {
      apiVersion: '0.0.1',
      kind: 'hashedrekord',
      spec: {
        data: { hash: { algorithm: 'sha256', value: hex(await sha256(subject, subtle)) } },
        signature: {
          content: b64(signatureDer),
          publicKey: { content: b64(enc.encode(pemOf(spkiDer))) },
        },
      },
    }
  }

  /*
   * Whether to anchor now: 'go', or why not. `state` is STATE_KEY's value.
   */
  function decide({ managed, choice, permission, consent, shield, headSeq, state, now }) {
    if (managed === 'off') return 'managed_off'
    if (managed !== 'on' && !(choice && choice.on === true)) return 'off'
    if (!permission) return 'no_permission'
    if (!consent) return 'no_consent'
    if (shield) return 'shield'
    if (!Number.isSafeInteger(headSeq)) return 'nothing'
    const s = state || {}
    if (Number.isSafeInteger(s.last_seq) && headSeq <= s.last_seq) return 'same_seq'
    if (Number.isFinite(s.next_try_at) && now < s.next_try_at) return 'backoff'
    if (Number.isFinite(s.last_at) && now - s.last_at < EVERY_MS) return 'later'
    return 'go'
  }

  const oneEntry = (doc) => {
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('rekor_shape')
    const keys = Object.keys(doc)
    if (keys.length !== 1 || !doc[keys[0]] || typeof doc[keys[0]] !== 'object') throw new Error('rekor_shape')
    return { uuid: keys[0], entry: doc[keys[0]] }
  }

  /* True when the log entry body has the request's hash and anchor key (ECDSA signatures differ run to run). */
  function sameEntry(bodyB64, request) {
    try {
      const body = JSON.parse(atob(bodyB64))
      const a = body.spec
      const b = request.spec
      return body.kind === 'hashedrekord' &&
        a.data.hash.algorithm === b.data.hash.algorithm && a.data.hash.value === b.data.hash.value &&
        a.signature.publicKey.content === b.signature.publicKey.content
    } catch { return false }
  }

  /*
   * Submit `request`. 201: the new entry. 409 (the log already holds it): the existing entry from the Location the log
   * names, after checking it has the same hash and anchor key. Anything else throws.
   */
  async function submit({ fetchImpl, url = REKOR_URL, request }) {
    const opts = { credentials: 'omit', redirect: 'error', cache: 'no-store' }
    const res = await fetchImpl(`${url}/api/v1/log/entries`, {
      ...opts, method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(request),
    })
    if (res.status === 201) return oneEntry(await res.json())
    if (res.status !== 409) throw new Error(`rekor_${res.status}`)
    const loc = (res.headers && res.headers.get && res.headers.get('location')) || ''
    const uuid = loc.replace(/\/+$/, '').split('/').pop()
    if (!/^[0-9a-f]{1,128}$/.test(uuid)) throw new Error('rekor_409_no_location')
    const got = await fetchImpl(`${url}/api/v1/log/entries/${uuid}`, { ...opts, method: 'GET' })
    if (got.status !== 200) throw new Error(`rekor_${got.status}`)
    const one = oneEntry(await got.json())
    if (one.uuid !== uuid) throw new Error('rekor_other_entry')
    if (!sameEntry(one.entry.body, request)) throw new Error('rekor_not_our_entry')
    return one
  }

  /* The stored anchor: the head, the binding, and the Rekor entry as the log returned it. */
  function makeAnchor(head, binding, uuid, entry) {
    const ver = entry.verification || {}
    const proof = ver.inclusionProof || {}
    return {
      type: ANCHOR_TYPE,
      head,
      binding,
      rekor: {
        uuid,
        body: entry.body,
        integratedTime: entry.integratedTime,
        logIndex: entry.logIndex,
        logID: entry.logID,
        signedEntryTimestamp: ver.signedEntryTimestamp,
        inclusionProof: {
          logIndex: proof.logIndex,
          rootHash: proof.rootHash,
          treeSize: proof.treeSize,
          hashes: proof.hashes,
          checkpoint: proof.checkpoint,
        },
      },
    }
  }

  // -- the anchor key (IndexedDB, non-extractable) --------------------------
  const DB = 'byoai-rekor-anchor-key'
  const STORE = 'keys'
  const ID = 'anchor'
  const idbReq = (r) => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error) })
  async function openDb(idb) {
    const r = idb.open(DB, 1)
    r.onupgradeneeded = () => { r.result.createObjectStore(STORE) }
    return idbReq(r)
  }
  let pendingKey = null
  /* { sign(bytes) -> DER signature, spkiDer }: the anchor key, created on first use. */
  function anchorKey({ idb = root.indexedDB, subtle = root.crypto.subtle } = {}) {
    return (pendingKey ??= (async () => {
      const db = await openDb(idb)
      let pair
      try {
        pair = await idbReq(db.transaction(STORE, 'readonly').objectStore(STORE).get(ID))
        if (!(pair && pair.privateKey && pair.publicKey)) {
          pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
          if (pair.privateKey.extractable) throw new Error('key_extractable')
          const tx = db.transaction(STORE, 'readwrite')
          tx.objectStore(STORE).put({ privateKey: pair.privateKey, publicKey: pair.publicKey }, ID)
          await new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onerror = () => reject(tx.error) })
        }
      } finally { db.close() }
      const spkiDer = new Uint8Array(await subtle.exportKey('spki', pair.publicKey))
      return {
        spkiDer,
        sign: async (bytes) => p1363ToDer(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, bytes)),
      }
    })().finally(() => { pendingKey = null }))
  }

  /*
   * One round. `gate` holds what decide() reads besides the head and state. Returns { outcome, state, anchor? }:
   * outcome is decide()'s word, 'anchored' or 'retry'. Never throws; the caller stores what it returns.
   */
  async function runOnce({ rows, state: was, gate, now, subtle, publicKeyHex, signWithBrowserKey, getAnchorKey, fetchImpl, url }) {
    const state = { ...(was || {}) }
    try {
      const last = Array.isArray(rows) && rows.length ? rows[rows.length - 1] : null
      const headSeq = last && Number.isSafeInteger(last.seq) ? last.seq : null
      const why = decide({ ...gate, headSeq, state, now })
      if (why !== 'go') return { outcome: why, state }
      const pk = await publicKeyHex()
      const deviceId = await deviceIdFor(pk, subtle)
      const head = await headFor({ rows, deviceId, now, subtle })
      const subject = await headSubject(head, subtle)
      head.sig = await signWithBrowserKey(subject)
      const key = await getAnchorKey()
      const binding = await makeBinding({ deviceId, publicKeyHex: pk, spkiDer: key.spkiDer, sign: signWithBrowserKey, subtle })
      const request = await buildRequest({ subject, signatureDer: await key.sign(subject), spkiDer: key.spkiDer, subtle })
      const { uuid, entry } = await submit({ fetchImpl, url, request })
      const anchor = makeAnchor(head, binding, uuid, entry)
      Object.assign(state, { last_seq: head.seq, last_at: now, attempts: 0, next_try_at: 0, last_error: null })
      return { outcome: 'anchored', state, anchor }
    } catch (e) {
      const attempts = (Number.isSafeInteger(state.attempts) ? state.attempts : 0) + 1
      Object.assign(state, {
        attempts,
        next_try_at: now + Math.min(BACKOFF_BASE_MS * 2 ** (attempts - 1), BACKOFF_MAX_MS),
        last_error: String((e && e.message) || 'failed').slice(0, 64),
      })
      return { outcome: 'retry', state }
    }
  }

  /* The stored anchors with `anchor` added, oldest dropped past the cap. */
  function addAnchor(list, anchor) {
    const out = Array.isArray(list) ? list.slice() : []
    out.push(anchor)
    return out.slice(-MAX_ANCHORS)
  }

  const api = {
    REKOR_URL, ORIGIN, HEAD_KIND, ANCHOR_TYPE, ANCHORS_KEY, STATE_KEY, CHOICE_KEY, EVERY_MS, MAX_ANCHORS,
    base32, deviceIdFor, headFor, headSubject, p1363ToDer, pemOf, bindingStatement, makeBinding, buildRequest,
    decide, submit, makeAnchor, anchorKey, runOnce, addAnchor,
  }
  root.RekorAnchor = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
