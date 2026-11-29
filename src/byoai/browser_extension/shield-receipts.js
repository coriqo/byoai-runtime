/**
 * Signed, chained receipts for each block / redact / warn decision. Format:
 * docs/extension-receipts.md; checker: byoai.recorder.receipts_verify.
 * A receipt never carries message text: only the frozen fields below are ever
 * built, and every free-form value is checked against a strict pattern first.
 *
 * Service worker only (it holds the browser key). Kept in chrome.storage.local
 * under `local_receipts` as an array, oldest first, at most MAX_RECEIPTS rows.
 *
 * Cap: a gap receipt covers the seqs directly before it (docs, chain rule 4),
 * so when the store is full every stored row is folded into one signed
 * kind=gap receipt (chars = how many) and the chain carries on from it.
 * Nothing is dropped without a signed record of how many.
 */
;(function (root) {
  'use strict'
  const KEY = 'local_receipts'
  const MAX_RECEIPTS = 500
  const KINDS = ['block', 'redact', 'warn_sent', 'warn_cancelled']
  const GENESIS = '0'.repeat(64)
  // The verifier's identifier rule (lowercase). Input is lowercased first.
  const IDENT = /^[a-z0-9][a-z0-9._-]{0,63}$/
  const HEX64 = /^[0-9a-f]{64}$/
  const VERSION = /^[0-9]{1,6}(\.[0-9]{1,6}){0,3}$/
  const MAX_INT = Number.MAX_SAFE_INTEGER

  const enc = new TextEncoder()
  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')
  const sha256Hex = async (bytes, subtle) => hex(await subtle.digest('SHA-256', bytes))

  /* RFC 8785 for the value shapes receipts use: strings, safe integers, arrays, objects. */
  function canon(v) {
    if (typeof v === 'string') {
      let out = '"'
      for (const ch of v) {
        const cp = ch.codePointAt(0)
        if (cp === 0x08) out += '\\b'
        else if (cp === 0x09) out += '\\t'
        else if (cp === 0x0a) out += '\\n'
        else if (cp === 0x0c) out += '\\f'
        else if (cp === 0x0d) out += '\\r'
        else if (cp === 0x22) out += '\\"'
        else if (cp === 0x5c) out += '\\\\'
        else if (cp < 0x20) out += '\\u' + cp.toString(16).padStart(4, '0')
        else out += ch
      }
      return out + '"'
    }
    if (typeof v === 'number') {
      if (!Number.isSafeInteger(v)) throw new Error('not_canonical')
      return String(v)
    }
    if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']'
    if (v && typeof v === 'object') {
      return '{' + Object.keys(v).sort().map((k) => canon(k) + ':' + canon(v[k])).join(',') + '}'
    }
    throw new Error('not_canonical')
  }

  function signedBytes(receipt) {
    const { sig, ...rest } = receipt
    return enc.encode(canon(rest))
  }

  const ident = (x, fallback) => {
    const s = typeof x === 'string' ? x.toLowerCase() : ''
    return IDENT.test(s) ? s : fallback
  }
  const int = (x) => (Number.isSafeInteger(x) && x >= 0 && x <= MAX_INT ? x : 0)

  /* Only the frozen fields come out; whatever else `d` carries is never read. */
  function clean(d) {
    d = d || {}
    if (!KINDS.includes(d.kind)) throw new Error('bad_kind')
    const ids = []
    for (const r of Array.isArray(d.rule_ids) ? d.rule_ids : []) {
      const s = ident(r, null)
      if (s && !ids.includes(s)) ids.push(s)
      if (ids.length === 64) break
    }
    return {
      kind: d.kind,
      app: ident(d.app, 'unknown'),
      rule_ids: ids,
      tier: ident(d.tier, 'unknown'),
      chars: int(d.chars),
      policy_hash: typeof d.policy_hash === 'string' && HEX64.test(d.policy_hash) ? d.policy_hash : 'default',
    }
  }

  function defaults(deps = {}) {
    const chromeLocal = root.chrome && root.chrome.storage && root.chrome.storage.local
    return {
      get: deps.get || (async () => ((await chromeLocal.get(KEY))[KEY])),
      set: deps.set || (async (rows) => { await chromeLocal.set({ [KEY]: rows }) }),
      sign: deps.sign || ((bytes) => root.BrowserKey.sign(bytes)),
      publicKeyHex: deps.publicKeyHex || (() => root.BrowserKey.publicKeyHex()),
      now: deps.now || (() => Date.now()),
      extVersion: deps.extVersion || (() => {
        try { return root.chrome.runtime.getManifest().version } catch { return '0' }
      }),
      subtle: deps.subtle || root.crypto.subtle,
      acked: deps.acked || (async () => -1),
      clear: deps.clear || (async () => { await chromeLocal.remove([KEY]) }),
      max: deps.max || MAX_RECEIPTS,
    }
  }

  const hexOfSig = (s) => {
    if (typeof s !== 'string' || !s.startsWith('ed25519:')) throw new Error('bad_signature')
    const bin = atob(s.slice(8))
    if (bin.length !== 64) throw new Error('bad_signature')
    return Array.from(bin, (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')
  }

  async function build(d, base, rows, deps, forcePrev, forceSeq) {
    const pk = await deps.publicKeyHex()
    const raw = Uint8Array.from(pk.match(/../g), (h) => parseInt(h, 16))
    const ver = String(deps.extVersion())
    const last = rows[rows.length - 1]
    const body = {
      v: 1,
      kind: d.kind,
      app: d.app,
      at: int(deps.now()),
      rule_ids: d.rule_ids,
      tier: d.tier,
      chars: d.chars,
      policy_hash: d.policy_hash,
      ext_version: VERSION.test(ver) ? ver : '0',
      browser_key_id: 'bk_' + (await sha256Hex(raw, deps.subtle)).slice(0, 16),
      seq: Number.isSafeInteger(forceSeq) ? forceSeq : last ? last.seq + 1 : base,
      prev: forcePrev || (last ? await sha256Hex(signedBytes(last), deps.subtle) : GENESIS),
    }
    const sig = hexOfSig(await deps.sign(signedBytes(body)))
    return { ...body, sig }
  }

  let queue = Promise.resolve()

  /* Add one receipt. Calls run one at a time, so no two share a seq. Resolves to the receipt. */
  /*
   * Replace every row above `floor` (not yet sent) with one signed gap, and keep the rows at or below it. The gap
   * covers exactly the seqs it replaces (a gap row among them counts for what it covered), takes the prev of the
   * first row it replaces, and carries only how many there were. When it covers seq 0 onward it is the start of the
   * chain and carries the genesis prev, because it takes the prev of the first row, which already is that.
   */
  async function foldRows(rows, floor, dep) {
    const unsent = rows.filter((r) => r && Number.isSafeInteger(r.seq) && r.seq > floor)
    if (!unsent.length) return rows
    const kept = rows.filter((r) => r && Number.isSafeInteger(r.seq) && r.seq <= floor)
    const first = unsent[0]
    const start = first.seq - (first.kind === 'gap' && Number.isSafeInteger(first.chars) ? first.chars : 0)
    const lastSeq = unsent[unsent.length - 1].seq
    const gap = await build(
      { kind: 'gap', app: 'none', tier: 'none', rule_ids: [], chars: lastSeq + 1 - start, policy_hash: 'default' },
      0, kept, dep, first.prev, lastSeq + 1)
    return kept.concat([gap])
  }

  const ackedFloor = async (dep) => {
    try { const a = await dep.acked(); return Number.isSafeInteger(a) ? a : -1 } catch { return -1 }
  }

  /* Add one receipt. Calls run one at a time, so no two share a seq. Resolves to the receipt. */
  function record(decision, deps) {
    const run = async () => {
      const d = clean(decision)
      const dep = defaults(deps)
      let rows = await dep.get()
      rows = Array.isArray(rows) ? rows.slice() : []
      if (rows.length >= dep.max) {
        // Full. Receipts Coriqo already holds are dropped first (the last one stays as the chain's anchor). Only when
        // the ones not yet sent fill the store alone are they folded into a gap, so nothing is lost without a mark.
        const floor = await ackedFloor(dep)
        const anchor = rows.filter((r) => r && r.seq <= floor).slice(-1)
        rows = anchor.concat(rows.filter((r) => !(r && r.seq <= floor)))
        if (rows.length >= dep.max) rows = await foldRows(rows, floor, dep)
      }
      const receipt = await build(d, 0, rows, dep)
      rows.push(receipt)
      await dep.set(rows)
      return receipt
    }
    const p = queue.then(run, run)
    queue = p.catch(() => {})
    return p
  }

  /*
   * Fold every receipt not yet sent (seq above `acked`) into one signed gap, so nothing made before a link or before
   * sharing was switched back on is ever sent, and the chain still continues for Coriqo.
   */
  function foldUnsent(acked, deps) {
    const run = async () => {
      const dep = defaults(deps)
      const rows = await dep.get()
      if (!Array.isArray(rows) || !rows.length) return null
      const floor = Number.isSafeInteger(acked) ? acked : -1
      const out = await foldRows(rows, floor, dep)
      if (out === rows) return null
      await dep.set(out)
      return out[out.length - 1]
    }
    const p = queue.then(run, run)
    queue = p.catch(() => {})
    return p
  }

  /* Forget every receipt: a new link starts a new chain. Runs in the same queue as record(), so none comes back. */
  function reset(deps) {
    const run = async () => { await defaults(deps).clear() }
    const p = queue.then(run, run)
    queue = p.catch(() => {})
    return p
  }

  /* The stored chain, for export. */
  async function list(deps) {
    const rows = await defaults(deps).get()
    return Array.isArray(rows) ? rows : []
  }

  const api = { record, list, foldUnsent, reset, canon, signedBytes, KEY, MAX_RECEIPTS }
  root.ShieldReceipts = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
