/**
 * This browser's own device key, for linking to Coriqo when no desktop Shield
 * is on this computer. Loaded by the service worker only: no page and no
 * content script imports it, and a content script could not reach it anyway,
 * because the key lives in the extension's own IndexedDB (a web page's
 * scripts see only that page's storage).
 *
 * Ed25519 (WebCrypto), created with extractable: false, so the private half
 * can be used to sign but never read out, not even by the extension. It is
 * kept as the CryptoKey object itself; only the public half is ever exported
 * (raw, 32 bytes, as lowercase hex).
 *
 * Signatures are "ed25519:<base64>", the spelling byoai's Python DeviceKey.sign
 * uses and Coriqo's device_auth.signature_bytes reads.
 */
;(function (root) {
  'use strict'
  const DB = 'coriqo-browser-key'
  const STORE = 'keys'
  const ID = 'device'

  function req(r) {
    return new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error) })
  }

  async function open(idb) {
    const r = idb.open(DB, 1)
    r.onupgradeneeded = () => { r.result.createObjectStore(STORE) }
    return req(r)
  }

  async function read(idb) {
    const db = await open(idb)
    try { return await req(db.transaction(STORE, 'readonly').objectStore(STORE).get(ID)) } finally { db.close() }
  }

  async function write(idb, pair) {
    const db = await open(idb)
    try {
      const tx = db.transaction(STORE, 'readwrite')
      tx.objectStore(STORE).put(pair, ID)
      await new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onerror = () => reject(tx.error) })
    } finally { db.close() }
  }

  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')
  const b64 = (buf) => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s) }

  let pending = null
  /* The key pair, created on first use. One creation at a time, so two callers never make two keys. */
  function loadOrCreate({ idb = root.indexedDB, subtle = root.crypto.subtle } = {}) {
    return (pending ??= (async () => {
      const kept = await read(idb)
      if (kept?.privateKey && kept?.publicKey) return kept
      const pair = await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
      if (pair.privateKey.extractable) throw new Error('key_extractable')
      await write(idb, { privateKey: pair.privateKey, publicKey: pair.publicKey })
      return pair
    })().finally(() => { pending = null }))
  }

  async function publicKeyHex(opts = {}) {
    const subtle = opts.subtle || root.crypto.subtle
    const pair = await loadOrCreate(opts)
    return hex(await subtle.exportKey('raw', pair.publicKey))
  }

  /* "ed25519:<base64>" over `bytes`. */
  async function sign(bytes, opts = {}) {
    const subtle = opts.subtle || root.crypto.subtle
    const pair = await loadOrCreate(opts)
    return 'ed25519:' + b64(await subtle.sign({ name: 'Ed25519' }, pair.privateKey, bytes))
  }

  /* Forget the key (disconnecting). The next link makes a new one. */
  async function forget({ idb = root.indexedDB } = {}) {
    const db = await open(idb)
    try {
      const tx = db.transaction(STORE, 'readwrite')
      tx.objectStore(STORE).delete(ID)
      await new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onerror = () => reject(tx.error) })
    } finally { db.close() }
  }

  const api = { loadOrCreate, publicKeyHex, sign, forget, hex, b64 }
  root.BrowserKey = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
