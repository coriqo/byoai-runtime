/*
 * Whether the person allowed one site themselves. chrome.permissions.contains()
 * also answers yes for any site once "<all_urls>" (broad discovery) is held, so
 * it must not stand in for the person's own Allow click for an admin-added site
 * or for Rekor anchoring. Chrome may fold a click made while "<all_urls>" is held
 * into it, so the pages that ask (popup Allow, Settings Rekor switch) note the
 * click here.
 *
 * The notes live in the extension's own IndexedDB: only the extension's pages
 * and worker can reach it (a content script runs in the page's origin and sees
 * the page's IndexedDB, never this one), and it survives a browser restart.
 * Every change is one readwrite transaction, which IndexedDB runs one at a time
 * across the popup, the Settings page and the worker, so two writers cannot
 * undo each other. A note counts only while Chrome still grants that site, and
 * is dropped as soon as it does not.
 * Loaded by background.js (importScripts), popup.html and options.html.
 */
;(function (root) {
  const DB = 'shield-site-grants'
  const STORE = 'notes'
  const ID = 'origins'

  function open(idb) {
    return new Promise((resolve, reject) => {
      const r = idb.open(DB, 1)
      r.onupgradeneeded = () => { r.result.createObjectStore(STORE) }
      r.onsuccess = () => resolve(r.result)
      r.onerror = () => reject(r.error)
    })
  }

  const clean = (v) => new Set(Array.isArray(v) ? v.filter((o) => typeof o === 'string') : [])

  async function notes(idb = root.indexedDB) {
    const db = await open(idb)
    try {
      return await new Promise((resolve, reject) => {
        const r = db.transaction(STORE, 'readonly').objectStore(STORE).get(ID)
        r.onsuccess = () => resolve(clean(r.result))
        r.onerror = () => reject(r.error)
      })
    } finally { db.close() }
  }

  // Read, change and write back inside one transaction: atomic across contexts.
  async function change(fn, idb = root.indexedDB) {
    const db = await open(idb)
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, 'readwrite')
        const store = tx.objectStore(STORE)
        const r = store.get(ID)
        r.onsuccess = () => {
          const cur = clean(r.result)
          if (fn(cur)) store.put([...cur], ID)
        }
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error)
        tx.onabort = () => reject(tx.error)
      })
    } finally { db.close() }
  }

  async function note(origin, on, idb) {
    try {
      await change((cur) => {
        const had = cur.has(origin)
        if (on) cur.add(origin); else cur.delete(origin)
        return had !== !!on
      }, idb)
    } catch { /* the exact grant still counts */ }
  }

  async function forget(origins, idb) {
    const gone = (origins || []).filter((o) => typeof o === 'string')
    if (!gone.length) return
    try { await change((cur) => gone.map((o) => cur.delete(o)).some(Boolean), idb) } catch { /* nothing to drop */ }
  }

  // An exact grant counts and is noted, so it keeps counting if Chrome later
  // folds it into "<all_urls>" (this covers grants made before this version,
  // when "<all_urls>" did not exist, so every exact grant was a click).
  // If IndexedDB cannot be read, a folded grant counts as not given: a trust
  // check fails closed, and the popup offers Allow again.
  async function granted(origin, idb) {
    let got = null
    try { got = await chrome.permissions.getAll() } catch { return false }
    if (Array.isArray(got?.origins) && got.origins.includes(origin)) {
      await note(origin, true, idb)
      return true
    }
    let has = false
    try { has = (await notes(idb)).has(origin) } catch { return false }
    if (!has) return false
    let still = false
    try { still = await chrome.permissions.contains({ origins: [origin] }) } catch { return false }
    if (still) return true
    await forget([origin], idb) // revoked since: a note never outlives the grant
    return false
  }

  // "<all_urls>" was removed: Chrome took the sites it had folded in with it,
  // so drop every note whose site Chrome no longer grants by itself.
  async function forgetFolded(idb) {
    let exact = []
    try { exact = (await chrome.permissions.getAll())?.origins || [] } catch { return }
    try { await change((cur) => [...cur].filter((o) => !exact.includes(o)).map((o) => cur.delete(o)).some(Boolean), idb) } catch { /* nothing to drop */ }
  }

  root.ShieldSiteGrants = { note, granted, forget, forgetFolded, notes }
})(globalThis)
