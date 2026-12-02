// A minimal in-memory IndexedDB: open/upgrade, one object store, get/put.
// As the real one does, a transaction runs only after the one before it has
// completed, so two read-modify-write transactions never interleave. Enough
// for site-grants.js; not a general fake.
export function fakeIdb() {
  const dbs = new Map()
  let lock = Promise.resolve()
  const later = (f) => setTimeout(f, 0)
  return {
    data: dbs,
    open(name) {
      const r = {}
      later(() => {
        let stores = dbs.get(name)
        const db = {
          createObjectStore: (s) => { stores.set(s, new Map()) },
          close() {},
          transaction(storeName) {
            const map = stores.get(storeName)
            const tx = { oncomplete: null, onerror: null, onabort: null }
            let release
            const mine = new Promise((res) => { release = res })
            const start = lock
            lock = lock.then(() => mine)
            let pending = 0
            let chain = start
            const finish = () => { if (--pending === 0) later(() => { release(); tx.oncomplete?.() }) }
            const run = (fn) => {
              pending++
              const req = {}
              chain = chain.then(() => new Promise((res) => later(() => { req.result = fn(); req.onsuccess?.(); finish(); res() })))
              return req
            }
            tx.objectStore = () => ({
              get: (k) => run(() => structuredClone(map.get(k))),
              put: (v, k) => run(() => { map.set(k, structuredClone(v)) }),
            })
            return tx
          },
        }
        if (!stores) { stores = new Map(); dbs.set(name, stores); r.result = db; r.onupgradeneeded?.() }
        r.result = db
        r.onsuccess?.()
      })
      return r
    },
  }
}
