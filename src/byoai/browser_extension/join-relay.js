// Firefox only (added by scripts/package_extension.py --firefox). Firefox has no externally_connectable,
// so the Coriqo join page cannot message the extension directly. It posts the same message to its own
// window instead, and this relay passes it to the background, which checks it exactly as it checks
// a Chrome onMessageExternal message (origin, pending join, state, tenant; for a close, also the tab).
//
// Page side:  window.postMessage({ type: 'coriqo.join.finished', state, tenant, connect }, location.origin)
//             window.postMessage({ type: 'coriqo.join.close', state, tenant }, location.origin)
// Answer:     window message { type: 'coriqo.join.result', ok } (a close also carries `retry` and `close: true`)
// Presence:   <html data-coriqo-shield="1"> tells the page the relay is listening.
(() => {
  const FINISHED = 'coriqo.join.finished'
  const CLOSE = 'coriqo.join.close'
  document.documentElement?.setAttribute('data-coriqo-shield', '1')
  window.addEventListener('message', (event) => {
    // Only this page's own window, never a frame or another site.
    if (event.source !== window || event.origin !== location.origin) return
    const d = event.data
    if (!d || typeof d !== 'object' || (d.type !== FINISHED && d.type !== CLOSE)) return
    // Pass only the known fields; the background validates each one.
    const close = d.type === CLOSE
    const msg = close ? { type: CLOSE, state: d.state, tenant: d.tenant }
      : { type: FINISHED, state: d.state, tenant: d.tenant, connect: d.connect === true }
    const answer = (r) => window.postMessage({ type: 'coriqo.join.result', ok: r?.ok === true,
      ...(close ? { close: true, retry: r?.retry === true } : {}) }, location.origin)
    chrome.runtime.sendMessage({ type: 'cs.join', msg }).then(answer, () => answer(null))
  })
})()
