// Firefox only (added by scripts/package_extension.py --firefox). Firefox has no externally_connectable,
// so the Coriqo join page cannot message the extension directly. It posts the same message to its own
// window instead, and this relay passes it to the background, which checks it exactly as it checks
// a Chrome onMessageExternal message (origin, pending join, state, tenant).
//
// Page side:  window.postMessage({ type: 'coriqo.join.finished', state, tenant, connect }, location.origin)
// Answer:     window message { type: 'coriqo.join.result', ok }
// Presence:   <html data-coriqo-shield="1"> tells the page the relay is listening.
(() => {
  const FINISHED = 'coriqo.join.finished'
  document.documentElement?.setAttribute('data-coriqo-shield', '1')
  window.addEventListener('message', (event) => {
    // Only this page's own window, never a frame or another site.
    if (event.source !== window || event.origin !== location.origin) return
    const d = event.data
    if (!d || typeof d !== 'object' || d.type !== FINISHED) return
    // Pass only the known fields; the background validates each one.
    const msg = { type: FINISHED, state: d.state, tenant: d.tenant, connect: d.connect === true }
    chrome.runtime.sendMessage({ type: 'cs.join', msg }).then(
      (r) => window.postMessage({ type: 'coriqo.join.result', ok: r?.ok === true }, location.origin),
      () => window.postMessage({ type: 'coriqo.join.result', ok: false }, location.origin),
    )
  })
})()
