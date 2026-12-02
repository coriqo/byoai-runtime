/**
 * Broad mode, isolated world (see discovery.js, loaded before this file).
 * Passes discover-main.js's tagged message to the service worker. Only a
 * message posted on this same window, with the tag and nothing but known
 * values, is forwarded, at most once per signal per page. The worker takes the
 * site from the tab it came from, never from the message.
 */
;(function () {
  'use strict'
  try {
    const D = globalThis.SHIELD_DISCOVERY
    if (!D || globalThis.__shieldDiscoverRelay) return
    globalThis.__shieldDiscoverRelay = true
    const forwarded = new Set()
    window.addEventListener('message', (ev) => {
      try {
        if (ev.source !== window) return
        const m = D.validMessage(ev.data)
        if (!m || forwarded.has(m.signal)) return
        forwarded.add(m.signal)
        const p = chrome.runtime.sendMessage({ type: 'agent.aiDiscovered', shape: m.shape, model: m.model, signal: m.signal })
        if (p && typeof p.catch === 'function') p.catch(() => {})
      } catch { /* the extension was reloaded: nothing to tell */ }
    })
  } catch { /* nothing to set up */ }
})()
