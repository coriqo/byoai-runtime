/**
 * Helpers the popup and the Settings page share, so both talk to the same
 * Shield address the same way.
 */
(function () {
  'use strict'
  const FALLBACK_ENDPOINT = 'http://127.0.0.1:17831/api/browser'
  const baseOf = (endpoint) => endpoint.replace(/\/api\/browser$/, '')
  function withTimeout(promise, ms) {
    return Promise.race([promise, new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), ms))])
  }
  function send(msg) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (r) => { void chrome.runtime.lastError; resolve(r) })
      } catch { resolve(undefined) }
    })
  }
  globalThis.ShieldCommon = { FALLBACK_ENDPOINT, baseOf, withTimeout, send }
})()
