/**
 * Site profiles from Shield's policy: extra message-box and send-button
 * selectors and exact send paths for the chat apps the extension already
 * covers. One cleaner, used by the service worker and the content scripts,
 * with the same rules as byoai.integrations.shield_site_profiles:
 *   - only the four covered apps, never a new app or host;
 *   - a selector is one or more simple parts joined by a space or ">", each an
 *     optional tag plus #id, .class or [attribute] pieces, and each part must
 *     name an #id or an [attribute]: no commas, no :not() or other
 *     pseudo-classes, at most 200 characters;
 *   - a send path is an exact path (no query), matched whole, that looks like
 *     a send (conversation, chat, messages or completion) and is not an upload;
 *   - only spaces and tabs are trimmed;
 *   - a bad item is dropped, at most 5 kept per list. Never throws.
 * Profiles only add: callers try them after the built-in ones.
 */
;(function () {
  'use strict'
  const APPS = ['claude', 'chatgpt', 'gemini', 'copilot']
  const MAX = 5
  const PATH = /^\/[A-Za-z0-9/_.-]{1,79}$/
  const SENDISH = /conversation|completion|chat|messages/i
  const UPLOADISH = /(^|\/)(files?|uploads?|attachments?)(\/|$)/i
  // One simple part: optional tag, then #id / .class / [attr] or [attr=value] pieces.
  const PART = /^(?:[a-z][a-z0-9-]*)?(?:#[A-Za-z0-9_-]+|\.[A-Za-z0-9_-]+|\[[A-Za-z0-9_-]+(?:[~|^$*]?=(?:"[^"\\[\]]*"|[A-Za-z0-9_-]+))?\])+$/
  function goodSelector(s) {
    if (s.length === 0 || s.length > 200) return false
    const parts = s.split(/\s*>\s*|\s+/)
    return parts.every((p) => PART.test(p) && /[#[]/.test(p))
  }
  const goodPath = (s) => PATH.test(s) && SENDISH.test(s) && !UPLOADISH.test(s)
  const trim = (s) => s.replace(/^[ \t]+|[ \t]+$/g, '')
  function list(v, ok) {
    if (!Array.isArray(v)) return []
    const out = []
    for (const raw of v) {
      if (typeof raw !== 'string') continue
      const s = trim(raw)
      if (ok(s) && !out.includes(s)) out.push(s)
      if (out.length === MAX) break
    }
    return out
  }
  function clean(raw) {
    const out = {}
    try {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out
      for (const app of APPS) {
        const p = raw[app]
        if (!p || typeof p !== 'object' || Array.isArray(p)) continue
        const e = { compose: list(p.compose, goodSelector), send: list(p.send, goodSelector), chat_paths: list(p.chat_paths, goodPath) }
        if (e.compose.length || e.send.length || e.chat_paths.length) out[app] = e
      }
    } catch { return {} }
    return out
  }
  const api = { APPS, PATH, clean, goodSelector, goodPath }
  globalThis.ShieldSiteProfiles = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})()
