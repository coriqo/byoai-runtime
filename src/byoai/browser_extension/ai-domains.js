/*
 * Which known AI tool is this tab? Popup display only: the host is never
 * stored or sent. An exact host or a dot-boundary subdomain matches, so
 * www.perplexity.ai matches and perplexity.ai.evil.com does not.
 */
;(() => {
  function hostMatches(host, want) {
    const h = String(host || '').toLowerCase().replace(/\.$/, '')
    const w = String(want || '').toLowerCase()
    return !!h && !!w && (h === w || h.endsWith('.' + w))
  }
  // sites: [{ host, name }] -> the name, or null.
  function knownAiTool(host, sites) {
    for (const s of Array.isArray(sites) ? sites : []) {
      if (s && typeof s.name === 'string' && hostMatches(host, s.host)) return s.name
    }
    return null
  }
  // The curated optional site (optional_sites.json) for this host, or null.
  function optionalSite(host, sites) {
    for (const s of Array.isArray(sites) ? sites : []) {
      if (s && hostMatches(host, s.host)) return s
    }
    return null
  }
  // The packaged list, read from inside the extension (never the network). [] when unreadable.
  async function loadAiDomains() {
    try {
      const r = await fetch(chrome.runtime.getURL('ai_domains.json'))
      return (await r.json()).sites || []
    } catch { return [] }
  }
  const api = { hostMatches, knownAiTool, optionalSite, loadAiDomains }
  globalThis.ShieldAiDomains = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})()
