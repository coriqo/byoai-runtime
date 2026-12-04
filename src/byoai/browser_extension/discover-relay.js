/**
 * Broad mode, isolated world (see discovery.js, loaded before this file).
 * Passes discover-main.js's tagged message to the service worker. Only a
 * message posted on this same window, with the tag and nothing but known
 * values, is forwarded, at most once per signal per page. The worker takes the
 * site from the tab it came from, never from the message.
 *
 * Also shows the administrator's notice (policy `nudge`, shield-nudge.js
 * decideDiscovered) on a site already in the spotted list: one line with the
 * admin's message, a button to the approved tool and Dismiss (hidden for that
 * site until the next local day). It never blocks, reads or changes anything
 * on the page, and nothing about it is recorded or sent.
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
    setupNotice(D)
  } catch { /* nothing to set up */ }

  function setupNotice(D) {
    const N = globalThis.ShieldNudge
    if (!N || !N.decideDiscovered) return
    const CSS = ':host{all:initial}' +
      '.wrap{position:fixed;top:16px;left:50%;transform:translateX(-50%);width:min(440px,calc(100vw - 24px));' +
      'font:14px/1.45 system-ui,-apple-system,sans-serif;--bg:#fff;--fg:#111827;--line:#e5e7eb;--btn:#fff;--accent:#2563eb;--tone:#d97706}' +
      '@media(prefers-color-scheme:dark){.wrap{--bg:#1c1f26;--fg:#f3f4f6;--line:#343a46;--btn:#262b35;--accent:#3b82f6;--tone:#fbbf24}}' +
      '.card{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-left:4px solid var(--tone);border-radius:12px;' +
      'padding:14px 16px;box-shadow:0 12px 32px rgba(0,0,0,.22)}' +
      '.head{display:flex;align-items:center;gap:8px;font-weight:600}.dot{width:8px;height:8px;border-radius:50%;background:var(--tone);flex:none}' +
      '.acts{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}' +
      'button{font:inherit;font-weight:500;border:1px solid var(--line);border-radius:8px;padding:6px 14px;background:var(--btn);color:var(--fg);cursor:pointer}' +
      'button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}button.main{background:var(--accent);border-color:var(--accent);color:#fff}'
    let host = null
    let shown = null
    const remove = () => { try { if (host) host.remove() } catch { /* page gone */ } host = null; shown = null }

    function show(d, dismissed, today) {
      if (shown === d.text + '\n' + d.url) return
      remove()
      host = document.createElement('div')
      host.style.cssText = 'all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;pointer-events:none'
      const root = host.attachShadow({ mode: 'closed' })
      const style = document.createElement('style')
      style.textContent = CSS + '.wrap>*{pointer-events:auto}'
      const wrap = Object.assign(document.createElement('div'), { className: 'wrap' })
      const card = Object.assign(document.createElement('div'), { className: 'card' })
      card.setAttribute('role', 'status')
      const head = Object.assign(document.createElement('div'), { className: 'head' })
      head.append(Object.assign(document.createElement('span'), { className: 'dot' }),
        Object.assign(document.createElement('span'), { textContent: d.text }))
      const acts = Object.assign(document.createElement('div'), { className: 'acts' })
      const go = Object.assign(document.createElement('button'), { className: 'main', textContent: `Open ${d.target_app}` })
      go.addEventListener('click', () => { try { window.open(d.url, '_blank', 'noopener,noreferrer') } catch { /* blocked */ } })
      const close = Object.assign(document.createElement('button'), { textContent: 'Dismiss' })
      close.addEventListener('click', () => {
        remove()
        try {
          chrome.runtime.sendMessage({ type: 'cs.storage.set', scope: 'discover', values: { [N.DISCOVERED_KEY]: N.dismissDiscovered(dismissed, d.host, today) } },
            () => void chrome.runtime.lastError)
        } catch { /* gone */ }
      })
      acts.append(go, close)
      card.append(head, acts)
      wrap.append(card)
      root.append(style, wrap)
      ;(document.documentElement || document.body).append(host)
      shown = d.text + '\n' + d.url
    }

    function refresh() {
      try {
        const here = D.hostOfTabUrl(location.href)
        // Through the worker, which answers with this script's allowlisted keys only (storage-gate.js).
        chrome.runtime.sendMessage({ type: 'cs.storage.get', scope: 'discover', keys: ['consent', D.STATUS_KEY, D.STORE_KEY, 'shield_policy', N.DISCOVERED_KEY] }, (r) => {
          void chrome.runtime.lastError
          const v = (r && r.values) || {}
          const done = (managed) => {
            try {
              const today = N.dayOf(new Date())
              const d = N.decideDiscovered({ consented: !!(v && v.consent && v.consent.version), host: here, status: v && v[D.STATUS_KEY],
                discovered: v && v[D.STORE_KEY], policy: v && v.shield_policy, managedNudge: managed, dismissed: v && v[N.DISCOVERED_KEY], today })
              if (d) show(d, v && v[N.DISCOVERED_KEY], today); else remove()
            } catch { /* the notice is optional */ }
          }
          try {
            chrome.storage.managed.get('nudge', (m) => { void chrome.runtime.lastError; done(m && m.nudge) })
          } catch { done(undefined) }
        })
      } catch { /* context gone */ }
    }

    chrome.storage.onChanged.addListener((changes, area) => { if (area === 'managed' && 'nudge' in changes) refresh() })
    // Local changes come from the worker (content scripts can't watch chrome.storage.local).
    chrome.runtime.onMessage.addListener((msg, sender) => {
      if (!msg || msg.type !== 'cs.storage.changed' || sender.id !== chrome.runtime.id || sender.tab) return
      const changes = msg.changes || {}
      if ('consent' in changes || D.STATUS_KEY in changes || D.STORE_KEY in changes ||
        'shield_policy' in changes || N.DISCOVERED_KEY in changes) refresh()
    })
    refresh()
  }
})()
