/**
 * The full-page activity view, opened from the popup, laid out like the local
 * Shield UI: Overview (counts, and the AI tools broad mode spotted), Timeline
 * (the activity log) and Coriqo (connect). It reads only what the extension
 * keeps (shield-stats.js `local_counts` and `local_log`: facts, never text;
 * discovery.js `ai_discovered` and `discovery_status`: host names and times)
 * and the Coriqo sign-in state, and redraws when they change, so an open tab
 * stays current.
 */
globalThis.CoriqoLink?.closeStorageToContentScripts() // before anything here writes the sign-in (see coriqo-link.js)
;(function () {
  'use strict'
  const S = globalThis.ShieldStats
  const el = (id) => document.getElementById(id)
  let days = 7
  let need = 'all'
  let page = 1
  const PAGE_SIZE = 25
  let coriqoOff = false

  const human = (rule) => rule.replace(/_/g, ' ')
  const shortDay = (key) => {
    const [y, m, d] = key.split('-').map(Number)
    return new Date(y, m - 1, d).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
  }

  function cell(text, cls) {
    const td = document.createElement('td')
    td.textContent = String(text)
    if (cls) td.className = cls
    return td
  }

  function render(stats, consented) {
    const now = Date.now()
    const total = S.summarize(stats, now, days)
    el('t-checked').textContent = total.checked
    el('t-secrets').textContent = total.secrets
    el('t-personal').textContent = total.personal
    el('t-warned').textContent = total.warned
    el('lead').textContent = !consented
      ? 'Capture is off in this browser, so nothing new is counted. Turn it on from the extension\'s welcome page.'
      : total.checked
        ? `The last ${days} days, counted in this browser. Checks run in the page before a message leaves it.`
        : 'Nothing checked yet in this period. Send a message on Claude, ChatGPT, Gemini or Copilot and it shows here.'

    const rows = S.series(stats, now, days)
    const max = Math.max(1, ...rows.map((r) => r.checked))
    const chart = el('chart')
    chart.replaceChildren(...rows.map((r) => {
      const bar = document.createElement('div')
      bar.className = 'bar'
      bar.style.height = `${(r.checked / max) * 100}%`
      const hits = r.secrets + r.personal
      if (r.checked && hits) {
        const hit = document.createElement('div')
        hit.className = 'hit'
        hit.style.height = `${Math.min(1, hits / r.checked) * 100}%`
        bar.append(hit)
      }
      bar.title = `${shortDay(r.day)}: ${r.checked} checked, ${r.secrets} stopped, ${r.personal} replaced`
      return bar
    }))
    chart.setAttribute('aria-label', `Messages checked per day over the last ${days} days, ${total.checked} in all`)
    el('axis-start').textContent = shortDay(rows[0].day)
    el('axis-end').textContent = 'Today'

    const apps = S.byApp(stats, now, days)
    el('apps').replaceChildren(...apps.map((a) => {
      const tr = document.createElement('tr')
      tr.append(cell(a.name), cell(a.checked, 'num'), cell(a.secrets, 'num'), cell(a.personal, 'num'))
      return tr
    }))
    el('apps-empty').hidden = apps.length > 0

    const rules = S.topRules(stats, now, days)
    el('rules').replaceChildren(...rules.map((r) => {
      const tr = document.createElement('tr')
      tr.append(cell(human(r.rule)), cell(r.count, 'num'))
      return tr
    }))
    el('rules-empty').hidden = rules.length > 0
  }

  // The AI tools broad mode spotted (discovery.js), and whether they are reported. Text goes in with textContent only.
  const DISC = globalThis.SHIELD_DISCOVERY
  const dayTime = (ms) => new Date(ms).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
  async function renderSpotted() {
    try {
      const store = await chrome.storage.local.get([DISC.STORE_KEY, ...DISC.REPORT_KEYS])
      let managedSync
      try { managedSync = (await chrome.storage.managed.get('coriqo_browser_sync'))?.coriqo_browser_sync } catch { /* none */ }
      const v = DISC.spottedView({ map: store[DISC.STORE_KEY], status: store[DISC.STATUS_KEY], route: DISC.reportRoute(store, managedSync) })
      el('spotted-count').textContent = v.count ? `(${v.count})` : ''
      el('spotted-table').hidden = !v.rows.length
      el('spotted-rows').replaceChildren(...v.rows.map((r) => {
        const tr = document.createElement('tr')
        const site = cell(r.host)
        if (v.reported) site.append(' ', tag('reported to your organisation', 'warned'))
        tr.append(site, cell(dayTime(r.first_seen)), cell(dayTime(r.last_seen)), cell(r.signals), cell(r.model || '—'))
        return tr
      }))
      el('spotted-note').textContent = v.note
    } catch { /* the page works without it */ }
  }

  const OUTCOME = { stopped: 'Stopped', replaced: 'Details replaced', warned: 'Warned', checked: '' }
  const timeOf = (ms) => new Date(ms).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
  const tag = (text, cls) => { const t = document.createElement('span'); t.className = `tag ${cls}`; t.textContent = text; return t }

  function renderTimeline(log) {
    const now = Date.now()
    const since = now - days * 24 * 3600 * 1000
    const all = S.cleanLog(log, now).entries.filter((e) => e.at >= since)
    const matched = all.filter((e) => need === 'all' || e.outcome !== 'checked').reverse()
    const pages = Math.max(1, Math.ceil(matched.length / PAGE_SIZE))
    page = Math.min(Math.max(1, page), pages)
    const from = (page - 1) * PAGE_SIZE
    const shown = matched.slice(from, from + PAGE_SIZE)
    el('pager').hidden = matched.length <= PAGE_SIZE
    el('prev').disabled = page <= 1
    el('next').disabled = page >= pages
    el('page-info').textContent = `${from + 1}–${from + shown.length} of ${matched.length} · page ${page} of ${pages}`
    const groups = new Map()
    for (const e of shown) {
      const k = S.dayKey(e.at)
      groups.set(k, [...(groups.get(k) || []), e])
    }
    const today = S.dayKey(now)
    el('timeline').replaceChildren(...[...groups.entries()].map(([day, rows]) => {
      const sec = document.createElement('section')
      sec.className = 'tl-day'
      sec.style.cssText = 'background:none;border:0;box-shadow:none;padding:0;margin:0'
      const h = document.createElement('h3')
      h.textContent = day === today ? 'Today' : shortDay(day)
      const ol = document.createElement('ol')
      ol.className = 'tl-list'
      for (const e of rows) {
        const li = document.createElement('li')
        const top = document.createElement('span')
        const b = document.createElement('b')
        b.textContent = S.APP_NAMES[e.app]
        top.append(b)
        if (OUTCOME[e.outcome]) top.append(tag(OUTCOME[e.outcome], e.outcome))
        const when = document.createElement('span')
        when.className = 'when'
        when.textContent = timeOf(e.at)
        const what = document.createElement('span')
        what.className = 'what'
        what.append(`A message of ${e.chars.toLocaleString()} characters was checked in the page.`)
        for (const r of e.rules) what.append(tag(human(r.rule), r.tier))
        li.append(top, when, what)
        ol.append(li)
      }
      sec.append(h, ol)
      return sec
    }))
    const empty = el('timeline-empty')
    empty.hidden = shown.length > 0
    empty.textContent = all.length
      ? 'Nothing was found in this period. Every message was checked and sent as written.'
      : 'Nothing checked in this period yet. Send a message on Claude, ChatGPT, Gemini or Copilot and it shows here.'
  }

  async function renderCoriqo() {
    const L = globalThis.CoriqoLink
    const status = el('coriqo-status')
    const btn = el('coriqo-connect')
    const pill = el('coriqo-pill')
    try {
      let raw = {}
      try { raw = (await chrome.storage.managed?.get(null)) || {} } catch { /* none */ }
      coriqoOff = !L.linkPolicy(raw).enabled
      const J = globalThis.CoriqoLinkJob
      const s = await chrome.storage.local.get(['coriqo_link', L.ENDED_KEY, L.PENDING_LINK_KEY, J.JOB_KEY])
      const session = (await L.extensionSession()).session // renewed first when about to run out
      if (!coriqoOff) s.coriqo_link = (await L.adoptShieldLink().catch(() => null)) || s.coriqo_link // Shield enrolled, storage empty
      const summary = s.coriqo_link && L.linkSummary(s.coriqo_link)
      btn.disabled = coriqoOff
      if (coriqoOff) {
        status.textContent = 'Your organisation has turned off connecting to Coriqo.'
        pill.textContent = 'Coriqo off'
      } else if (summary) {
        status.textContent = summary
        btn.textContent = 'Coriqo account'
        pill.textContent = 'Connected to Coriqo'
      } else if (session && J.isRunning(s[J.JOB_KEY])) {
        status.textContent = `Signed in${session.email ? ` as ${session.email}` : ''}. Connecting this browser…`
        btn.textContent = 'Coriqo account'
        pill.textContent = 'Signed in to Coriqo'
      } else if (session && s[L.PENDING_LINK_KEY]) {
        status.textContent = L.awaitingText(s[L.PENDING_LINK_KEY].workspace)
        btn.textContent = 'Coriqo account'
        pill.textContent = L.AWAITING
      } else if (session) {
        status.textContent = `Signed in${session.email ? ` as ${session.email}` : ''}. This browser isn't connected yet.`
        btn.textContent = 'Connect this browser'
        pill.textContent = 'Signed in to Coriqo'
      } else if (s[L.ENDED_KEY]) {
        status.textContent = L.SIGN_IN_ENDED_TEXT
        btn.textContent = 'Sign in again'
        pill.textContent = 'Not connected to Coriqo'
      } else {
        status.textContent = 'Optional: link this browser to your Coriqo workspace.'
        btn.textContent = 'Connect to Coriqo'
        pill.textContent = 'Not connected to Coriqo'
      }
    } catch { /* the page works without it */ }
  }

  // A paired desktop Shield that answers: say so and offer its own view. Only the address the worker checked
  // (a local Shield that proved its key) is opened; nothing here changes who is trusted.
  let desktopBase = null
  function checkDesktop() {
    try {
      chrome.runtime.sendMessage({ type: 'agent.checkServer' }, (r) => {
        void chrome.runtime.lastError
        const ok = r && (r.state === 'ok' || r.state === 'paired') && typeof r.endpoint === 'string'
        desktopBase = ok ? r.endpoint.replace(/\/api\/browser$/, '') : null
        el('desktop').hidden = !desktopBase
      })
    } catch { el('desktop').hidden = true }
  }

  async function load() {
    const store = await chrome.storage.local.get([S.KEY, S.LOG_KEY, 'consent']).catch(() => ({}))
    render(store[S.KEY], store.consent?.version === globalThis.SHIELD_CONSENT_VERSION)
    renderTimeline(store[S.LOG_KEY])
  renderSpotted()
  }

  function showTab(name) {
    for (const t of ['overview', 'timeline', 'coriqo']) {
      el(`tab-${t}`).setAttribute('aria-selected', String(t === name))
      el(`view-${t}`).hidden = t !== name
    }
    el('title').textContent = name === 'coriqo' ? 'Coriqo' : 'What Shield did in this browser'
    el('lead').hidden = name === 'coriqo'
    document.querySelector('.range').hidden = name === 'coriqo'
  }
  for (const t of ['overview', 'timeline', 'coriqo']) el(`tab-${t}`).addEventListener('click', () => showTab(t))
  for (const b of document.querySelectorAll('[data-need]')) {
    b.addEventListener('click', () => {
      need = b.dataset.need
      page = 1
      for (const o of document.querySelectorAll('[data-need]')) o.setAttribute('aria-pressed', String(o === b))
      load()
    })
  }
  el('coriqo-connect').addEventListener('click', () => {
    if (!coriqoOff) chrome.tabs.create({ url: chrome.runtime.getURL('login.html') })
  })
  el('prev').addEventListener('click', () => { page--; load() })
  el('next').addEventListener('click', () => { page++; load() })
  el('open-desktop').addEventListener('click', () => {
    if (desktopBase && /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(desktopBase)) chrome.tabs.create({ url: `${desktopBase}/shield` })
  })
  el('coriqo-site').addEventListener('click', () => chrome.tabs.create({ url: 'https://coriqo.io' }))

  for (const b of document.querySelectorAll('[data-days]')) {
    b.addEventListener('click', () => {
      days = Number(b.dataset.days)
      page = 1
      for (const o of document.querySelectorAll('[data-days]')) o.setAttribute('aria-pressed', String(o === b))
      load()
    })
  }
  el('privacy').addEventListener('click', (ev) => {
    ev.preventDefault()
    chrome.tabs.create({ url: chrome.runtime.getURL('PRIVACY.md') })
  })
  el('ver').textContent = `v${chrome.runtime.getManifest().version}`
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return
    if (S.KEY in changes || S.LOG_KEY in changes || 'consent' in changes) load()
    else if (DISC.STORE_KEY in changes || DISC.REPORT_KEYS.some((k) => k in changes)) renderSpotted()
    if (['coriqo_session', 'coriqo_link', 'coriqo_link_pending', globalThis.CoriqoLinkJob.JOB_KEY].some((k) => k in changes)) renderCoriqo()
  })
  if (location.hash === '#timeline' || location.hash === '#coriqo') showTab(location.hash.slice(1))
  load()
  renderCoriqo()
  checkDesktop()
})()
