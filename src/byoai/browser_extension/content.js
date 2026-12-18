/**
 * Coriqo Shield — browser capture, page world.
 *
 * Runs with "world": "MAIN", so this IS the same JavaScript world the page
 * uses: wrapping window.fetch here sees what the app sends without injection
 * into the DOM, which the surfaces' CSP blocks. It emits facts through a
 * CustomEvent that the isolated-world relay (content-relay.js) forwards to
 * the service worker.
 *
 * Same trust stance as the desktop proxy and the MCP gateway: what happened,
 * not what was said. The message text is read here, in the page, for three
 * things only: its length, which of Shield's rules it matches (rule names,
 * never the matched text), and — when Shield's policy says redact or block —
 * replacing personal details before the message leaves the browser. The
 * text itself is never put in an event, stored or sent to Shield.
 *
 * The rules come from shield-rules.js (generated from the Python ones, so
 * the proxy and the extension can't disagree about what an email is).
 */
(function () {
  'use strict'

  if (window.__shieldCapturePatched) return
  // A same-origin child frame (claude.ai keeps an about:blank iframe whose
  // fetch is untouched): the parent's capture arms it with its own wrappers,
  // so both share one policy and one record.
  try {
    if (window.parent !== window && typeof window.parent.__shieldArm === 'function') {
      window.parent.__shieldArm(window)
      return
    }
  } catch { /* cross-origin parent: this frame is its own page */ }
  window.__shieldCapturePatched = true
  // Which build this tab runs (a tab opened before a reload keeps old code).
  try { Object.defineProperty(window, '__shieldVersion', { value: '0.12.0' }) } catch { /* already set */ }

  // Which app this host is: from the generated shield-sites.js (sites.json).
  const site = ((window.__shieldSites && window.__shieldSites.sites) || [])
    .find((x) => Array.isArray(x.hosts) && x.hosts.includes(location.host))
  const app = site && site.app
  if (!app) return

  /*
   * The rule engine (shield-core.js, run just before this file, before any
   * page script). It is trusted only if it is the one that script defined: a
   * frozen value on a non-writable, non-configurable property, with no
   * "tampered" marker. Anything else (missing, or put there by the page)
   * means the checker isn't running, and a chat send on a governed app is
   * then refused rather than passed unchecked, with a health row saying why.
   */
  const coreDesc = Object.getOwnPropertyDescriptor(window, '__shieldCore')
  const coreOk = !!coreDesc && coreDesc.configurable === false && coreDesc.writable === false &&
    Object.isFrozen(coreDesc.value) && typeof coreDesc.value.engine === 'function' &&
    !Object.prototype.hasOwnProperty.call(window, '__shieldCoreTampered')
  const core = coreOk ? coreDesc.value : null

  const RULES = window.__shieldRules ||
    { secret: [], pii: [], flag: [], validators: {}, placeholder: {}, rule_actions: {}, default_actions: {}, covered_apps: [] }
  // Gemini's web client sends form-encoded batch RPC and Copilot a websocket,
  // so only these apps' messages can be read and rewritten.
  const covered = (RULES.covered_apps || []).includes(app)

  /*
   * What the relay tells us: whether the user agreed to capture, and Shield's
   * mode and per-app toggles (verified by the service worker against the
   * paired Shield). Until it arrives nothing is rewritten; with no policy
   * heard from Shield yet, the privacy-first default applies: redact.
   */
  let config = { consented: false, mode: 'redact', apps: null, paused: [], chat_paths: [], actions: {}, files: {}, firm: false, blocked_app: false }
  const { SCAN_MAX, ORDER, cleanActions, cleanFiles, passes, scan, registerHits, redactWithRules, assessFiles, cleanMime } = core
    ? core.engine(RULES, () => config)
    : {
      SCAN_MAX: 2_000_000, ORDER: { log: 0, redact: 1, warn: 2, block: 3 }, cleanActions: () => ({}), cleanFiles: () => ({}),
      passes: () => true, scan: () => [], registerHits: () => [], redactWithRules: (t) => t,
      // No checker: every file is stopped (level 2), never let through unread.
      assessFiles: async (_a, parts) => ({ facts: parts.map((p) => ({ name: p.name, mime: '', bytes: null, sha256: null,
        scanned: false, hits: [], unreadable: true })), labels: ['core_missing'], top: 2, level: () => 2, flagsOf: () => [] }),
      cleanMime: (m) => String(m || '').split(';')[0].trim().toLowerCase().slice(0, 60),
    }
  /*
   * Everything from the relay (config, warn answers) arrives on one
   * MessageChannel port that the relay transfers in a single event at
   * document_start. This script is listed first, so its listener is in place
   * before the relay posts and before any page script runs. The first port
   * wins and the event is hidden from page listeners; no window CustomEvent
   * can set the policy or answer a warn prompt, so a page can't forge either.
   */
  const PORT_MARK = 'shield-agent-port'
  let port = null
  function onPortMessage(ev) {
    const c = ev && ev.data
    if (!c || typeof c !== 'object') return
    if (c.t === 'config') {
      config = {
        consented: c.consented === true,
        mode: ['observe', 'redact', 'block'].includes(c.mode) ? c.mode : 'redact',
        apps: c.apps && typeof c.apps === 'object' ? c.apps : null,
        // Apps the person paused for a while from the popup: left alone until the pause ends.
        paused: Array.isArray(c.paused) ? c.paused.filter((a) => typeof a === 'string') : [],
        // Exact send paths Shield's policy added for this app, already cleaned by
        // site-profiles.js in the relay; tried after the built-in ones.
        chat_paths: Array.isArray(c.chat_paths) ? c.chat_paths.filter((p) => typeof p === 'string').slice(0, 5) : [],
        actions: cleanActions(c.actions),
        files: cleanFiles(c.files),
        // Only whether the firm has sensitive-term rules. They are checked in the relay (isolated world), over this
        // port: the page never holds their key, names, reasons or terms.
        firm: c.firm === true,
        // Set by the relay when the firm's register lists this app: only the action crosses (see shield-register.js).
        register_app: c.register_app && (c.register_app.action === 'warn' || c.register_app.action === 'block')
          ? { action: c.register_app.action } : null,
        // Set by the relay when the register lists this app and no exception is signed: governed whatever `apps` says.
        register_locked: c.register_locked === true && !!c.register_app,
        // Set by the relay when a workspace administrator blocked this app (signed policy `blocked_apps`).
        blocked_app: c.blocked_app === true,
      }
    } else if (c.t === 'firm-result') {
      firmAnswered(c)
    } else if (c.t === 'firm-files-result') {
      firmFilesAnswered(c)
    } else if (c.t === 'warn-result') {
      answered(c.send_id, c.choice)
    } else if (c.t === 'gate') {
      if (typeof c.gate_id === 'string' && c.gate_id.length <= 64) gate = { id: c.gate_id, at: Date.now() }
    } else if (c.t === 'relay-closed') {
      relayGone()
    }
  }
  window.addEventListener('message', (ev) => {
    if (!ev || ev.source !== window || ev.data !== PORT_MARK) return
    ev.stopImmediatePropagation() // page listeners never see the handover, or a later imitation
    if (port || !ev.ports || ev.ports.length !== 1) return
    port = ev.ports[0]
    port.onmessage = onPortMessage
  }, true)

  // Rewriting applies only where the user agreed, the app can be read, and
  // Shield governs it (an app turned off in Shield is left alone).
  // A page of an app on the firm's register ignores a pause and `apps` (fail closed); the relay sends register_locked.
  const governing = () => config.consented && covered && (config.register_locked ||
    (!config.paused.includes(app) && (config.apps === null || config.apps[app] === true)))

  // --- the same logic as byoai.integrations.shield, in the same order ---

  function contentText(content) {
    if (typeof content === 'string') return content
    if (content && !Array.isArray(content) && typeof content === 'object' && Array.isArray(content.parts)) {
      return content.parts.filter((x) => typeof x === 'string').join('\n')
    }
    if (Array.isArray(content)) {
      return content
        .filter((b) => b && typeof b === 'object' && (b.type === 'text' || b.type === 'input_text'))
        .map((b) => String(b.text ?? '')).join('\n')
    }
    return ''
  }

  /*
   * The last message as it leaves the page: after in-page redaction this is
   * the placeholder text, the same bytes the desktop proxy sees and hashes,
   * so the two text_hmacs match (and the typed details are never hashed).
   */
  function sentText(raw) {
    try {
      const body = JSON.parse(raw)
      return body && typeof body === 'object' && !Array.isArray(body) ? messageText(body) : ''
    } catch { return '' }
  }

  function messageText(body) {
    if (typeof body.prompt === 'string') return body.prompt
    const messages = body.messages
    if (Array.isArray(messages) && messages.length && messages[messages.length - 1] &&
        typeof messages[messages.length - 1] === 'object') {
      return contentText(messages[messages.length - 1].content)
    }
    const inp = body.input
    if (typeof inp === 'string') return inp
    if (Array.isArray(inp) && inp.length && inp[inp.length - 1] && typeof inp[inp.length - 1] === 'object') {
      return contentText(inp[inp.length - 1].content)
    }
    return ''
  }

  /*
   * Every string leaf of the body, at any depth, except the values of id-ish
   * keys (ids, model, signature, media type) and inline base64 payloads: system prompts, tool
   * results, documents and any future field are covered without listing them,
   * while conversation ids and timestamps can't trip the rules.
   */
  const SKIP_KEY = /^(id|uuid|model|signature|media_type|mime_?type|.*_(id|uuid))$/i
  // Inline payloads: a base64 blob or data: URI under `data`/`url`/`image_url`, never prose.
  const PAYLOAD_KEY = /^(data|url|image_url|source)$/i
  const isPayload = (k, v) => PAYLOAD_KEY.test(k) &&
    (/^data:[\w.+-]+\/[\w.+-]+;base64,/i.test(v) || /^[A-Za-z0-9+/=\s]{200,}$/.test(v))
  const MAX_DEPTH = 64
  function mapLeaves(node, fix, depth = 0) {
    if (!node || typeof node !== 'object' || depth > MAX_DEPTH) return
    for (const k of Array.isArray(node) ? node.keys() : Object.keys(node)) {
      const v = node[k]
      if (typeof v === 'string') {
        if (Array.isArray(node) || !(SKIP_KEY.test(k) || isPayload(k, v))) node[k] = fix(v)
      } else mapLeaves(v, fix, depth + 1)
    }
  }
  const mapTexts = (body, fix) => mapLeaves(body, fix)

  /*
   * A form-encoded body as the receiver reads it: URLSearchParams decodes names and values leniently (a malformed %XX
   * stays as typed and the valid escapes around it are decoded), so a term the receiver sees is a term we check.
   * null when it cannot be decoded at all: the caller fails closed (`firm:unchecked`).
   */
  function plainOf(str) {
    try { return [...new window.URLSearchParams(str)].map(([k, v]) => `${k}=${v}`).join('&') } catch { return null }
  }
  /*
   * What the rules read of one chat body (a string). A JSON object or array: every string leaf, in order. Anything
   * else (plain or form-encoded text, a bare JSON value): the whole text, with its decoded form beside it.
   * `undecodable` is set when that decoded form could not be made. Used by the page's rules and by the firm check.
   */
  function bodyTexts(raw) {
    let body = null
    try { body = JSON.parse(raw) } catch { body = null }
    if (body && typeof body === 'object') {
      const texts = []
      mapLeaves(body, (s) => { texts.push(s); return s })
      return { body, whole: false, texts, undecodable: false }
    }
    const texts = raw ? [raw] : []
    // A bare JSON string: a server that parses JSON reads its value, with the escapes (\\u0041) undone.
    if (typeof body === 'string' && body && body !== raw) texts.push(body)
    let undecodable = false
    if (raw) {
      const plain = plainOf(raw)
      if (plain === null) undecodable = true
      else if (plain !== raw) texts.push(plain)
    }
    return { body: null, whole: true, texts, undecodable }
  }

  /*
   * The text with the rules in `names` replaced (the same string when nothing matched). A JSON object or array is
   * redacted leaf by leaf; any other body is redacted as typed. `left` names rules that still match a body that is
   * not a JSON object (only its decoded form had the match, which cannot be put back safely): the caller refuses it.
   */
  function redactJsonBody(raw, names) {
    const bt = bodyTexts(raw)
    const hit = new Set()
    const state = {}
    let out = raw
    if (!bt.whole) {
      mapTexts(bt.body, (s) => redactWithRules(s, names, state, hit))
      if (hit.size) out = JSON.stringify(bt.body)
    } else {
      const t = redactWithRules(raw, names, state, hit)
      if (hit.size) out = t
    }
    const plainObject = bt.body && !Array.isArray(bt.body)
    const left = plainObject
      ? []
      : [...new Set(scan(bodyTexts(out).texts.join('\n')).filter((h) => redactable(h) && names.has(h.name)).map((h) => h.name))]
    return hit.size ? { raw: out, rules: [...hit].sort(), left } : { raw, rules: [], left }
  }

  // --- the send ---

  /*
   * Everything decided about one outgoing body: its length, the rules it
   * matches, and what to do. `blocked` holds rule names when a hit's action is
   * block; `warn` holds the rule names to ask the user about (the strictest
   * action is warn). Otherwise the body is redacted per the hits' actions.
   */
  const redactable = (h) => h.tier !== 'flag' && (h.action === 'redact' || h.action === 'warn')
  // The length of the text that goes out, so it matches the hash.
  const sentChars = (red) => { const t = sentText(red); return t ? { chars: t.length } : {} }
  // The model name, when the request's own JSON states it at the top level.
  // Not message text (SKIP_KEY keeps it out of the scanner); recorded only if
  // it looks like a model id of at most 100 chars, otherwise omitted (never cut).
  const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$/
  function bodyModel(body) {
    const m = typeof body.model === 'string' ? body.model.trim() : ''
    return m && MODEL_RE.test(m) ? m : ''
  }
  function inspect(raw) {
    let body = null
    try { body = JSON.parse(raw) } catch { /* not JSON: length only */ }
    const isObj = body && typeof body === 'object' && !Array.isArray(body)
    const text = isObj ? messageText(body) : ''
    const facts = { chars: text ? text.length : raw.length }
    // Only with consent, and only for a send that goes out: a blocked or
    // cancelled send's text never leaves the page, not even to local Shield.
    const hashable = config.consented ? text : ''
    // What the rules read: every leaf of a JSON object or array, else the whole text with its decoded form.
    const decide = bodyTexts(raw).texts.join('\n')
    // pii and flag rules scan head and tail of a text over SCAN_MAX; say so
    const oversize = decide.length > SCAN_MAX
    if (!config.consented) return { facts, raw }
    const model = isObj ? bodyModel(body) : ''
    if (model) facts.model = model // metadata the page's own request states, like chars
    // The register's decision never depends on readable text: a body with none (form-encoded, plain, a JSON array)
    // to an app the firm restricts is stopped or warned about all the same.
    const hits = decide ? scan(decide) : registerHits()
    const lastFlags = (text ? scan(text) : [])
    facts.flags = lastFlags.map((h) => `${h.tier}:${h.name}`) // last message, as Python
    if (oversize) facts.flags.push('flag:oversize')
    if (!governing()) return { text: hashable, facts, raw }
    if (!core) return { facts: { ...facts, verdict: 'blocked' }, raw, blocked: ['core_missing'] } // stopped: no text out
    const top = hits.reduce((m, h) => Math.max(m, ORDER[h.action]), 0)
    const named = (a) => hits.filter((h) => h.action === a).map((h) => h.name)
    if (top === ORDER.block) {
      return { facts: { ...facts, verdict: 'blocked' }, raw, blocked: named('block') } // stopped: no text out
    }
    const names = new Set(hits.filter(redactable).map((h) => h.name))
    if (top === ORDER.warn) {
      const keep = new Set(hits.filter((h) => h.tier !== 'flag' && h.action === 'redact').map((h) => h.name))
      return { text: hashable, facts, raw, warn: { labels: named('warn'), names, keep } }
    }
    let out = raw
    let redactions = []
    if (names.size) {
      const red = redactJsonBody(raw, names)
      // A match that only the decoded form of a text body had cannot be taken out of it: stopped, never sent as it was.
      if (red.left.length) return { facts: { ...facts, verdict: 'blocked' }, raw, blocked: red.left }
      ;({ raw: out, rules: redactions } = red)
    }
    facts.redactions = redactions
    facts.verdict = redactions.length ? `redacted(${redactions.length})` : config.mode
    // Hash and length both describe the text that actually goes out.
    const sent = out === raw ? hashable : (hashable && sentText(out))
    if (sent) facts.chars = sent.length
    return { text: sent, facts, raw: out }
  }

  /*
   * warn: the send waits on the user, who answers through the relay's bar
   * (isolated world; this page can't be trusted to draw it). Results are
   * matched by send_id; one for an id that isn't waiting is ignored. Timeout
   * cancels: the original is never sent without an explicit choice.
   */
  const WARN_MS = 60_000
  const CHOICES = ['redacted', 'sent', 'cancelled', 'removed']
  const waiting = new Map()
  function askUser(sendId, labels, file) {
    // No live relay to show the bar: don't hang, redact (never send the original).
    if (!port) return Promise.resolve('no_relay')
    return new Promise((resolve) => {
      const timer = setTimeout(() => { waiting.delete(sendId); resolve('cancelled') }, WARN_MS)
      waiting.set(sendId, { resolve, timer })
      try { port.postMessage(file ? { t: 'warn', send_id: sendId, labels, file: true, name: file.name } : { t: 'warn', send_id: sendId, labels }) } catch { relayGone() }
    })
  }
  // The relay closed its end: nothing can answer, so every held send goes redacted.
  function relayGone() {
    port = null
    for (const [id, w] of [...waiting]) { clearTimeout(w.timer); waiting.delete(id); w.resolve('no_relay') }
    for (const [id, w] of [...firmWaiting]) { clearTimeout(w.timer); firmWaiting.delete(id); w.resolve(w.fail('no_relay')) }
    for (const [id, w] of [...firmFileWaiting]) { clearTimeout(w.timer); firmFileWaiting.delete(id); w.reject(new Error('no_relay')) }
  }
  // Only reached from the relay's port; an id that isn't waiting is ignored.
  function answered(sendId, choice) {
    const w = typeof sendId === 'string' && waiting.get(sendId)
    if (!w || !CHOICES.includes(choice)) return
    clearTimeout(w.timer)
    waiting.delete(sendId)
    w.resolve(choice)
  }

  /*
   * The firm's own sensitive-term rules live in the relay. For one outgoing body this sends its string leaves over
   * the private port and waits for the verdict: 'go' (with the body rewritten when the rules redacted something),
   * 'block' or 'cancel'. With rules in force and no relay to ask, the send is refused: it cannot be checked.
   */
  const firmWaiting = new Map()
  // Observe mode asks too: the relay records the firm flags (action 'log') and never changes the send, so a firm
  // rule that matches stays in the record while a firm is watching before it enforces.
  const firmNeeded = () => config.firm === true && governing()
  function firmStage(sendId, raw) {
    const pass = Promise.resolve({ action: 'go', raw, count: 0 })
    // Observe mode never stops a send: a check that cannot be made lets it go unrecorded.
    const observing = config.mode === 'observe'
    const fail = (reason) => (observing ? { action: 'go', raw, count: 0 } : { action: 'block', reason })
    if (!firmNeeded()) return pass
    // Every string of a JSON object or array; any other body (plain or form-encoded text, a bare JSON value) is
    // checked whole, with its decoded form beside it.
    const { body, whole, texts, undecodable } = bodyTexts(raw)
    // The decoded form could not be made, so a term the receiver reads may be hidden from the check: unchecked.
    if (undecodable) return Promise.resolve(fail('firm:unchecked'))
    if (!texts.length) return pass
    if (!port) return Promise.resolve(fail('no_relay'))
    return new Promise((resolve) => {
      // The relay's own bar times out at WARN_MS; this is the backstop if it never answers.
      const timer = setTimeout(() => { firmWaiting.delete(sendId); resolve(fail('no_relay')) }, WARN_MS + 5000)
      firmWaiting.set(sendId, { resolve, timer, body, raw, whole, texts, size: texts.length, fail })
      try { port.postMessage({ t: 'firm', id: sendId, texts }) } catch { relayGone() }
    })
  }
  function firmAnswered(c) {
    const w = typeof c.id === 'string' && firmWaiting.get(c.id)
    if (!w) return
    clearTimeout(w.timer)
    firmWaiting.delete(c.id)
    if (c.action === 'block' || c.action === 'cancel') return w.resolve(config.mode === 'observe' ? w.fail() : { action: c.action })
    if (c.action !== 'go') return w.resolve(w.fail())
    if (Array.isArray(c.texts)) {
      if (c.texts.length !== w.size || !c.texts.every((t) => typeof t === 'string')) return w.resolve(w.fail())
      if (w.whole) {
        // Only the text as sent can be rewritten; a change that only the decoded form has cannot be put back.
        if (c.texts.some((t, k) => k > 0 && t !== w.texts[k])) return w.resolve(w.fail('unmappable'))
        return w.resolve({ action: 'go', raw: c.texts[0], count: Number(c.count) || 0 })
      }
      let i = 0
      mapLeaves(w.body, () => c.texts[i++])
      return w.resolve({ action: 'go', raw: JSON.stringify(w.body), count: Number(c.count) || 0 })
    }
    w.resolve({ action: 'go', raw: w.raw, count: 0 })
  }

  /*
   * Files: the firm's rules are matched in the relay, so a file's decoded text goes there over the same private port.
   * Resolves to one list of {name, action} per text (empty when nothing matched); rejects when no relay answers, which
   * the caller turns into a block (outside observe mode). Only rule ids come back, never terms, names or reasons.
   */
  const firmFileWaiting = new Map()
  const FIRM_FILE_MS = 20_000
  const firmFilesNeeded = () => config.firm === true && filesGoverned()
  function firmFiles(texts) {
    if (!port) return Promise.reject(new Error('no_relay'))
    const id = newId()
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { firmFileWaiting.delete(id); reject(new Error('timeout')) }, FIRM_FILE_MS)
      firmFileWaiting.set(id, { resolve, reject, timer, size: texts.length })
      try { port.postMessage({ t: 'firm-files', id, texts }) } catch { relayGone() }
    })
  }
  const FIRM_HIT = /^((timeout:)?fr_[0-9a-f]{8}|unchecked)$/
  function firmFilesAnswered(c) {
    const w = typeof c.id === 'string' && firmFileWaiting.get(c.id)
    if (!w) return
    clearTimeout(w.timer)
    firmFileWaiting.delete(c.id)
    const ok = Array.isArray(c.hits) && c.hits.length === w.size && c.hits.every((l) => Array.isArray(l) &&
      l.every((h) => h && typeof h.name === 'string' && FIRM_HIT.test(h.name) && Object.hasOwn(ORDER, h.action)))
    if (!ok) return w.reject(new Error('bad_answer'))
    w.resolve(c.hits.map((l) => l.map((h) => ({ name: h.name, action: h.action }))))
  }

  // A random id for one send, carrying nothing about it.
  const newId = () => (crypto.randomUUID?.() ??
    Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join(''))

  /*
   * Rows for a send or a file say which layer saw them: this wrapper is the
   * backstop ("network"); the input gate in the isolated world writes "input".
   * When the gate decided a send just now it told us (over the private port)
   * and its id is added, so one send's two rows can be matched.
   */
  let gate = null
  const GATE_MS = 10_000
  /*
   * `text` (a request's last message as sent, after any redaction) never goes on the event:
   * it travels only over the private port, so the relay can have Shield
   * hash it with the proxy's key. The row and the event hold no text.
   */
  function emit(detail, text) {
    if (detail && (detail.kind === 'browser.chat.request' || detail.kind === 'browser.chat.attachment')) {
      detail = { stage: 'network', ...detail }
      // One decision's id goes on the first network row after it, then it is spent.
      if (gate && detail.gate_id === undefined) {
        if (Date.now() - gate.at < GATE_MS) detail.gate_id = gate.id
        gate = null
      }
    }
    if (text && port && detail && detail.kind === 'browser.chat.request') {
      try { port.postMessage({ t: 'capture', row: detail, text }); return } catch { /* relay gone: no hash */ }
    }
    window.dispatchEvent(new CustomEvent('shield-agent-capture', { detail }))
  }

  // What the app gets instead of a reply when block mode stops a send; the
  // same answer the desktop proxy gives.
  function refusal(rules) {
    return new Response(JSON.stringify({
      error: { type: 'coriqo_shield_blocked', message: 'Stopped on this computer: ' + rules.map((r) => (r === 'register_app' ? "your firm's AI tool register restricts this app" : r === 'blocked_app' ? 'your workspace administrator blocked this app' : r)).join(', ') },
    }), { status: 403, headers: { 'content-type': 'application/json', 'x-coriqo-shield': 'blocked' } })
  }

  const CHAT_PATHS = [
    /\/chat_conversations\//, // claude.ai message send
    /\/backend-(api|anon)\/(f\/)?conversation(\?|$)/, // chatgpt.com message send (plain and /f/ paths)
    /\/v1\/messages/, // Messages-API agent wire
    /\/v1\/chat\/completions/,
  ]
  // A built-in send path, or one Shield's policy added: matched whole (no query), never as a prefix.
  // The path is read as the browser resolves it too (dot segments, a relative path, a tab or newline the URL parser
  // drops, a backslash), so "/backend-api/./conversation" is the chat path it will reach. Either reading matching counts.
  const resolvedPath = (raw) => { try { return new URL(String(raw), document.baseURI).pathname } catch { return null } }
  const isChatPath = (path) => {
    const as = String(path)
    const res = resolvedPath(as)
    return (res === null ? [as] : [as, res]).some((x) => CHAT_PATHS.some((re) => re.test(x)) ||
      config.chat_paths.includes(x.split('?')[0]))
  }
  const orig = window.fetch

  // A copy of a body the page can no longer reach: an immutable string or Blob as is, bytes, FormData and
  // URLSearchParams copied; a stream cannot be copied (it is read first, and the text read is what is sent).
  function snapshotBody(b) {
    if (b == null) return b
    if (isForm(b)) {
      const fd = new FormData()
      for (const [k, v] of b.entries()) fd.append(k, v)
      return fd
    }
    if (isBytes(b)) return copyBytes(b)
    if (tagOf(b) === '[object String]') return String(b)
    if (tagOf(b) === '[object URLSearchParams]') return new window.URLSearchParams(b.toString())
    // A Document is live: the page could edit it while the relay answers. Its serialised text is what is checked and sent.
    if (b && b.nodeType === 9) { try { return new window.XMLSerializer().serializeToString(b) } catch { return b } }
    return b
  }
  // A copy of fetch's arguments, taken synchronously at the top of the wrapper, before anything is read or awaited:
  // init copied shallowly with its body and headers copied, a Request cloned. The caller's own objects are never sent.
  function snapshotArgs(input, init) {
    // A failure here propagates: the caller refuses while Shield governs the app or an administrator blocks it, and
    // otherwise sends the page's own arguments as main did. After this, input is a string or a Request, nothing else.
    let i = input
    if (typeof Request !== 'undefined' && i instanceof Request) {
      // A Request's url and method cannot change, so one whose body cannot be cloned is kept as it is: the send path
      // then finds the body unreadable and refuses it where Shield governs the app.
      try { i = i.body ? i.clone() : i } catch { /* keep the Request */ }
    } else if (typeof i !== 'string') i = String(i)
    if (!init || (typeof init !== 'object' && typeof init !== 'function')) return { input: i, init }
    const s = { ...init }
    if (s.method !== undefined) s.method = String(s.method) // read once: the method checked is the method sent
    if (s.body != null) s.body = snapshotBody(s.body)
    if (s.headers && typeof Headers !== 'undefined' && s.headers instanceof Headers) s.headers = new Headers(s.headers)
    else if (s.headers && typeof s.headers === 'object' && !Array.isArray(s.headers)) s.headers = { ...s.headers }
    else if (Array.isArray(s.headers)) s.headers = s.headers.map((h) => (Array.isArray(h) ? [...h] : h))
    return { input: i, init: s }
  }

  // The body to send for the text `out`: the checked snapshot as it is when nothing changed, else the same kind of
  // body carrying the rewritten text (FormData fields put back, everything else kept as it was).
  function bodyFor(body, orig0, out) {
    if (out === orig0) return body
    if (isForm(body)) {
      let red = {}
      try { red = JSON.parse(out) } catch { /* keep the fields */ }
      const next = new FormData()
      const seen = new Map() // how many text values of each name came before: a repeated name is matched by position
      for (const [k, v] of body.entries()) {
        const i = typeof v === 'string' ? (seen.get(k) ?? 0) : 0
        if (typeof v === 'string') seen.set(k, i + 1)
        const r = red && Object.prototype.hasOwnProperty.call(red, k) ? (Array.isArray(red[k]) ? red[k][i] : (i === 0 ? red[k] : undefined)) : undefined
        if (typeof v === 'string') next.append(k, typeof r === 'string' ? r : v)
        else next.append(k, v, v && v.name)
      }
      return next
    }
    return tagOf(body) === '[object URLSearchParams]' ? new window.URLSearchParams(out) : out
  }

  // One send whose body is in hand as a string: inspect, maybe rewrite,
  // ask or stop, record, then send.
  function send(self, input, init, raw0, wire) {
    // `input` and `init` are the snapshot taken at the top of the wrapper: what is checked is what is sent.
    // Ties this send's reply row to it, however many sends overlap.
    const sendId = newId()
    if (!firmNeeded()) return sendChecked(self, input, init, raw0, raw0, wire, sendId, 0)
    return firmStage(sendId, raw0).then((fs) => {
      if (fs.action !== 'go') {
        const chars = sentText(raw0).length || raw0.length
        emit({ kind: 'browser.chat.request', app, wire: wire.slice(0, 60), send_id: sendId, chars,
          verdict: fs.action === 'cancel' ? 'warned\u2192cancelled' : 'blocked', ...(fs.reason ? { reason: fs.reason } : {}) })
        return refusal(['firm rule'])
      }
      return sendChecked(self, input, init, raw0, fs.raw, wire, sendId, fs.count)
    })
  }
  /*
   * The warn bar for one body, shared by fetch and async XHR. Resolves to the text to send, or null when the person
   * cancelled or the warned hits cannot all be taken out of this body: it is never sent with them still in, whatever
   * the answer (a "redact" answer, or no bar to ask, is not a way to send what redaction cannot remove).
   */
  function warnBody(sendId, raw, r, base) {
    const { facts, warn, text } = r
    return askUser(sendId, warn.labels).then((choice) => {
      const note = (verdict, extra) => emit({ kind: 'browser.chat.request', ...base, ...facts, ...extra, verdict })
      if (choice === 'cancelled') { note('warned\u2192cancelled'); return null } // not sent: no text
      const anyway = choice === 'sent' // Send anyway skips only the warned hits: redact-tier ones still go
      const { raw: red, rules, left } = redactJsonBody(raw, anyway ? warn.keep : warn.names)
      if (left.length || (!anyway && !warn.labels.every((l) => rules.includes(l)))) {
        note('blocked', { reason: 'unremovable' })
        return null
      }
      const extra = choice === 'no_relay' ? { reason: 'no_relay' } : {}
      emit({ kind: 'browser.chat.request', ...base, ...facts, redactions: rules, ...extra, verdict: anyway ? 'warned\u2192sent' : 'warned\u2192redacted',
        ...sentChars(red) }, text && sentText(red))
      return red
    })
  }
  /*
   * Where nothing can ask (a beacon, a synchronous XHR): the text with the warned hits redacted, or null when they
   * cannot all be taken out (a flag-tier hit, the firm's register, a match redaction does not reach): then it is refused.
   */
  function warnRemoval(r) {
    const red = redactJsonBody(r.raw, r.warn.names)
    return red.left.length || !r.warn.labels.every((l) => red.rules.includes(l)) ? null : red.raw
  }
  // The refusal record for a warned body that nothing could ask about and redaction cannot clean.
  function refuseUnremovable(r, base) {
    emit({ kind: 'browser.chat.request', ...base, ...r.facts, verdict: 'blocked', reason: 'unremovable' }, '')
    try { port && port.postMessage({ t: 'notice', message: true, labels: r.warn.labels, verdict: 'blocked' }) } catch { /* relay gone */ }
  }

  // `orig0` is the body as the page made it; `raw` is the same after the firm rules' redaction (equal when none).
  function sendChecked(self, input, init, orig0, raw, wire, sendId, firmCount) {
    lastInspected = Date.now()
    const { facts, raw: out, blocked, warn, text } = inspect(raw)
    if (firmCount && (!facts.verdict || facts.verdict === config.mode)) facts.verdict = `redacted(${firmCount})`
    const base = { app, wire: wire.slice(0, 60), send_id: sendId }
    if (warn) {
      return warnBody(sendId, raw, { facts, warn, text }, base).then((red) =>
        (red === null ? refusal(warn.labels) : go(self, input, init, orig0, red, facts, sendId)))
    }
    emit({ kind: 'browser.chat.request', ...base, ...facts }, blocked ? '' : text)
    if (blocked) {
      // The app just puts the text back in the box; say why. Rule names only.
      try { port && port.postMessage({ t: 'notice', message: true, labels: blocked, verdict: 'blocked' }) } catch { /* relay gone */ }
      return Promise.resolve(refusal(blocked))
    }
    return go(self, input, init, orig0, out, facts, sendId)
  }

  function go(self, input, init, raw, out, facts, sendId) {
    let args = [input, init]
    if (out !== raw) {
      args = init && init.body != null
        ? [input, { ...init, body: bodyFor(init.body, raw, out) }]
        : [new Request(input, { body: out }), init]
    }
    return orig.apply(self, args).then((res) => {
      emit({ kind: 'browser.chat.status', app, chars: facts.chars, ok: res.ok, status: res.status })
      if (config.consented && covered && res.ok &&
          /event-stream/.test(res.headers.get('content-type') || '')) {
        try { watchReply(res.clone(), sendId) } catch { /* the reply is the app's, whatever happens here */ }
      }
      return res
    })
  }

  /*
   * Canary: chat POSTs that look like a send but that CHAT_PATHS didn't
   * recognise. Three in ten minutes with no send inspected means the site
   * probably changed; say so (path prefix only, no body) instead of failing
   * silently open.
   */
  const LOOSE_SEND = /conversation|completion|chat|messages/i
  // Requests that look like a send by name but are not one: an upload (handled
  // as a file, see below), Datadog telemetry, the realtime channel and ChatGPT's
  // prepare call. They never count toward "Shield may be out of date".
  const NOT_A_SEND = /\/(files|uploads?|attachments)(\/|$|\?)|\/wiggle\/upload-file$|\/backend-api\/files|\/backend-api\/f\/conversation\/prepare|\/realtime\/|\/api\/v2\/rum|\/backend-api\/(sentinel|bazaar)\//i
  const CANARY_MS = 10 * 60_000
  let unmatched = []
  let lastInspected = 0
  function canary(pathOnly) {
    const now = Date.now()
    unmatched = unmatched.filter((t) => now - t < CANARY_MS)
    unmatched.push(now)
    if (unmatched.length >= 3 && now - lastInspected >= CANARY_MS) {
      unmatched = []
      emit({ kind: 'browser.health.unmatched', app, path: pathOnly.slice(0, 60) })
    }
  }

  /*
   * Files. What counts as an upload is decided by shape, never by a path
   * word alone (telemetry posts Blobs too):
   *   (a) a FormData with at least one File/Blob entry, on any path;
   *   (b) a Blob, File, ArrayBuffer or typed array body on a known upload
   *       endpoint: claude.ai .../wiggle/upload-file, or a PUT to ChatGPT's
   *       pre-signed storage (*.oaiusercontent.com/files/<id>/raw).
   * For each file the page computes its SHA-256, and for text-like files up to
   * 5 MB runs Shield's rules on the text (rule names only). The file's bytes
   * and text are never put in an event or kept; the file name goes only into
   * the attachment row for the local Shield, which keeps a keyed hash of it.
   * Same checks as byoai.integrations.shield.inspect_file.
   */
  // By tag, not instanceof: a page's own realm objects (an iframe's Blob) still count.
  const tagOf = (v) => Object.prototype.toString.call(v)
  const isBlob = (v) => { const t = tagOf(v); return t === '[object Blob]' || t === '[object File]' }
  const isBytes = (v) => tagOf(v) === '[object ArrayBuffer]' || ArrayBuffer.isView(v)
  const isForm = (v) => tagOf(v) === '[object FormData]'
  const CLAUDE_UPLOAD = /^\/api\/organizations\/[^/]+\/conversations\/[^/]+\/wiggle\/upload-file\/?$/
  const GPT_UPLOAD_HOST = /\.oaiusercontent\.com$/
  const GPT_UPLOAD_PATH = /^\/files\/[^/]+\/raw\/?$/
  function knownUploadEndpoint(method, url) {
    let u
    try { u = new URL(url, document.baseURI) } catch { return false }
    if (u.protocol !== 'https:') return false
    const host = u.hostname.replace(/\.$/, '') // a trailing dot names the same host
    if (method === 'POST' && host === 'claude.ai') return CLAUDE_UPLOAD.test(u.pathname)
    if (method === 'PUT') return GPT_UPLOAD_HOST.test(host) && GPT_UPLOAD_PATH.test(u.pathname)
    return false
  }
  const copyBytes = (b) => (ArrayBuffer.isView(b)
    ? new Uint8Array(b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength)).buffer
    : b.slice(0))
  // A FormData that carries a file or Blob is an upload (checked as files, its text fields beside them).
  const hasFileEntry = (b) => isForm(b) && [...b.values()].some((v) => typeof v !== 'string')
  const nameOf = (v) => (typeof v.name === 'string' && v.name ? v.name : null)
  /*
   * The files a body carries, or null when it is not an upload; `body` is what
   * must be sent instead of the original, a snapshot taken now, so what is
   * hashed and checked is what goes out even if the page changes its object
   * while the check runs: a FormData is copied, a mutable buffer is copied.
   * On a known endpoint a string, URLSearchParams or Document is read as bytes
   * (sent as the string it was), and a stream, which can't be read without
   * using it up, is recorded as not scanned.
   */
  function uploadOf(body, known) {
    const textPart = (str, mime, sendBody, scanText) => ({
      parts: [{ bytes: new TextEncoder().encode(str).buffer, name: null, raw: true, mime, scanText }], body: sendBody,
    })
    if (isForm(body)) {
      const snap = new FormData()
      const parts = []
      const fields = [] // the text fields that travel with the files: the firm's rules read them too
      for (const [k, v] of body.entries()) {
        snap.append(k, v)
        if (typeof v !== 'string' && isBlob(v)) parts.push({ blob: v, name: nameOf(v) })
        else if (typeof v === 'string') fields.push(v)
      }
      if (parts.length) return { parts, body: snap, fields }
      // A text-only form to a known upload endpoint is read like any other text body there: its fields are the
      // text. `textOnly` lets a caller that also sees a chat path leave it to the chat checks.
      if (known && fields.length) return { ...textPart(fields.join('\n'), 'text/plain', snap), textOnly: true }
      return null
    }
    if (!known) return null
    if (isBlob(body)) return { parts: [{ blob: body, name: nameOf(body), raw: true }], body }
    if (isBytes(body)) { const snap = copyBytes(body); return { parts: [{ bytes: snap, name: null, raw: true }], body: snap } }
    if (typeof body === 'string') return textPart(body, 'text/plain', body)
    const tag = tagOf(body)
    if (tag === '[object URLSearchParams]') {
      const str = body.toString()
      // The rules read the decoded values too ("key%3DAKIA..." hides a key from \b), as the receiver decodes them; a
      // body that cannot be decoded is recorded as not checked.
      const plain = plainOf(str)
      const up = textPart(str, 'application/x-www-form-urlencoded', new window.URLSearchParams(str), plain === null ? undefined : plain)
      if (plain === null) up.parts[0].unchecked = true
      return up
    }
    if (body && body.nodeType === 9) {
      const str = new window.XMLSerializer().serializeToString(body)
      return textPart(str, 'text/html', str)
    }
    if (tag === '[object ReadableStream]') return { parts: [{ stream: true, name: null, raw: true }], body }
    return null
  }

  /*
   * Decide one upload (a list of files). Resolves to 'go' | 'block' | 'remove' |
   * 'cancel' and has already emitted one attachment row per file.
   */
  async function decideUpload(up) {
    const { facts, labels, top, level, fileLevel, flaggedFields, flagsOf } = await assessFiles(app, up.parts, firmFilesNeeded() ? firmFiles : undefined, up.fields)
    // One row per file; `verdictOf` gives each its own outcome.
    const finish = (verdictOf, out) => {
      // The app still shows a file whose upload was refused as attached;
      // tell the user it isn't. Names and rule names go to the relay's bar
      // only, never into an event.
      const stopped = facts.filter((f, i) => /blocked|removed|cancelled/.test(verdictOf(f, i)))
      if (stopped.length && port) {
        try {
          port.postMessage({ t: 'notice', names: stopped.map((f) => f.name || 'a file').slice(0, 5),
            labels: [...new Set(stopped.flatMap((f) => f.hits.map((h) => h.name)))],
            verdict: out === 'block' ? 'blocked' : out === 'go' || out === 'remove' ? 'removed' : 'cancelled' })
        } catch { /* relay gone: the record still says what happened */ }
      }
      facts.forEach((f, i) => emit({
        kind: 'browser.chat.attachment', app, name: f.name && f.name.slice(0, 512), mime: f.mime, bytes: f.bytes,
        sha256: f.sha256, scanned: f.scanned, flags: flagsOf(f), rules_version: RULES.rules_version,
        verdict: verdictOf(f, i),
      }))
      return out
    }
    if (top === 0) return finish(() => 'allowed', 'go')
    if (top === 2) return finish(() => 'blocked', 'block')
    const choice = await askUser(newId(), labels, { name: facts.length === 1 ? (facts[0].name || 'a file') : `${facts.length} files` })
    if (choice === 'sent') return finish((f) => (level(f) > 0 ? 'warned\u2192uploaded' : 'allowed'), 'go')
    if (choice === 'removed') {
      // Only what raised the warning comes out: the flagged files, and the text fields that were flagged; the rest
      // goes on. When nothing would be left to send, or the warning cannot be pinned to an entry, the upload is refused.
      const flagged = new Set(facts.map((f, i) => (fileLevel(f) > 0 ? i : -1)).filter((i) => i >= 0))
      if (flagged.size < facts.length && isForm(up.body)) {
        // The file entries come in the same order as `parts`, the text entries as `fields`.
        const rest = new FormData()
        let n = 0
        let t = 0
        for (const [k, v] of up.body.entries()) {
          if (typeof v !== 'string' && isBlob(v)) { if (flagged.has(n++)) continue } else if (typeof v === 'string' && flaggedFields.has(t++)) continue
          rest.append(k, v)
        }
        up.body = rest
        return finish((f) => (fileLevel(f) > 0 ? 'warned\u2192removed' : 'allowed'), 'go')
      }
      return finish(() => 'warned\u2192removed', 'remove')
    }
    return finish(() => 'cancelled', 'cancel') // cancel, timeout, or no bar to ask on
  }

  /*
   * When there is no time to read the file (a synchronous XHR, a beacon that
   * must answer at once): only the per-app file policy applies. block and warn
   * both stop it (nothing can ask); each file is recorded as not scanned, with
   * its size and no hash. Returns 'go' or 'block'.
   */
  // The firm's register lists this app: nothing can ask here, so a warn stops it too. Observe mode only logs.
  const registerStops = () => config.mode !== 'observe' && !!config.register_app
  function policyOnly(parts, forced) {
    const act = config.mode === 'observe' ? 'allow' : (forced || (registerStops() ? 'block' : (config.files[app] || 'allow')))
    for (const p of parts) {
      emit({
        kind: 'browser.chat.attachment', app, name: p.name ? p.name.slice(0, 512) : null,
        mime: p.blob ? cleanMime(p.blob.type) : cleanMime(p.mime),
        bytes: p.blob ? p.blob.size : (p.bytes ? p.bytes.byteLength : null), sha256: null, scanned: false,
        flags: registerStops() ? ['flag:register_app'] : [],
        rules_version: RULES.rules_version, verdict: act === 'allow' ? 'allowed' : 'blocked',
      })
    }
    return act === 'allow' ? 'go' : 'block'
  }

  /*
   * An administrator's block (signed `blocked_apps`): default deny, as the Mac proxy does. While it is set for this
   * page's app, every write (anything but GET, HEAD, OPTIONS) is refused except a short list of exact sign-in routes
   * (the same anchored routes as `EXEMPT_WRITES` in shield_proxy.py; a test pins the two equal) with no body or a
   * small text body. Any body that is not text (FormData, Blob, bytes, URLSearchParams, a stream, a Document) is
   * refused even on those routes. A path that could be read two ways is never exempt. One helper for fetch, XHR and
   * sendBeacon. Best effort: see docs/shield-sync-protocol.md.
   */
  const EXEMPT_ROUTES = [
    ['^/(?:api/)?auth/(?:callback|signin|signout|session|csrf)$', 'POST'],
    ['^/(?:api/)?(?:login|logout)$', 'POST'],
    ['^/oauth/(?:authorize|token|callback)$', 'POST'],
    ['^/api/organizations/[^/]+/usage$', 'POST'],
  ].map(([src, method]) => ({ re: new RegExp(src), method }))
  const READ_METHODS = ['GET', 'HEAD', 'OPTIONS']
  const EXEMPT_BODY_MAX = 8 * 1024
  // Chat routes of an app whose sends the page-world governor does not inspect (Gemini's batch RPC), named for the record.
  const BLOCK_CHAT_PATHS = [...CHAT_PATHS, /\/_\/BardChatUi\/data\//]
  // The path of a url with its origin, query and fragment removed: all that a record about a blocked write may hold.
  // Derived from the parsed address, never the raw text: a data: URL, leading whitespace with userinfo or a backslash
  // form cannot put text into a record. http(s) and ws(s) give the path only; any other scheme gives the scheme.
  const recordPath = (url) => {
    try {
      if (url == null) return 'unparseable'
      const u = new URL(String(url), document.baseURI)
      return /^(https?|wss?):$/.test(u.protocol) ? u.pathname.slice(0, 60) : u.protocol
    } catch { return 'unparseable' }
  }
  /*
   * The one reading of a request's address. The url is parsed once, against the page's base, and the exemption looks
   * only at that pathname. It is refused (null) when the raw text holds a control character, a space, a fragment or a
   * backslash (a URL parser drops or rewrites those silently), when it cannot be parsed, or when the path as written
   * differs from the path the parser resolved (dot segments, a relative path, a different base).
   */
  function normalPath(url) {
    const raw = String(url)
    if (/[\x00-\x20\x7f#\\]/.test(raw)) return null
    let u
    try { u = new URL(raw, document.baseURI) } catch { return null }
    let rawPath = raw.split('?')[0]
    const origin = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/]*/.exec(rawPath) || /^\/\/[^/]*/.exec(rawPath)
    if (origin) rawPath = rawPath.slice(origin[0].length) || '/'
    return rawPath === u.pathname ? u.pathname : null
  }
  function oddPath(raw) {
    const low = raw.toLowerCase()
    if (!raw.startsWith('/') || raw.includes('//') || raw.includes('\\') || ['%2f', '%5c', '%2e', '%00', '%25'].some((x) => low.includes(x))) return true
    const segs = raw.split('/').slice(1)
    return segs.some((x) => x === '.' || x === '..') || (raw !== '/' && segs[segs.length - 1] === '')
  }
  function blockedWrite(method, url, body) {
    const m = String(method).toUpperCase()
    if (READ_METHODS.includes(m)) return false
    const textBody = body == null || (typeof body === 'string' && body.length <= EXEMPT_BODY_MAX)
    const path = normalPath(url)
    if (path !== null && textBody && !oddPath(path) && !BLOCK_CHAT_PATHS.some((re) => re.test(path)) &&
        EXEMPT_ROUTES.some((e) => e.method === m && e.re.test(path))) return false
    return true
  }
  const blockRowKind = (url, body) => (BLOCK_CHAT_PATHS.some((re) => re.test(recordPath(url))) || body == null || typeof body === 'string'
    ? 'browser.chat.request' : 'browser.chat.attachment')
  // One record for a refused write: the app, the path and the verdict, never the message, the file or the query. It
  // never throws, so a failing record cannot undo the refusal. `kind` forces the row kind (an upload is an attachment).
  const blockedOn = () => config.consented === true && config.blocked_app === true
  function emitBlocked(url, body, kind) {
    try {
      emit({ kind: kind || blockRowKind(url, body), app, wire: recordPath(url), chars: null, verdict: 'blocked', flags: ['flag:blocked_app'] })
    } catch { /* the refusal stands */ }
  }

  // Files are checked only where the user agreed and Shield governs the app.
  const filesGoverned = () => config.consented && (config.register_locked ||
    (!config.paused.includes(app) && (config.apps === null || config.apps[app] === true)))

  /*
   * Which tools the AI ran for this reply, read from a copy of the reply
   * stream as it arrives: tool names and a count of the sources a search
   * returned. The reply's text passes through here only to be parsed as
   * JSON events and is dropped; nothing of it is kept or sent.
   *
   * ChatGPT streams each message as a whole object ({o: "add", v: {message}}):
   * a tool's own message carries author {role: "tool", name: "web.run"}, and
   * the assistant's call to it names it as the recipient. Anthropic-style
   * streams (claude.ai) announce a tool with a content_block_start whose
   * block is a tool_use or server_tool_use.
   */
  const TOOL_NAME = /^[A-Za-z0-9_.:-]{1,48}$/
  const MAX_TOOLS = 12
  const MAX_STREAM = 8 * 1024 * 1024 // stop reading a copy past this; the app keeps its own

  function toolsIn(ev, found) {
    const msg = ev?.v?.message ?? ev?.message
    if (msg && typeof msg === 'object') {
      const role = msg.author?.role
      if (role === 'tool' && typeof msg.author.name === 'string') found.tools.add(msg.author.name)
      else if (role === 'assistant' && typeof msg.recipient === 'string' &&
               msg.recipient !== 'all' && msg.recipient !== 'assistant') found.calls.add(msg.recipient)
      for (const g of msg.metadata?.search_result_groups ?? []) {
        if (g && typeof g.domain === 'string') found.domains.add(g.domain)
      }
    }
    const block = ev?.content_block
    if (ev?.type === 'content_block_start' && block &&
        (block.type === 'tool_use' || block.type === 'server_tool_use') && typeof block.name === 'string') {
      found.tools.add(block.name)
    }
  }

  function summarise(found) {
    // A call is only listed when no tool answered under that name or a
    // longer one (ChatGPT addresses "web", then "web.run" answers).
    const names = [...found.tools]
    for (const call of found.calls) {
      if (!names.some((n) => n === call || n.startsWith(call + '.'))) names.push(call)
    }
    return names.filter((n) => TOOL_NAME.test(n)).slice(0, MAX_TOOLS)
  }

  async function watchReply(copy, sendId) {
    const reader = copy.body?.getReader()
    if (!reader) return
    const decoder = new TextDecoder()
    const found = { tools: new Set(), calls: new Set(), domains: new Set() }
    let pending = ''
    let seen = 0
    const take = (line) => {
      if (!line.startsWith('data:')) return
      const data = line.slice(5).trim()
      if (!data || data === '[DONE]') return
      try { toolsIn(JSON.parse(data), found) } catch { /* a partial or non-JSON line */ }
    }
    try {
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        seen += value.byteLength
        if (seen > MAX_STREAM) { reader.cancel().catch(() => {}); break }
        pending += decoder.decode(value, { stream: true })
        const lines = pending.split('\n')
        pending = lines.pop()
        lines.forEach(take)
      }
      take(pending)
    } catch { /* the stream was cut: report what was seen */ }
    const tools = summarise(found)
    if (!tools.length || !config.consented) return
    // A tool name in a reply stream is a request the model made, never proof it ran.
    emit({ kind: 'browser.chat.reply', app, send_id: sendId, tools, sources: found.domains.size,
           evidence_level: 'observed_requested' })
  }

  // A FormData's text fields as one object, the message the rules read. A name that repeats holds an array of every
  // value in entry order, so no value hides behind a later one; no prototype, so a field called __proto__ is one too.
  function formFields(b) {
    const fields = Object.create(null)
    for (const [k, v] of b.entries()) {
      if (typeof v !== 'string') continue
      if (!(k in fields)) fields[k] = v
      else if (Array.isArray(fields[k])) fields[k].push(v)
      else fields[k] = [fields[k], v]
    }
    return fields
  }

  // A body that is text however it was wrapped, read at once: a string, a String object, an ArrayBuffer or typed
  // array, URLSearchParams, a Document, or FormData (its text fields as one JSON object, the message). null when it
  // cannot be read without waiting (a Blob, a stream) or is not text.
  function bodyText(b) {
    if (typeof b === 'string') return b
    const tag = tagOf(b)
    if (tag === '[object String]') return String(b)
    if (tag === '[object ArrayBuffer]' || ArrayBuffer.isView(b)) {
      try { return new TextDecoder().decode(b) } catch { return null }
    }
    if (tag === '[object URLSearchParams]') return b.toString()
    if (isForm(b)) return JSON.stringify(formFields(b))
    if (b && b.nodeType === 9) { try { return new window.XMLSerializer().serializeToString(b) } catch { return null } }
    return null
  }

  const refuseFile = () => refusal(['file upload'])
  const failed = () => Promise.reject(new TypeError('Failed to fetch'))
  // `chatPath` is the path when the upload goes to a chat send (a form with files and the message): its text fields
  // are the message, so after the files are decided the chat checks read and may redact them; null for any other upload.
  function uploadFlow(self, input, init, up, chatPath) {
    const message = chatPath !== null && !!up.fields && up.fields.length > 0
    if (message) up.fields = [] // read once, by the chat checks below (their redaction and bar), not twice
    return decideUpload(up).then((out) => {
      if (out === 'block' || out === 'cancel') return refuseFile()
      if (out === 'remove') return failed()
      // The snapshot's init, never the caller's: the body sent is the one that was checked.
      const next = { ...init, body: up.body }
      return message ? send(self, input, next, bodyText(up.body), chatPath) : orig.apply(self, [input, next])
    })
  }
  // A fetch(Request): the body is read from a clone, and what is checked is
  // what is sent, as a new Request built from the same snapshot.
  async function requestFlow(self, input, init, known, ct) {
    let up = null
    try {
      up = /^multipart\/form-data/i.test(ct)
        ? uploadOf(await input.clone().formData(), known)
        : uploadOf(await input.clone().blob(), known)
    } catch {
      // Could not read it: pass it on, unless files are blocked, which is not bypassed by that.
      return (config.files[app] === 'block' || registerStops()) && config.mode !== 'observe' ? refuseFile() : orig.call(self, input, init)
    }
    if (!up) return orig.call(self, input, init)
    const out = await decideUpload(up)
    if (out === 'block' || out === 'cancel') return refuseFile()
    if (out === 'remove') return failed()
    const headers = {}
    for (const [k, v] of input.headers) if (!(isForm(up.body) && k.toLowerCase() === 'content-type')) headers[k] = v
    return orig.call(self, new Request(input, { body: up.body, headers }), init)
  }

  // A chat body that couldn't be read: refused while Shield governs the app
  // (a page that retries in another form must not get an unchecked send).
  // A body the page sent that could not be read or checked in time is refused while Shield governs the app.
  const strictNow = () => governing() && config.mode !== 'observe'
  function emitUnchecked(path, why) {
    const strict = strictNow()
    emit({ kind: 'browser.chat.request', app, chars: null, wire: path.slice(0, 60),
      ...(strict ? { verdict: 'blocked', flags: [why || 'flag:unreadable'] } : {}) })
    return strict
  }
  function unreadableChat(self, input, init, path, consumed) {
    if (emitUnchecked(path)) return refusal(['unreadable'])
    return consumed ? null : orig.call(self, input, init)
  }

  // The checker didn't load (or the page put something in its place): say so once; sends are refused above.
  if (!core && covered) emit({ kind: 'browser.health.core_missing', app })

  window.fetch = function (input0, init0) {
    // (a) The snapshot comes first, before anything is read or awaited: the firm check and the warn bar take time and
    // the page can change its init, its body object or its Request meanwhile. Only the snapshot is checked and sent.
    let snap
    try { snap = snapshotArgs(input0, init0) } catch { return strictNow() || blockedOn() ? Promise.reject(new TypeError('Failed to fetch')) : orig.apply(this, arguments) /* an ungoverned app sends as main did */ }
    const { input, init } = snap
    let url = ''
    try { url = typeof Request !== 'undefined' && input instanceof Request ? input.url : String(input) } catch { /* unreadable */ }
    const path = url.replace(/^https?:\/\/[^/]+/, '')
    const pathOnly = path.split('?')[0]
    try {
      const isRequestObject = typeof Request !== 'undefined' && input instanceof Request
      // Only sends: chat wires take a POST. A GET (a read), or a PUT/PATCH/DELETE
      // to a matching path (a rename, a delete), is not a message.
      const method = String((init && init.method) || (isRequestObject ? input.method : 'GET')).toUpperCase()
      const isChat = isChatPath(path)
      const body = init && init.body
      // A Request carries its body itself (init.body absent): its clone is read.
      const inRequest = isRequestObject && !(init && init.body != null)
      if (config.consented && config.blocked_app) {
        // An administrator's order (default deny, see blockedWrite): refused before anything else looks at the request,
        // whatever the mode and whatever `apps` says. A person's pause does not lift it. A Request object's body is a
        // stream, so it counts as a body that is not text. The record names the app, never the message or the file.
        const wb = inRequest ? (input.body != null ? input.body : null) : body
        if (blockedWrite(method, url, wb)) {
          emitBlocked(url, wb)
          return Promise.resolve(refusal(['blocked_app']))
        }
      }
      if (filesGoverned() && (method === 'POST' || method === 'PUT')) {
        const known = knownUploadEndpoint(method, url)
        if (!inRequest) {
          const up = uploadOf(body, known)
          // A text-only form on a chat path is the message: the chat checks below read it.
          if (up && !(up.textOnly && isChat && method === 'POST')) return uploadFlow(this, input, init, up, isChat && method === 'POST' ? path : null)
        } else {
          const ct = String(input.headers.get('content-type') || '')
          if (/^multipart\/form-data/i.test(ct) || known) return requestFlow(this, input, init, known, ct)
        }
      }
      if (method === 'POST' && !isChat && covered && LOOSE_SEND.test(pathOnly) && !NOT_A_SEND.test(pathOnly)) {
        canary(pathOnly)
      }
      if (method === 'POST' && isChat) {
        const self = this
        const text = bodyText(body)
        if (text !== null) return send(self, input, init, text, path)
        // Found live: after a refusal claude.ai resends the same message with a non-string body. A body that can't
        // be read here must not go out unchecked while Shield governs the app: it is refused.
        const unreadable = () => unreadableChat(self, input, init, path, true)
        if (inRequest) {
          // A Request carries its body as a stream: read a copy, so the send can still be inspected and rewritten.
          return input.clone().text().then(
            (raw) => send(self, input, init, raw, path),
            () => unreadable() || orig.call(self, input, init))
        }
        if (isBlob(body)) {
          // A Blob is the message itself and is immutable: read it, send it as it was.
          return body.text().then((raw) => send(self, input, init, raw, path), () => unreadableChat(self, input, init, path))
        }
        if (body != null) {
          // A stream can be read only once: read it whole, then send the text that was checked.
          const next = { ...init, body: undefined }
          delete next.duplex
          return new Response(body).text().then(
            (raw) => send(self, input, { ...next, body: raw }, raw, path),
            () => unreadable() || Promise.reject(new TypeError('Failed to fetch')))
        }
      }
    } catch {
      // Capture must never break the chat, but a check that threw is not a pass while Shield governs the app.
      if (strictNow() || blockedOn()) return Promise.reject(new TypeError('Failed to fetch'))
    }
    // Nothing to check, or checking is not required here: the snapshot goes, never the caller's live arguments.
    return orig.call(this, input, init)
  }

  /*
   * XMLHttpRequest: ChatGPT uploads the file itself to its storage host with an
   * XHR PUT. Only an upload (see uploadOf) is held; every other request goes
   * straight to the original send, untouched. State is per open(): a held body
   * is never sent after the page aborts or opens the request again.
   */
  /*
   * WebSocket: a socket carries chat too. While an administrator has blocked this app, a new socket is refused
   * and a send on one opened earlier (before the policy arrived) is dropped and the socket closed. The record names
   * the app only. Without the block nothing changes.
   */
  function armWebSocket(w) {
    try {
      if (!w || typeof w.WebSocket !== 'function' || w.__shieldWsPatched) return
      Object.defineProperty(w, '__shieldWsPatched', { value: true })
      const OrigWS = w.WebSocket
      const origWsSend = OrigWS.prototype.send
      const wsBlocked = () => config.consented === true && config.blocked_app === true
      OrigWS.prototype.send = function () {
        if (wsBlocked()) {
          emit({ kind: 'browser.chat.request', app, wire: 'websocket', chars: null, verdict: 'blocked', flags: ['flag:blocked_app'] })
          try { this.close(1000, 'blocked') } catch { /* already closed */ }
          return undefined
        }
        return origWsSend.apply(this, arguments)
      }
      w.WebSocket = new Proxy(OrigWS, {
        construct(target, args, newTarget) {
          if (wsBlocked()) {
            emit({ kind: 'browser.chat.request', app, wire: 'websocket', chars: null, verdict: 'blocked', flags: ['flag:blocked_app'] })
            throw new w.DOMException('Shield: your workspace administrator blocked this app', 'SecurityError')
          }
          return Reflect.construct(target, args, newTarget)
        },
      })
    } catch { /* a frame going away, or a socket-less page: nothing to arm */ }
  }
  armWebSocket(window)

  if (typeof XMLHttpRequest !== 'undefined') {
    const XP = XMLHttpRequest.prototype
    const origOpen = XP.open
    const origSend = XP.send
    const origAbort = XP.abort
    const meta = new WeakMap()
    XP.open = function (method, url) {
      // Every argument is coerced once and the same primitives go to the native call and into the record, so an object
      // whose toString changes per call cannot make the recorded address differ from the requested one. A coercion
      // error propagates as native open would raise it, before any record is changed (no record then: a later send
      // is refused while governed or blocked, see send). The record is made before the native call, which fires
      // readystatechange synchronously (a handler may send() at once and is checked against this record); a failed
      // native open puts back what was there, unless a newer open() has recorded since.
      const a = [...arguments]
      if (a.length > 0) a[0] = String(method)
      if (a.length > 1) a[1] = String(url)
      if (a.length < 2) return origOpen.apply(this, a) // native raises its TypeError
      // The credentials are coerced here too (null and undefined stay as they are, as native reads them), so no page
      // code runs between the record and the native call except the readystatechange event.
      for (const i of [3, 4]) if (a.length > i && a[i] !== null && a[i] !== undefined) a[i] = String(a[i])
      const prev = meta.get(this)
      // sync follows the native coercion: false, 0, '' and null all mean synchronous
      // abs: the address as the browser resolves it now, against the page's base (a <base> change later cannot move it).
      let abs = null
      try { abs = new URL(a[1], document.baseURI).href } catch { /* native open raises it */ }
      // an undefined third argument is async, as native reads it
      const rec = { method: a[0].toUpperCase(), url: a[1], abs, sync: a.length > 2 && a[2] !== undefined && !a[2], token: {}, held: false }
      meta.set(this, rec)
      try { return origOpen.apply(this, a) } catch (e) { if (meta.get(this) === rec) { if (prev) meta.set(this, prev); else meta.delete(this) } throw e }
    }
    XP.abort = function () {
      const m = meta.get(this)
      if (m) { m.token = {}; m.held = false }
      return origAbort.apply(this, arguments)
    }
    /*
     * A refused upload ends the way a network failure does: readyState 4,
     * status 0, readystatechange, error, loadend (and the upload's own).
     * Done by really sending the request to a blob: address nothing serves, so
     * the browser produces those events itself; if that can't be done the
     * events are dispatched by hand.
     */
    function failLikeNetwork(xhr) {
      try {
        origOpen.call(xhr, 'POST', `blob:${location.origin || 'null'}/${newId()}`, true)
        origSend.call(xhr, ' ')
        return
      } catch { /* fall back below */ }
      const fire = (t, type) => { try { t.dispatchEvent(new window.ProgressEvent(type)) } catch { /* nothing to tell */ } }
      try { origAbort.call(xhr) } catch { /* not open */ }
      for (const t of [xhr.upload, xhr]) { if (t) { fire(t, 'error'); fire(t, 'loadend') } }
    }
    // One chat body, checked by the page's own rules (the firm's came first), then sent or failed. `body` is the
    // snapshot, `orig0` its text and `raw` that text after the firm's redaction.
    function chatXhr(xhr, m, body, orig0, raw, p, firmCount, sendId) {
      lastInspected = Date.now()
      const r = inspect(raw)
      if (firmCount && (!r.facts.verdict || r.facts.verdict === config.mode)) r.facts.verdict = `redacted(${firmCount})`
      const base = { app, wire: p.slice(0, 60), send_id: sendId }
      let out = r.raw
      if (r.warn && !r.blocked) {
        const removed = warnRemoval(r)
        if (removed === null) {
          // The warned hits cannot all be redacted. A synchronous send cannot ask: refused. An async one is held
          // for the same bar fetch shows; nothing goes out until the person answers.
          if (m.sync) { refuseUnremovable(r, base); throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': Failed to load", 'NetworkError') }
          const token = m.token
          m.held = true
          warnBody(sendId, r.raw, r, base).then((red) => {
            const cur = meta.get(xhr)
            if (cur !== m || cur.token !== token || xhr.readyState !== 1) return // aborted or reopened while held
            m.held = false
            if (red === null) failLikeNetwork(xhr)
            else origSend.call(xhr, bodyFor(body, orig0, red))
          }).catch(() => {
            // emit or bodyFor threw: the page sees a network error, never a request left held
            const cur = meta.get(xhr)
            if (cur !== m || cur.token !== token) return
            m.held = false
            failLikeNetwork(xhr)
          })
          return
        }
        out = removed
      }
      emit({ kind: 'browser.chat.request', ...base, ...r.facts,
        ...(r.warn ? { verdict: 'warned\u2192redacted', reason: 'xhr' } : {}) }, r.blocked ? '' : r.text)
      if (r.blocked) {
        try { port && port.postMessage({ t: 'notice', message: true, labels: r.blocked, verdict: 'blocked' }) } catch { /* relay gone */ }
        failLikeNetwork(xhr)
        return
      }
      return origSend.call(xhr, bodyFor(body, orig0, out))
    }
    XP.send = function (body0) {
      const m = meta.get(this)
      // Opened by a path that left no record (a native open kept from before): it cannot be checked, so it is not sent
      // while Shield governs the app. An unopened request is left to native send, which raises its own error.
      if (!m && this.readyState === 1 && config.mode !== 'observe' && (strictNow() || filesGoverned())) {
        throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': Failed to load", 'NetworkError')
      }
      let syncRefused = false
      let body = body0
      // No record of the open (it threw or was never made) is not a pass while governed or blocked.
      if (!m && (strictNow() || blockedOn())) throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': Failed to load", 'NetworkError')
      // A chat send over XHR gets the same decision as over fetch (a page can
      // fall back to XHR after fetch refused it), whatever the body is.
      try {
        const p = m && String(m.abs || m.url).replace(/^https?:\/\/[^/]+/, '')
        if (m && !m.held && config.consented && config.blocked_app && blockedWrite(m.method, m.url, body0)) {
          // An administrator's order, as for fetch and whatever the body is (text, FormData, Blob, bytes): the page's
          // request fails like a refused one, and nothing is sent. Only the inspection below needs a string body.
          emitBlocked(m.url, body0)
          if (!m.sync) return failLikeNetwork(this)
          syncRefused = true // refused below, outside the try that keeps the page working
        } else if (m && !m.held && m.method === 'POST' && body0 != null && isChatPath(p) && !hasFileEntry(body0)) {
          body = snapshotBody(body0) // (a) copied now: what is checked is what is sent
          const now = bodyText(body)
          const strict = strictNow()
          if (now !== null && !firmNeeded()) return chatXhr(this, m, body, now, now, p, 0, newId())
          // The firm rules need the relay's answer, and a Blob its read: a synchronous send can wait for neither.
          if (m.sync) {
            if (strict && (now === null || firmNeeded())) { emitUnchecked(p, now === null ? 'flag:unreadable' : 'firm:unchecked'); syncRefused = true }
          } else if (now === null && !isBlob(body)) {
            if (emitUnchecked(p)) { failLikeNetwork(this); return }
          } else {
            const xhr = this
            const token = m.token
            const sendId = newId()
            m.held = true
            Promise.resolve(now !== null ? now : body.text()).then((orig0) => firmStage(sendId, orig0).then((fs) => {
              const cur = meta.get(xhr)
              if (cur !== m || cur.token !== token || xhr.readyState !== 1) return // aborted or reopened while held
              m.held = false
              if (fs.action === 'go') return chatXhr(xhr, m, body, orig0, fs.raw, p, fs.count, sendId)
              emit({ kind: 'browser.chat.request', app, wire: p.slice(0, 60), send_id: sendId, chars: sentText(orig0).length || orig0.length,
                verdict: fs.action === 'cancel' ? 'warned\u2192cancelled' : 'blocked', ...(fs.reason ? { reason: fs.reason } : {}) })
              failLikeNetwork(xhr)
            })).catch(() => { if (meta.get(xhr) === m && m.token === token) { m.held = false; failLikeNetwork(xhr) } })
            return
          }
        }
      } catch { if (strictNow() || blockedOn()) throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': Failed to load", 'NetworkError') /* a check that threw is not a pass while governed or blocked */ }
      if (syncRefused) throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': Failed to load", 'NetworkError')
      if (m && m.held) throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': The object's state must be OPENED.", 'InvalidStateError')
      let up = null
      try {
        const blockedApp = config.consented && config.blocked_app
        // An administrator's block looks at every upload, whether or not Shield governs the app's files.
        if (m && (filesGoverned() || blockedApp) && (m.method === 'POST' || m.method === 'PUT')) {
          const known = knownUploadEndpoint(m.method, m.abs || m.url)
          // The same snapshot fetch checks: a String object, a text-only form or a mutable buffer is read as it is now
          // and that copy is what goes out.
          const sbody = known || !isBytes(body) ? snapshotBody(body) : body // a buffer to an unknown endpoint is no upload: not copied
          up = uploadOf(sbody, known)
          // A body that is no attachment (text-only form, String object, Document, anything else) sent synchronously
          // to a known upload endpoint is refused like any other synchronous upload (nothing to record).
          if (!up && m.sync && known && body != null) up = { parts: [], body: sbody }
          // Asynchronous, still no upload shape (an empty form, an object the snapshot could not read): its text, when
          // there is any, is checked like any text body; a body that cannot be read is not sent outside observe mode.
          if (!up && !m.sync && known && sbody != null) {
            const t = bodyText(sbody)
            if (t !== null) up = { parts: [{ bytes: new TextEncoder().encode(t).buffer, name: null, raw: true, mime: 'text/plain' }], body: sbody }
            else if (config.mode !== 'observe') {
              policyOnly([{ name: null, mime: 'application/octet-stream' }], 'block')
              failLikeNetwork(this)
              return
            }
          }
        }
      } catch {
        // A check that threw is not a pass while governed.
        // Blocked by an administrator: refused in every mode.
        if ((config.mode !== 'observe' && filesGoverned()) || blockedOn()) throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': Failed to load", 'NetworkError')
        up = null
      }
      if (up && config.consented && config.blocked_app) {
        // The same order for a file the page uploads over XHR: nothing leaves, and the page's request fails.
        emitBlocked(m.url, null, 'browser.chat.attachment')
        if (m.sync) throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': Failed to load", 'NetworkError')
        return failLikeNetwork(this)
      }
      if (!up) return origSend.apply(this, arguments)
      const xhr = this
      if (m.sync) {
        // A synchronous send can't wait for a hash, the relay or the person, so it can't be fully checked: outside
        // observe mode it is refused whatever the body is (each file is recorded as blocked). Observe mode only
        // records it and lets it through.
        if (config.mode !== 'observe') {
          policyOnly(up.parts, 'block')
          throw new window.DOMException("Failed to execute 'send' on 'XMLHttpRequest': Failed to load", 'NetworkError')
        }
        policyOnly(up.parts)
        return origSend.call(xhr, up.body)
      }
      m.held = true
      const token = m.token
      const settle = (out) => {
        const cur = meta.get(xhr)
        if (cur !== m || cur.token !== token || xhr.readyState !== 1) return // aborted or reopened while held
        m.held = false
        if (out === 'go') origSend.call(xhr, up.body)
        else failLikeNetwork(xhr)
      }
      decideUpload(up).then(settle, () => settle(config.mode === 'observe' ? 'go' : 'block'))
    }
  }

  /*
   * Same-origin frames. A page can take a clean fetch or XMLHttpRequest from
   * an iframe it made (claude.ai does: its sends went out through an
   * about:blank frame's native fetch, past every rule). Every same-origin
   * frame the page can reach gets this window's wrappers: when its
   * contentWindow/contentDocument is read, when it is added to the document,
   * when window.open returns it, and when the extension's own script runs in
   * it (manifest: all_frames, match_about_blank).
   */
  function armFrame(w) {
    try {
      if (!w || w === window || w.__shieldCapturePatched) return
      void w.document // throws for a cross-origin frame: not ours to reach, and its sends aren't this page's
      Object.defineProperty(w, '__shieldCapturePatched', { value: true })
      w.fetch = window.fetch
      armWebSocket(w) // a frame's own constructor and send are gated by the same block
      if (typeof XMLHttpRequest !== 'undefined' && w.XMLHttpRequest) {
        const P = w.XMLHttpRequest.prototype
        const XP = XMLHttpRequest.prototype
        P.open = XP.open
        P.send = XP.send
        P.abort = XP.abort
      }
      if (w.navigator && window.navigator && typeof window.navigator.sendBeacon === 'function') {
        w.navigator.sendBeacon = window.navigator.sendBeacon.bind(window.navigator)
      }
    } catch { /* a frame going away: nothing to arm */ }
  }
  Object.defineProperty(window, '__shieldArm', { value: armFrame })
  for (const C of [window.HTMLIFrameElement, window.HTMLFrameElement, window.HTMLObjectElement]) {
    try {
      const proto = C && C.prototype
      for (const [prop, toWin] of [['contentWindow', (v) => v], ['contentDocument', (v) => v && v.defaultView]]) {
        const d = proto && Object.getOwnPropertyDescriptor(proto, prop)
        if (!d || !d.get) continue
        Object.defineProperty(proto, prop, {
          configurable: true, enumerable: d.enumerable,
          get() { const v = d.get.call(this); armFrame(toWin(v)); return v },
        })
      }
    } catch { /* leave that element type alone */ }
  }
  try {
    const armAll = () => { for (let i = 0; i < window.frames.length; i++) armFrame(window.frames[i]) }
    new window.MutationObserver(armAll).observe(document, { childList: true, subtree: true })
    armAll()
  } catch { /* no DOM yet */ }
  try {
    const origOpen = window.open
    if (typeof origOpen === 'function') {
      window.open = function () { const w = origOpen.apply(this, arguments); armFrame(w); return w }
    }
  } catch { /* leave window.open alone */ }

  /*
   * sendBeacon: the same. It has to answer at once, so a `block` file policy
   * returns false right away; otherwise the beacon is checked and, if it may go,
   * sent when the check ends.
   */
  try {
    const nav = window.navigator
    const origBeacon = nav && nav.sendBeacon
    if (typeof origBeacon === 'function') {
      // A beacon answers at once: it can't wait for the relay (the firm's rules) or to read a Blob.
      function beaconChat(target, p, data0) {
        const strict = strictNow()
        const body = snapshotBody(data0)
        const now = bodyText(body)
        if (strict && (now === null || firmNeeded())) { emitUnchecked(p, now === null ? 'flag:unreadable' : 'firm:unchecked'); return false }
        if (now === null) return undefined // observe or not governed: left alone
        lastInspected = Date.now()
        const r = inspect(now)
        const base = { app, wire: p.slice(0, 60), send_id: newId() }
        let out = r.raw
        if (r.warn && !r.blocked) {
          // Nothing can ask here: the warned hits are redacted, or, when redaction cannot remove them, it is refused.
          const removed = warnRemoval(r)
          if (removed === null) { refuseUnremovable(r, base); return false }
          out = removed
        }
        emit({ kind: 'browser.chat.request', ...base, ...r.facts,
          ...(r.warn ? { verdict: 'warned\u2192redacted', reason: 'beacon' } : {}) }, r.blocked ? '' : r.text)
        if (r.blocked) {
          try { port && port.postMessage({ t: 'notice', message: true, labels: r.blocked, verdict: 'blocked' }) } catch { /* relay gone */ }
          return false
        }
        return origBeacon.call(nav, target, bodyFor(body, now, out))
      }
      nav.sendBeacon = function (url, data0) {
        let target = ''
        let data = data0
        let read = false
        // An administrator's block is decided first, in its own guarded step: while it is set, anything that throws
        // (reading the url, copying the body, parsing, recording) refuses the beacon, whatever the mode or any pause.
        // The url and the body are read ONCE, here, and these exact values are what is checked and what is sent: a url
        // whose toString changes, or a body that changes, between a check and a send cannot slip past it.
        if (blockedOn()) {
          try {
            target = String(url)
            data = snapshotBody(data0)
            read = true
            if (blockedWrite('POST', target, data)) { emitBlocked(target, data); return false }
          } catch { emitBlocked(null, null); return false }
        }
        try {
          if (!read) {
            target = String(url) // (a) read now: what is checked is where it goes
            data = snapshotBody(data0) // and what it carries
            read = true // decided on this alone: an empty url must not fall through to the live one
          }
          if (filesGoverned()) {
            const up = uploadOf(data, knownUploadEndpoint('POST', target))
            if (up && !(up.textOnly && isChatPath(target.replace(/^https?:\/\/[^/]+/, '')))) {
              if (config.mode !== 'observe' && (config.files[app] === 'block' || registerStops())) { policyOnly(up.parts); return false }
              decideUpload(up).then((out) => { if (out === 'go') origBeacon.call(nav, target, up.body) },
                () => { if (config.mode === 'observe') origBeacon.call(nav, target, up.body) })
              return true
            }
          }
          const p = target.replace(/^https?:\/\/[^/]+/, '')
          if (data != null && !hasFileEntry(data) && isChatPath(p)) {
            const r = beaconChat(target, p, data)
            if (r !== undefined) return r
          }
        } catch { if (strictNow() || blockedOn()) return false /* a check that threw is not a pass while governed or blocked */ }
        // Always the checked values. Only when nothing could be read at all (an app that is not blocked) does main's
        // behaviour stand: the native call is given the page's own arguments and fails as it would have.
        return read ? origBeacon.call(nav, target, data) : origBeacon.call(nav, url, data)
      }
    }
  } catch { /* no navigator */ }
})()
