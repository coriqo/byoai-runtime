/**
 * Coriqo Shield: the rule engine both worlds share.
 *
 * Loaded before content.js (page world) and before content-relay.js (isolated
 * world), each in its own copy, so the network wrapper and the input gate
 * read messages and files with the same code: the same rules from
 * shield-rules.js, the same validators, placeholders, private-key handling,
 * file text-likeness and SHA-256, and the same policy cleaning. Nothing here
 * keeps text; results are rule names, counts and hashes.
 */
(function () {
  'use strict'
  /*
   * This script runs before any page script, so a `__shieldCore` that already
   * exists was put there by the page. It is not reused: a marker says so, and
   * content.js then fails closed. The real one is defined non-writable and
   * non-configurable, so the page can't replace it afterwards either.
   */
  const has = (k) => Object.prototype.hasOwnProperty.call(window, k)
  if (has('__shieldCore') || has('__shieldCoreTampered')) {
    try { Object.defineProperty(window, '__shieldCoreTampered', { value: true }) } catch { /* already marked */ }
    return
  }

  // Which app each host is, from the generated shield-sites.js (sites.json is the one source).
  const sites = (window.__shieldSites && window.__shieldSites.sites) || []
  const APP_FOR_HOST = {}
  for (const site of sites) for (const h of site.hosts || []) APP_FOR_HOST[h] = site.app
  const APPS = [...new Set(sites.map((x) => x.app))]

  // `getConfig()` is the caller's live policy: {mode, apps, actions, files}.
  function engine(RULES, getConfig) {
    const compile = (list) => (list || []).map(([name, source, flags]) =>
      ({ name, all: new RegExp(source, flags.replace('g', '') + 'g') }))
    const TIERS = [['secret', compile(RULES.secret)], ['pii', compile(RULES.pii)], ['flag', compile(RULES.flag)]]

    const SCAN_MAX = 2_000_000
    const ORDER = { log: 0, redact: 1, warn: 2, block: 3 }
    const isAction = (a) => typeof a === 'string' && Object.prototype.hasOwnProperty.call(ORDER, a)
    // Only valid actions survive; a missing or invalid one falls back to the default.
    const cleanActions = (a) => {
      const out = {}
      for (const tier of ['secret', 'pii', 'flag']) if (a && isAction(a[tier])) out[tier] = a[tier]
      return out
    }
    const FILE_ORDER = { allow: 0, warn: 1, block: 2 }
    const cleanFiles = (f) => {
      const out = {}
      for (const a of APPS) {
        if (f && typeof f[a] === 'string' && Object.prototype.hasOwnProperty.call(FILE_ORDER, f[a])) out[a] = f[a]
      }
      return out
    }

    // A regex hit counts only if the rule's named validator passes on the match.
    function luhn(m) {
      const d = m.replace(/\D/g, '')
      if (d.length < 13 || d.length > 19) return false
      let sum = 0
      for (let i = 0; i < d.length; i++) {
        let n = d.charCodeAt(d.length - 1 - i) - 48
        if (i % 2 === 1) { n *= 2; if (n > 9) n -= 9 }
        sum += n
      }
      return sum % 10 === 0
    }
    function iban(m) {
      const s = m.replace(/\s/g, '').toUpperCase()
      if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(s)) return false
      let rem = 0
      for (const ch of s.slice(4) + s.slice(0, 4)) {
        const v = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch
        for (const dg of v) rem = (rem * 10 + (dg.charCodeAt(0) - 48)) % 97
      }
      return rem === 1
    }
    const VALIDATORS = { luhn, iban }
    const passes = (name, m) => {
      const v = RULES.validators && RULES.validators[name]
      if (!v) return true
      const fn = VALIDATORS[v]
      return fn ? fn(m) : false // an unknown validator never vouches for a hit
    }
    const matchesOf = (rule, text) => {
      const out = []
      for (const m of text.matchAll(rule.all)) if (passes(rule.name, m[0])) out.push(m[0])
      return out
    }

    // What Shield does about one hit: a rule's own action first, else the
    // policy's action for its tier. "observe" mode makes everything a log.
    function actionFor(tier, name) {
      if (getConfig().mode === 'observe') return 'log'
      const own = RULES.rule_actions && RULES.rule_actions[name]
      if (isAction(own)) return own
      const t = getConfig().actions[tier]
      if (isAction(t)) return t
      const d = RULES.default_actions && RULES.default_actions[tier]
      return isAction(d) ? d : 'log'
    }

    // The register's hit for this app, as a list (empty when the app is not on it).
    function registerHits() {
      const reg = getConfig().register_app
      return reg && (reg.action === 'warn' || reg.action === 'block')
        ? [{ tier: 'flag', name: 'register_app', action: getConfig().mode === 'observe' ? 'log' : reg.action }] : []
    }

    // Rules a message matches: [{tier, name, action}] (rule names, never text).
    // The secret tier always reads the full text; pii and flag read the head and
    // tail of a text over SCAN_MAX (and the caller flags it oversize).
    const capped = (text) => (text.length > SCAN_MAX ? text.slice(0, SCAN_MAX / 2) + '\n' + text.slice(-SCAN_MAX / 2) : text)
    function scan(text) {
      const out = []
      const short = capped(text)
      for (const [tier, rules] of TIERS) {
        const t = tier === 'secret' ? text : short
        for (const r of rules) if (matchesOf(r, t).length) out.push({ tier, name: r.name, action: actionFor(tier, r.name) })
      }
      out.push(...firmHits(text))
      // The firm's register lists this app (the relay worked that out from the signed policy): a record shows
      // `flag:register_app` and the verdict, nothing else. Observe mode only logs, as for every rule.
      out.push(...registerHits())
      return out
    }


    /*
     * The firm's own sensitive terms (policy.firm_rules, from a signed managed policy; see
     * byoai.integrations.shield_firm_rules for the wire shape). Same matching as the Python side: tokens, a
     * keyed HMAC-SHA256 digest per token, consecutive digests. A hit is {tier: 'firm', name: <rule id>}, so a
     * record carries `firm:<id>` and never the matched text. Synchronous on purpose: scan() is.
     */
    // Everything is read up to these hard limits; past them the text is reported as not fully checked (a
    // `firm:unchecked` hit, failing closed), never silently cut. Regex rules read overlapping windows so a match that
    // straddles a window edge is still found (up to FIRM_REGEX_OVERLAP characters long).
    const FIRM_MAX_TOKENS = 1_000_000
    const FIRM_MAX_TEXT = 5_000_000
    const FIRM_REGEX_WINDOW = 200_000
    const FIRM_REGEX_OVERLAP = 8_000
    const K256 = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
      0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
      0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
      0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
      0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2])
    function sha256(bytes) {
      const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19])
      const n = bytes.length
      const total = ((n + 9 + 63) >> 6) << 6
      const m = new Uint8Array(total)
      m.set(bytes)
      m[n] = 0x80
      const dv = new DataView(m.buffer)
      dv.setUint32(total - 8, Math.floor((n * 8) / 4294967296))
      dv.setUint32(total - 4, (n * 8) >>> 0)
      const w = new Uint32Array(64)
      for (let off = 0; off < total; off += 64) {
        for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4)
        for (let i = 16; i < 64; i++) {
          const a = w[i - 15]
          const b = w[i - 2]
          const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)
          const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10)
          w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0
        }
        let [a, b, c, d, e, f, g, hh] = h
        for (let i = 0; i < 64; i++) {
          const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))
          const t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K256[i] + w[i]) >>> 0
          const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))
          const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) >>> 0
          hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh
      }
      const out = new Uint8Array(32)
      const ov = new DataView(out.buffer)
      for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i])
      return out
    }
    const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o }
    const toHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('')
    function hmacSha256Hex(keyBytes, msg) {
      const ipad = new Uint8Array(64).fill(0x36)
      const opad = new Uint8Array(64).fill(0x5c)
      for (let i = 0; i < keyBytes.length; i++) { ipad[i] ^= keyBytes[i]; opad[i] ^= keyBytes[i] }
      return toHex(sha256(concat(opad, sha256(concat(ipad, msg)))))
    }
    let utf8 = null
    const utf8Bytes = (t) => (utf8 || (utf8 = new TextEncoder())).encode(t)
    // The same rule as Coriqo's normalise_tokens: NFKC, case fold, runs of letters and digits. toLowerCase is
    // not casefold: the few folds that differ for letters are spelled out.
    const foldCase = (s) => s.toLowerCase().replace(/ß/g, 'ss').replace(/ς/g, 'σ')
    const TOKEN_RX = /[\p{L}\p{N}]+/gu
    const normText = (text) => text.normalize('NFKC')
    const ASCII = /^[\x00-\x7f]*$/
    // [start, end, token] per token, positions in the NFKC text. Folding is done character by character so a
    // character that folds to several (or to a mark that splits a word, as Python does) still maps back.
    function tokenSpans(norm) {
      const out = []
      let folded = norm
      let from = null
      let to = null
      if (ASCII.test(norm)) folded = norm.toLowerCase()
      else {
        folded = ''
        from = []
        to = []
        let i = 0
        for (const ch of norm) {
          const f = foldCase(ch)
          for (let k = 0; k < f.length; k++) { from.push(i); to.push(i + ch.length) }
          folded += f
          i += ch.length
        }
      }
      for (const m of folded.matchAll(TOKEN_RX)) {
        const a = from ? from[m.index] : m.index
        const b = to ? to[m.index + m[0].length - 1] : m.index + m[0].length
        if (out.length >= FIRM_MAX_TOKENS) { out.truncated = true; break }
        out.push([a, b, m[0]])
      }
      return out
    }
    const normalise = (text) => tokenSpans(normText(text)).map((t) => t[2])
    const HEX = /^[0-9a-f]+$/
    const FIRM_ACTION = { flag: 'log', warn: 'warn', redact: 'redact', block: 'block' }
    let firmFor = null
    let firmC = null
    function compileFirm(b) {
      if (!b || typeof b !== 'object' || b.version !== 1 || b.hash !== 'hmac-sha256' || !Array.isArray(b.rules)) return null
      if (typeof b.key !== 'string' || b.key.length < 32 || b.key.length % 2 || !HEX.test(b.key)) return null
      const keyBytes = Uint8Array.from(b.key.match(/../g), (x) => parseInt(x, 16))
      const timeoutMs = Number.isInteger(b.regex_timeout_ms) && b.regex_timeout_ms >= 1 && b.regex_timeout_ms <= 100 ? b.regex_timeout_ms : 5
      const digest = (t) => hmacSha256Hex(keyBytes, utf8Bytes(t))
      const rules = []
      for (const r of b.rules.slice(0, 1000)) {
        if (!r || typeof r.id !== 'string' || !/^fr_[0-9a-f]{8}$/.test(r.id) || !Object.prototype.hasOwnProperty.call(FIRM_ACTION, r.action)) continue
        const m = r.match
        const c = { id: r.id, name: String(r.name || '').slice(0, 300), reason: String(r.reason || '').slice(0, 300), action: FIRM_ACTION[r.action] }
        if (m && m.type === 'regex' && typeof m.pattern === 'string' && m.pattern) {
          try { c.rx = new RegExp(m.pattern, 'g') } catch { c.skipped = true }
        } else if (m && m.type === 'tokens' && Array.isArray(m.tokens)) {
          c.seqs = m.tokens.filter((s) => Array.isArray(s) && s.length && s.every((d) => typeof d === 'string'))
        } else if (m && m.type === 'terms' && Array.isArray(m.terms)) {
          c.seqs = m.terms.map((t) => normalise(String(t)).map(digest)).filter((s) => s.length)
        } else continue
        rules.push(c)
      }
      return { digest, rules, timeoutMs }
    }
    function firm() {
      const b = getConfig().firm_rules || null
      if (b !== firmFor) { firmFor = b; firmC = compileFirm(b) }
      return firmC
    }
    const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now())
    // [[start, end]] a regex rule matched, or null when it overran its budget. An overrun is reported for this text
    // only: the rule is tried again on the next one, never switched off for the page. A long text is read in
    // overlapping windows, each with its own time budget.
    function regexSpans(f, r, text) {
      if (r.skipped) return null
      const out = []
      const end = Math.min(text.length, FIRM_MAX_TEXT)
      for (let from = 0; ; from += FIRM_REGEX_WINDOW - FIRM_REGEX_OVERLAP) {
        const t0 = now()
        for (const m of text.slice(from, from + FIRM_REGEX_WINDOW).matchAll(r.rx)) {
          if (m[0].length) out.push([from + m.index, from + m.index + m[0].length])
          if (now() - t0 > f.timeoutMs) return null
        }
        if (now() - t0 > f.timeoutMs) return null
        if (from + FIRM_REGEX_WINDOW >= end) break
      }
      return out
    }
    function seqSpans(digs, spans, seqs) {
      const out = []
      for (const seq of seqs) {
        const n = seq.length
        for (let i = 0; i + n <= digs.length; i++) {
          if (digs[i] !== seq[0]) continue
          let ok = true
          for (let j = 1; j < n; j++) if (digs[i + j] !== seq[j]) { ok = false; break }
          if (ok) out.push([spans[i][0], spans[i + n - 1][1]])
        }
      }
      return out
    }
    // Hits for `text`: [{tier: 'firm', name, action, label, reason}]. `want` limits it to some rule ids (redaction).
    function firmRun(text, want) {
      const f = firm()
      if (!f || !f.rules.length || !text) return []
      const norm = normText(text)
      let toks = null
      let digs = null
      let truncated = false
      const memo = new Map()
      const out = []
      for (const r of f.rules) {
        if (want && !want.has(r.id)) continue
        let spans
        if (r.rx || r.skipped) {
          if (r.skipped) { out.push({ rule: r, timeout: true, spans: [] }); continue }
          if (norm.length > FIRM_MAX_TEXT) truncated = true
          const s = regexSpans(f, r, norm)
          if (s === null) { out.push({ rule: r, timeout: true, spans: [] }); continue }
          spans = s
        } else {
          if (!toks) {
            toks = tokenSpans(norm)
            if (toks.truncated) truncated = true
            digs = toks.map((t) => { let d = memo.get(t[2]); if (d === undefined) { d = f.digest(t[2]); memo.set(t[2], d) } return d })
          }
          spans = seqSpans(digs, toks, r.seqs)
        }
        if (spans.length) out.push({ rule: r, timeout: false, spans })
      }
      return { f, norm, hits: out, truncated }
    }
    // What a part the firm's rules could not read in full does: the strictest of the rules' own actions, as for a
    // regex that overran (a block or redact rule blocks, a warn rule warns, a flag-only rule logs). [] without rules.
    function firmUnchecked() {
      const f = firm()
      if (!f || !f.rules.length) return []
      const top = f.rules.reduce((m, r) => Math.max(m, ORDER[r.action === 'redact' ? 'block' : r.action]), 0)
      const action = getConfig().mode === 'observe' ? 'log' : top >= ORDER.block ? 'block' : top === ORDER.warn ? 'warn' : 'log'
      return [{ tier: 'firm', name: 'unchecked', action }]
    }
    function firmHits(text) {
      const run = firmRun(text, null)
      if (!run.hits) return []
      return (run.truncated ? firmUnchecked() : []).concat(run.hits.map(({ rule, timeout }) => timeout
        // Fail closed: a pattern that could not be checked in time acts as its rule would have: a block or redact rule
        // blocks (the text it should have caught is unknown), a warn rule warns, a flag-only rule logs.
        ? { tier: 'firm', name: `timeout:${rule.id}`, action: getConfig().mode === 'observe' || rule.action === 'log' ? 'log' : rule.action === 'warn' ? 'warn' : 'block' }
        : { tier: 'firm', name: rule.id, action: getConfig().mode === 'observe' ? 'log' : rule.action }))
    }
    // `[FIRM_n]` for each firm rule in `names` that matches; the text is the NFKC form only when something matched.
    function firmRedact(text, names, state, hit) {
      const want = new Set([...names].filter((n) => /^fr_[0-9a-f]{8}$/.test(n)))
      if (!want.size) return text
      const run = firmRun(text, want)
      if (!run.hits) return text
      const cuts = []
      const seen = state.firm || (state.firm = new Map())
      for (const { rule, timeout, spans } of run.hits) {
        if (timeout || !spans.length) continue
        if (!seen.has(rule.id)) seen.set(rule.id, seen.size + 1)
        hit.add(`firm:${rule.id}`)
        for (const [a, b] of spans) cuts.push([a, b, `[FIRM_${seen.get(rule.id)}]`])
      }
      if (!cuts.length) return text
      cuts.sort((x, y) => x[0] - y[0] || x[1] - y[1])
      // Overlapping matches (the same match seen from two regex windows, or two rules) become one cut that reaches the
      // furthest end, so no character of any match is left behind.
      const merged = []
      for (const c of cuts) {
        const last = merged[merged.length - 1]
        if (last && c[0] < last[1]) last[1] = Math.max(last[1], c[1])
        else merged.push([...c])
      }
      let out = ''
      let pos = 0
      for (const [a, b, rep] of merged) {
        out += run.norm.slice(pos, a) + rep
        pos = b
      }
      return out + run.norm.slice(pos)
    }

    // [EMAIL_1]: numbered per body by distinct value, so a model can keep
    // references straight. Lives only for one call; nothing is kept.
    function redactWithRules(text, names, state, hit) {
      for (const [tier, rules] of TIERS) {
        if (tier === 'flag') continue
        for (const r of rules) {
          if (!names.has(r.name)) continue
          const sub = (m) => {
            if (!passes(r.name, m)) return m
            const label = (RULES.placeholder && RULES.placeholder[r.name]) || 'REDACTED'
            const seen = state[label] || (state[label] = new Map())
            if (!seen.has(m)) seen.set(m, seen.size + 1)
            hit.add(r.name)
            return `[${label}_${seen.get(m)}]`
          }
          text = r.name === 'private_key_block' ? redactPrivateKeys(text, r.all, sub) : text.replace(r.all, sub)
        }
      }
      return getConfig().mode === 'observe' ? text : firmRedact(text, names, state, hit)
    }

    /*
     * A private key header, and the key body through its END line when that
     * starts within 8192 characters, become one placeholder. Detection is the
     * header alone; the END search is code, not a regex, and only moves forward
     * (an END candidate that is not a valid END line is not one for any later
     * header either), so a stream of headers is linear. Same as
     * byoai.integrations.shield._redact_private_keys.
     */
    const KEY_END = /-----END [A-Z ]{0,256}PRIVATE KEY(?: BLOCK)?-----/y
    const KEY_BODY_MAX = 8192
    function redactPrivateKeys(text, headerRx, sub) {
      const header = new RegExp(headerRx.source, headerRx.flags)
      const out = []
      let pos = 0
      let endAt = -2
      let endStop = -1
      for (let m; (m = header.exec(text));) {
        if (m.index < pos) continue
        let stop = m.index + m[0].length
        if (endAt !== -1 && endAt < stop) {
          endAt = -1
          for (let i = text.indexOf('-----END ', stop); i !== -1; i = text.indexOf('-----END ', i + 1)) {
            KEY_END.lastIndex = i
            const e = KEY_END.exec(text)
            if (e) { endAt = i; endStop = i + e[0].length; break }
          }
        }
        if (endAt !== -1 && endAt - stop <= KEY_BODY_MAX) stop = endStop
        out.push(text.slice(pos, m.index), sub(text.slice(m.index, stop)))
        pos = stop
      }
      out.push(text.slice(pos))
      return out.join('')
    }


    const MAX_FILE_SCAN = 5 * 1024 * 1024
    const TEXT_EXT = new Set(('.txt .csv .tsv .json .jsonl .md .log .env .ini .cfg .conf .yaml .yml .xml ' +
      '.sql .py .js .ts .go .java .rb .sh .pem .key').split(' '))
    // Python's os.path.splitext: leading dots of the base name are not an extension.
    function extOf(name) {
      const base = String(name || '').split('/').pop().replace(/^\.+/, '')
      const i = base.lastIndexOf('.')
      return i < 0 ? '' : base.slice(i).toLowerCase()
    }
    const TEXT_MIMES = new Set(['application/json', 'application/x-sh', 'application/xml',
      'application/x-yaml', 'application/yaml'])
    // A declared type that is text whatever the file is called (as mime_text_like in Python).
    function mimeTextLike(mime) {
      const m = String(mime || '').split(';')[0].trim().toLowerCase()
      return m.startsWith('text/') || TEXT_MIMES.has(m) || m.endsWith('+json') || m.endsWith('+xml') ||
        m.includes('yaml') || m.includes('x509') || m.includes('pem')
    }
    const textLike = (name, mime) => TEXT_EXT.has(extOf(name)) || mimeTextLike(mime)
    // utf-16le / utf-16be for text with no byte-order mark: over 30% of the bytes at one parity are zero.
    function utf16Guess(u) {
      const n = u.length
      if (n < 4) return null
      let odd = 0
      let even = 0
      for (let i = 0; i < n; i++) if (u[i] === 0) { if (i % 2) odd++; else even++ }
      if (odd / (n / 2) > 0.3 && odd >= even) return 'utf-16le'
      if (even / (n / 2) > 0.3) return 'utf-16be'
      return null
    }
    const hasBom16 = (u) => u.length >= 2 && ((u[0] === 0xff && u[1] === 0xfe) || (u[0] === 0xfe && u[1] === 0xff))
    function decodeText(bytes) {
      const u = new Uint8Array(bytes)
      if (u.length >= 2 && u[0] === 0xff && u[1] === 0xfe) return new TextDecoder('utf-16le').decode(u)
      if (u.length >= 2 && u[0] === 0xfe && u[1] === 0xff) return new TextDecoder('utf-16be').decode(u)
      const g = utf16Guess(u)
      if (g) return new TextDecoder(g).decode(u)
      return new TextDecoder('utf-8', { ignoreBOM: true }).decode(u)
    }
    // Valid UTF-8, or UTF-16 (with a mark, or by the zero-byte pattern): a bare upload that reads as text.
    // `partial` is for the head of a longer file: a character cut at the end is not a reason to say it is not text.
    function readsAsText(bytes, partial) {
      const u = new Uint8Array(bytes)
      if (hasBom16(u) || utf16Guess(u)) return true
      try { new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(u, { stream: partial === true }); return true } catch { return false }
    }
    const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')
    const cleanMime = (m) => {
      const t = String(m || '').split(';')[0].trim()
      return /^[\w.+-]{1,60}\/[\w.+-]{1,80}$/.test(t) ? t.toLowerCase() : ''
    }


    // Full-text scan for files: every tier reads all of the text (no head/tail cap).
    function scanFile(text) {
      const out = []
      for (const [tier, rules] of TIERS) {
        for (const r of rules) if (matchesOf(r, text).length) out.push({ tier, name: r.name, action: actionFor(tier, r.name) })
      }
      out.push(...firmHits(text))
      return out
    }

    const SNIFF = 65536
    async function fileFacts(part, sink) {
      // A stream cannot be read without using it up: it is recorded as not checked (`unchecked`), and under the
      // firm's rules that is a firm:unchecked hit (see assessFiles).
      if (part.stream) return { name: null, mime: '', bytes: null, sha256: null, scanned: false, hits: registerHits(), unchecked: true }
      const buf = part.bytes ?? await part.blob.arrayBuffer()
      const mime = part.blob ? cleanMime(part.blob.type) : cleanMime(part.mime)
      const name = part.name
      const bytes = buf.byteLength
      // Text typed into a form or sent as a string carries no hash: an unsalted hash of short text confirms a guess at it.
      const sha256 = part.text ? null : hex(await crypto.subtle.digest('SHA-256', buf))
      // Text by its name or declared type, or by its content whatever it is called: a renamed or mislabelled file
      // is read the same.
      const looksText = textLike(name, mime) || readsAsText(bytes <= SNIFF ? buf : buf.slice(0, SNIFF), bytes > SNIFF)
      const scanned = bytes <= MAX_FILE_SCAN && looksText
      // Text the rules could not read in full (too long to scan): the firm's rules treat it as unchecked.
      const unchecked = part.unchecked === true || (looksText && !scanned)
      let hits = []
      if (scanned) {
        const text = part.scanText !== undefined ? decodeText(buf) + '\n' + part.scanText : decodeText(buf)
        hits = scanFile(text)
        if (sink) sink.text = text
      }
      // A file to an app on the firm's register is stopped or warned about, read or not (never scanFile's text rules only).
      hits.push(...registerHits())
      return { name, mime, bytes, sha256, scanned, hits, unchecked }
    }

    /*
     * The strictest of the app's file policy and the rule actions (redact counts
     * as warn: files are never rewritten). Observe mode only logs.
     */
    const hitLevel = (h) => (h.action === 'block' ? 2 : (h.action === 'warn' || h.action === 'redact') ? 1 : 0)
    function fileAction(app_, hits) {
      if (getConfig().mode === 'observe') return 'allow'
      let top = FILE_ORDER[getConfig().files[app_]] || 0
      for (const h of hits) top = Math.max(top, hitLevel(h))
      return ['allow', 'warn', 'block'][top]
    }


    /*
     * Facts and the decision for a list of files (parts as fileFacts takes them):
     * shared by the network wrapper and the input gate so both judge alike.
     * `level(f)` is 0 allow, 1 warn, 2 block; `labels` are the rule names (and
     * "unreadable") that raised it; nothing here holds file text past the call.
     */
    /*
     * `firmCheck(texts)` is for a world that does not hold the firm's rules (the page): given each scannable part's
     * decoded text (null for a part that was not read), it resolves to one list of firm hits ({name, action}) per part.
     * If it cannot answer, every part that has text gets a blocking firm hit (observe mode logs only, via fileAction).
     */
    async function assessFiles(app_, parts, firmCheck, extraTexts) {
      const facts = []
      const texts = []
      for (const p of parts) {
        const sink = {}
        try {
          facts.push(await fileFacts(p, sink))
          texts.push(typeof sink.text === 'string' ? sink.text : null)
        } catch {
          texts.push(null)
          // Could not read or hash this file: never break the app, but say so in
          // the record, and let the file policy decide (warn asks, block stops).
          facts.push({ name: p.name, mime: p.blob ? cleanMime(p.blob.type) : cleanMime(p.mime),
            bytes: p.blob ? p.blob.size : (p.bytes ? p.bytes.byteLength : null), sha256: null, scanned: false,
            hits: registerHits(), unreadable: true, unchecked: true })
        }
      }
      /*
       * The firm's rules. Each part that could hold text is checked: its text when it was read, or null when it could
       * not be (too long, a stream, unreadable), which is a firm:unchecked hit. Binary content is not text and is not
       * asked about. `extraTexts` are text fields that travel with the files (a form's other fields): their hits are
       * recorded on the first file. A world without the rules asks `firmCheck`; one with them answers here.
       */
      const slots = []
      facts.forEach((f, i) => { if (texts[i] !== null || f.unchecked) slots.push({ f, text: texts[i], hits: f.hits }) })
      // A text field is read by every rule a file's text is (the built-in tiers and the firm's), not the firm's alone.
      // Its hits are marked `field` and kept apart per field (`idx` is its place among the form's text fields), so a
      // caller can take out just the fields that raised a warning and never mistake them for a file's own hits.
      const fieldSlots = []
      ;(extraTexts || []).forEach((t, idx) => {
        if (typeof t === 'string' && t && facts.length) fieldSlots.push({ f: facts[0], text: t, idx, hits: [] })
      })
      for (const x of fieldSlots) x.hits.push(...scanFile(x.text).map((h) => ({ ...h, field: true })))
      slots.push(...fieldSlots)
      if (slots.length && firmCheck) {
        let answer = null
        try { answer = await firmCheck(slots.map((x) => x.text)) } catch { answer = null }
        slots.forEach((x, i) => {
          const hs = Array.isArray(answer) && Array.isArray(answer[i]) ? answer[i] : null
          const mark = x.idx === undefined ? {} : { field: true }
          if (!hs) x.hits.push({ tier: 'firm', name: 'unchecked', action: 'block', ...mark })
          else for (const h of hs) x.hits.push({ tier: 'firm', name: h.name, action: h.action, ...mark })
        })
      } else if (slots.length) {
        for (const x of slots) if (x.text === null) x.hits.push(...firmUnchecked())
      }
      // scanFile's firm hits (a world that holds the rules) are already in a field's hits; a file's came with its facts.
      for (const x of fieldSlots) x.f.hits.push(...x.hits)
      const flaggedFields = new Set(fieldSlots.filter((x) => getConfig().mode !== 'observe' && x.hits.some((h) => hitLevel(h) > 0)).map((x) => x.idx))
      // A file's own level, without the hits of the text fields that were recorded beside it.
      const fileLevel = (f) => FILE_ORDER[fileAction(app_, f.hits.filter((h) => !h.field))]
      const level = (f) => FILE_ORDER[fileAction(app_, f.hits)]
      const labels = []
      for (const f of facts) {
        for (const h of f.hits) {
          if (fileAction(app_, [h]) !== 'allow' && !labels.includes(h.name)) labels.push(h.name)
        }
        if (f.unreadable && level(f) > 0 && !labels.includes('unreadable')) labels.push('unreadable')
      }
      const top = facts.reduce((m, f) => Math.max(m, level(f)), 0)
      const flagsOf = (f) => [...f.hits.map((h) => `${h.tier}:${h.name}`), ...(f.unreadable ? ['flag:unreadable'] : [])]
      return { facts, labels, top, level, fileLevel, flaggedFields, flagsOf }
    }

    return { SCAN_MAX, ORDER, cleanActions, cleanFiles, passes, scan, registerHits, redactWithRules, assessFiles, cleanMime, firmHits, firmUnchecked, firmHmacHex: hmacSha256Hex, firmNormalise: normalise }
  }

  Object.defineProperty(window, '__shieldCore', { value: Object.freeze({ engine }), writable: false, configurable: false })
})()
