// Recognise a model-API call by the shape of its body, whatever the host.
// Port of src/byoai/integrations/shield_ai_shapes.py; keep the two in step.
// Pure, never throws, fails closed. Only a short model identifier is returned;
// no prompt, text or path is ever copied out.
;(function () {
  'use strict'
  var MAX_BODY_BYTES = 1048576
  var MAX_HEAD = 65536
  var MAX_DEPTH = 32
  var MAX_LIST = 10000
  var MAX_NODES = 200000
  // Same rule as the Python detector, which uses fullmatch: a trailing newline is not part of a model name.
  var MODEL = /^[A-Za-z0-9._:\/-]{1,64}$/
  var ROLES = ['system', 'user', 'assistant', 'tool', 'developer', 'function', 'model']
  var CALLERS = ['user', 'system', 'developer']
  var SIGNALS = ['request_shape', 'stream_shape', 'dom']

  function isObj(x) { return x !== null && typeof x === 'object' && !Array.isArray(x) }
  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k) }
  function isStr(x) { return typeof x === 'string' }

  function bounded(obj) {
    var stack = [[obj, 1]]
    var nodes = 0
    while (stack.length) {
      var it = stack.pop()
      var cur = it[0], depth = it[1]
      nodes++
      if (depth > MAX_DEPTH || nodes > MAX_NODES) return false
      if (Array.isArray(cur)) {
        if (cur.length > MAX_LIST) return false
        for (var i = 0; i < cur.length; i++) stack.push([cur[i], depth + 1])
      } else if (isObj(cur)) {
        var ks = Object.keys(cur)
        if (ks.length > MAX_LIST) return false
        for (var j = 0; j < ks.length; j++) stack.push([cur[ks[j]], depth + 1])
      }
    }
    return true
  }

  function modelOf(doc) {
    var m = doc.model
    return isStr(m) && MODEL.test(m) ? m : null
  }

  function isChat(msgs) {
    if (!Array.isArray(msgs) || !msgs.length) return false
    var seen = false
    for (var i = 0; i < msgs.length; i++) {
      var m = msgs[i]
      if (!isObj(m)) return false
      var role = m.role
      if (!isStr(role) || ROLES.indexOf(role) < 0) return false
      if (!has(m, 'content') && !has(m, 'tool_calls') && !has(m, 'parts')) return false
      if (CALLERS.indexOf(role) >= 0) seen = true
    }
    return seen
  }

  function isGenerate(contents) {
    if (!Array.isArray(contents) || !contents.length) return false
    for (var i = 0; i < contents.length; i++) {
      var c = contents[i]
      if (!isObj(c)) return false
      var parts = c.parts
      if (!Array.isArray(parts) || !parts.length) return false
      for (var j = 0; j < parts.length; j++) if (!isObj(parts[j])) return false
      if (has(c, 'role') && c.role !== null && (!isStr(c.role) || ROLES.indexOf(c.role) < 0)) return false
    }
    return true
  }

  function isPrompt(doc) {
    var p = doc.prompt
    var ok
    if (isStr(p)) ok = true
    else if (Array.isArray(p) && p.length) ok = p.every(isStr)
    else ok = false
    return ok && modelOf(doc) !== null
  }

  function lines(s) {
    return s.split(/\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/)
  }

  function sse(head0) {
    if (!isStr(head0)) return null
    var text = head0.slice(0, MAX_HEAD)
    var head, rest
    var i = text.indexOf('\r\n\r\n')
    if (i >= 0) { head = text.slice(0, i); rest = text.slice(i + 4) } else {
      i = text.indexOf('\n\n')
      if (i < 0) return null
      head = text.slice(0, i); rest = text.slice(i + 2)
    }
    if (head.toLowerCase().indexOf('text/event-stream') < 0) return null
    var ls = lines(rest)
    // Python splitlines() has no trailing empty element.
    if (ls.length && ls[ls.length - 1] === '') ls.pop()
    ls = ls.slice(0, 50)
    for (var k = 0; k < ls.length; k++) {
      var line = ls[k]
      if (line.indexOf('data:') !== 0) continue
      var payload = line.slice(5).trim()
      if (!payload || payload === '[DONE]') continue
      var doc
      try { doc = JSON.parse(payload) } catch (e) { continue }
      if (!isObj(doc) || !bounded(doc)) continue
      var ch = doc.choices
      if (Array.isArray(ch) && ch.length && isObj(ch[0]) && isObj(ch[0].delta)) {
        return { shape: 'sse_delta', model: modelOf(doc) }
      }
      if (doc.type === 'content_block_delta' && isObj(doc.delta)) {
        return { shape: 'sse_delta', model: null }
      }
    }
    return null
  }

  function byteLen(s) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s).length
    return unescape(encodeURIComponent(s)).length
  }

  function detectShape(arg) {
    try {
      var a = isObj(arg) ? arg : {}
      if (a.responseHead != null) {
        var hit = sse(a.responseHead)
        if (hit) return hit
      }
      if (!isStr(a.method) || a.method.toUpperCase() !== 'POST') return null
      if (!isStr(a.contentType) || a.contentType.toLowerCase().indexOf('json') < 0) return null
      var body = a.body
      if (!isStr(body) || !body.length) return null
      // cheap pre-check (UTF-16 units <= bytes), then the exact byte count
      if (body.length > MAX_BODY_BYTES || byteLen(body) > MAX_BODY_BYTES) return null
      var doc
      try { doc = JSON.parse(body) } catch (e) { return null }
      if (!isObj(doc) || !bounded(doc)) return null
      if (isChat(doc.messages)) return { shape: 'chat_messages', model: modelOf(doc) }
      if (isGenerate(doc.contents)) return { shape: 'generate_content', model: modelOf(doc) }
      if (isPrompt(doc)) return { shape: 'prompt_completion', model: modelOf(doc) }
      return null
    } catch (e) {
      return null
    }
  }

  function validHost(h) {
    if (!isStr(h) || !h || h.length > 253) return false
    var labels = h.split('.')
    for (var i = 0; i < labels.length; i++) {
      if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(labels[i])) return false
    }
    return true
  }

  // Build a browser.ai.discovered row, or null if anything is invalid.
  function toDiscovered(arg) {
    try {
      if (!isObj(arg)) return null
      var host = isStr(arg.host) ? arg.host.toLowerCase() : null
      if (!validHost(host)) return null
      var sig = arg.signals
      if (!Array.isArray(sig) || !sig.length) return null
      var out = []
      for (var i = 0; i < sig.length; i++) {
        if (!isStr(sig[i]) || SIGNALS.indexOf(sig[i]) < 0) return null
        if (out.indexOf(sig[i]) < 0) out.push(sig[i])
      }
      var c = arg.confidence
      if (typeof c !== 'number' || !isFinite(c) || c < 0 || c > 1) return null
      var now = arg.now
      if (typeof now !== 'number' || !isFinite(now) || now < 0 || Math.floor(now) !== now) return null
      var row = { v: 1, domain: host, signal: out, confidence: c, first_seen: now }
      var m = arg.model
      if (m != null) {
        if (!isStr(m) || !MODEL.test(m)) return null
        row.model = m
      }
      return row
    } catch (e) {
      return null
    }
  }

  var api = Object.freeze({ detectShape: detectShape, toDiscovered: toDiscovered })
  if (typeof module !== 'undefined' && module.exports) module.exports = api
  else if (typeof globalThis !== 'undefined') globalThis.__shieldAiShapes = api
})()
