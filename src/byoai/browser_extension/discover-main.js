/**
 * Broad mode, page world (see discovery.js). Registered only while an
 * administrator turned broad mode on and the person allowed "<all_urls>";
 * loaded after shield-ai-shapes.js, on pages Shield does not already cover.
 *
 * It wraps window.fetch and XMLHttpRequest without changing what they do: the
 * page gets the same promise, response and events it would have got. It looks
 * at two things only:
 *   - a POST whose body is a JSON string, run through detectShape;
 *   - a text/event-stream response: at most the first 64 KB of a copy of the
 *     stream (fetch: response.clone(), which the page never sees; XHR: the
 *     responseText it already holds), then the copy is cancelled.
 * The first time each signal matches on this page it posts one tagged message
 * on this window with the shape name, a short model id (if the request named
 * one) and which signal it was. Never the body, the URL or any text.
 * Every step is in try/catch: nothing here can throw into the page.
 */
;(function () {
  'use strict'
  try {
    var S = globalThis.__shieldAiShapes
    // Taken once and removed, so the page cannot read or replace it later.
    try { delete globalThis.__shieldAiShapes } catch (e) { /* leave it */ }
    if (!S || typeof S.detectShape !== 'function' || globalThis.__shieldDiscoverOn) return
    try { Object.defineProperty(globalThis, '__shieldDiscoverOn', { value: true }) } catch (e) { /* best effort */ }

    var TAG = 1
    var MAX_STREAM = 65536
    var STREAM_MS = 30000
    var MAX_READERS = 4
    var SSE_HEAD = 'content-type: text/event-stream\n\n'
    var sent = { request_shape: false, stream_shape: false }
    var readers = 0
    var post = window.postMessage.bind(window)

    function report(signal, hit) {
      try {
        if (!hit || sent[signal]) return
        sent[signal] = true
        post({ __shieldDiscover: TAG, shape: String(hit.shape), model: typeof hit.model === 'string' ? hit.model : null, signal: signal }, '*')
      } catch (e) { /* never into the page */ }
    }

    function headerFrom(headers, name) {
      try {
        if (!headers) return null
        if (typeof headers.get === 'function') return headers.get(name)
        if (Array.isArray(headers)) {
          for (var i = 0; i < headers.length; i++) {
            if (headers[i] && String(headers[i][0]).toLowerCase() === name) return String(headers[i][1])
          }
          return null
        }
        if (typeof headers === 'object') {
          for (var k in headers) if (Object.prototype.hasOwnProperty.call(headers, k) && k.toLowerCase() === name) return String(headers[k])
        }
      } catch (e) { /* unreadable */ }
      return null
    }

    function checkRequest(method, contentType, body) {
      try {
        if (sent.request_shape || typeof body !== 'string') return
        report('request_shape', S.detectShape({ method: method, contentType: contentType, body: body }))
      } catch (e) { /* never into the page */ }
    }

    function checkStreamText(text) {
      try {
        if (sent.stream_shape || typeof text !== 'string' || !text) return false
        var hit = S.detectShape({ responseHead: SSE_HEAD + text.slice(0, MAX_STREAM) })
        if (hit) { report('stream_shape', hit); return true }
      } catch (e) { /* never into the page */ }
      return false
    }

    function isStream(ct) { return typeof ct === 'string' && ct.toLowerCase().indexOf('text/event-stream') >= 0 }

    // Reads a copy of the response: the page's own body is untouched.
    function readCopy(res) {
      try {
        if (sent.stream_shape || readers >= MAX_READERS || !res || !isStream(headerFrom(res.headers, 'content-type'))) return
        var copy = res.clone()
        if (!copy.body || typeof copy.body.getReader !== 'function') return
        var reader = copy.body.getReader()
        var dec = new TextDecoder()
        var text = ''
        var stop = false
        readers++
        var timer = setTimeout(function () { stop = true; try { reader.cancel().catch(function () {}) } catch (e) { /* gone */ } }, STREAM_MS)
        var finished = false
        var done = function () {
          if (finished) return
          finished = true
          readers--
          clearTimeout(timer)
          try { reader.cancel().catch(function () {}) } catch (e) { /* gone */ }
        }
        var step = function (r) {
          try {
            if (!stop && r && !r.done && r.value) text += dec.decode(r.value, { stream: true })
            if (stop || !r || r.done || checkStreamText(text) || text.length >= MAX_STREAM || sent.stream_shape) { done(); return }
            reader.read().then(step, done)
          } catch (e) { done() }
        }
        reader.read().then(step, done)
      } catch (e) { /* never into the page */ }
    }

    var origFetch = window.fetch
    if (typeof origFetch === 'function') {
      var wrapped = function (input, init) {
        var p = origFetch.apply(this, arguments)
        try {
          var isReq = typeof Request === 'function' && input instanceof Request
          var method = (init && init.method) || (isReq ? input.method : 'GET')
          var headers = init && init.headers ? init.headers : (isReq ? input.headers : null)
          if (init && typeof init.body === 'string') checkRequest(String(method), headerFrom(headers, 'content-type'), init.body)
          if (!sent.stream_shape && p && typeof p.then === 'function') p.then(readCopy, function () {})
        } catch (e) { /* never into the page */ }
        return p
      }
      try {
        Object.defineProperty(wrapped, 'name', { value: 'fetch' })
        Object.defineProperty(wrapped, 'length', { value: origFetch.length })
      } catch (e) { /* cosmetic */ }
      window.fetch = wrapped
    }

    var X = window.XMLHttpRequest && window.XMLHttpRequest.prototype
    if (X && typeof X.open === 'function' && typeof X.send === 'function') {
      var facts = new WeakMap()
      var watched = new WeakSet()
      var open = X.open
      var setHeader = X.setRequestHeader
      var send = X.send
      X.open = function (method) {
        try { facts.set(this, { method: String(method), ct: null }) } catch (e) { /* never into the page */ }
        return open.apply(this, arguments)
      }
      if (typeof setHeader === 'function') {
        X.setRequestHeader = function (name, value) {
          try {
            var f = facts.get(this)
            if (f && String(name).toLowerCase() === 'content-type') f.ct = String(value)
          } catch (e) { /* never into the page */ }
          return setHeader.apply(this, arguments)
        }
      }
      X.send = function (body) {
        try {
          var f = facts.get(this)
          if (f && typeof body === 'string') checkRequest(f.method, f.ct, body)
          if (!sent.stream_shape && !watched.has(this)) {
            var xhr = this
            watched.add(xhr)
            var look = function () {
              try {
                if (sent.stream_shape) { xhr.removeEventListener('progress', look); xhr.removeEventListener('load', look); return }
                if (xhr.responseType !== '' && xhr.responseType !== 'text') return
                if (!isStream(xhr.getResponseHeader('content-type'))) return
                checkStreamText(String(xhr.responseText || '').slice(0, MAX_STREAM))
              } catch (e) { /* never into the page */ }
            }
            xhr.addEventListener('progress', look)
            xhr.addEventListener('load', look)
          }
        } catch (e) { /* never into the page */ }
        return send.apply(this, arguments)
      }
    }
  } catch (e) { /* never into the page */ }
})()
