# Shield: every path user content leaves the page

Source of truth for the browser extension's send-path audit. Each row is tested in
`web/tests/extension/files.test.mjs` ("send paths: full audit"), `firm-rules.test.mjs` and `gate.test.mjs`.
Change a path, change its row.

Checklist, applied to every row that has the item:

- (a) Snapshot: input and init (body, headers) copied synchronously at the top of the wrapper, before any read or
  await; the bytes sent are the bytes checked (the text actually read for Blob, Request and stream bodies); the
  caller's live objects are never sent.
- (b) Firm verdict: with firm rules active (`config.firm`) the text, and each scannable file part, goes to the relay
  over the private port and the verdict is merged. No answer, a timeout or a malformed answer fails closed outside
  observe mode.
- (c) Unchecked content: an oversize text file, a stream, an unreadable part, or text found by sniffing content (not
  only by name or type) is a `firm:unchecked` hit when firm rules are active. The action is the strictest of the
  firm's own rule actions (block or redact rules block, warn rules warn, flag-only rules log).
- (d) Truncation: the relay reads all of a text (tokens up to 1,000,000; regex rules in overlapping 200,000-character
  windows, 8,000 characters of overlap, up to 5,000,000 characters). Past those limits the text is `firm:unchecked`.
- (e) Observe mode: only logs, never stops. Fail-closed hits apply outside observe mode only.
- (f) Register: `registerHits` / `registerStops` apply whatever the body is (readable text or not), and a register
  block and a firm verdict both raise the file action.
- (g) Synchronous XHR chat sends (and sendBeacon, which also answers at once): refused while firm rules are active
  outside observe mode. A synchronous XHR upload is refused outright outside observe mode (see (l)).
- (h) Every value: a FormData name that repeats is read as every value (an array per name, mapped back by position),
  never the last one only; a field named `__proto__` is a field.
- (i) Every body shape gets the built-in rules, not only a JSON object: a JSON array by its leaves, any other text
  whole with its form-decoded form. A match that only the decoded form holds cannot be put back, so the send is
  refused (never sent as it was).
- (j) Decoding is the receiver's (`URLSearchParams`: a malformed `%XX` stays as typed, the valid escapes around it are
  decoded). A body that cannot be decoded at all is `firm:unchecked`.
  A bare JSON string body is also read as its parsed value (JSON escapes such as `\u0041` undone), as a server that
  parses JSON reads it; a redact hit only that value holds is refused (unmappable).
- (k) A warn is never a silent allow. Where nothing can ask (sendBeacon, synchronous XHR), the warned hits are
  redacted only if every one can be removed; a flag-tier hit, the register, or a match redaction does not reach
  refuses the send. Async XHR is held for the same bar as fetch. If recording the answer or sending throws while held, the request ends as a network error, never left held. A fetch "redact" answer, or no bar, never sends a
  hit redaction cannot remove.
- (l) Text fields that travel with a file are read by the same rules as the file (built-in tiers and the firm's); their
  hits are kept apart from the file's own, so "Remove" drops the flagged field (or refuses the upload when no file
  would be left), never returns `go` with the field intact. On a chat path the form's text fields also go through the
  chat checks (redaction, bar) before the form is sent.
  A synchronous XHR upload cannot wait for the relay or the person, so it cannot be fully checked: outside observe
  mode every governed one is refused (NetworkError, nothing sent, each file recorded as blocked with the file policy's
  reason), whatever the body shape (FormData, string, URLSearchParams, bytes) and without reading any field. Observe
  mode records it and lets it through. Breakage: a page that makes a synchronous upload to a chat path in a governed
  app gets a network error; async XHR, fetch and sendBeacon uploads go through `decideUpload`, which reads the fields.

Legend: Y = enforced and tested, n/a = does not apply, GAP = open (see "Not closed").

| Path | Where checked | What it checks | a | b | c | d | e | f | g |
|---|---|---|---|---|---|---|---|---|---|
| `window.fetch`, chat path, string / String object / bytes / URLSearchParams / FormData text fields | `content.js` `window.fetch` -> `send` -> `firmStage` -> `sendChecked` -> `inspect` | snapshot first; firm over the port (JSON object or array leaves, else the whole text plus its decoded form); page rules on the same texts (h, i, j); register; a warn redaction cannot remove is refused (k) | Y | Y | n/a | Y | Y | Y | n/a |
| `window.fetch`, chat path, Blob body | same, Blob read with `.text()` | the text read is sent as the Blob it came from | Y | Y | Y (unreadable refused) | Y | Y | Y | n/a |
| `window.fetch`, chat path, ReadableStream body | same, read once with `Response.text()` | the text read is sent as a string body (`{ ...snapshot.init, body: raw }`) | Y | Y | Y (unreadable refused) | Y | Y | Y | n/a |
| `window.fetch(Request)`, chat path | the Request is cloned at the top; the clone is read | headers and body as at call time | Y | Y | Y | Y | Y | Y | n/a |
| `window.fetch`, upload (FormData with a file or, on a known endpoint, text only; known endpoint body: Blob, bytes, string, URLSearchParams, Document, stream) | `uploadFlow` -> `decideUpload` -> `assessFiles` | snapshot init always sent (never the live one); every scannable part and the form's text fields (built-in rules and the relay; flagged fields dropped by Remove, l); stream, oversize, unreadable parts are unchecked | Y | Y | Y | Y | Y | Y | n/a |
| `window.fetch(Request)`, upload | `requestFlow` -> `decideUpload` | same as above, new Request built from the checked snapshot | Y | Y | Y | Y | Y | Y | n/a |
| `XMLHttpRequest`, async, chat path, any body shape (string, bytes, URLSearchParams, FormData text, Document, Blob) | `XP.send` -> `firmStage` -> `chatXhr` | body copied at `send()`; firm; page rules; register; the checked text is what is sent; an unremovable warn is held for the bar (k) | Y | Y | Y (unsupported shape refused) | Y | Y | Y | n/a |
| `XMLHttpRequest`, synchronous, chat path | `XP.send` | refused while firm rules are active (also when the body cannot be read at once); page rules and register still apply without firm | n/a | Y | Y | n/a | Y | Y | Y |
| `XMLHttpRequest`, upload (a file, or any body shape on a known upload endpoint, text-only form and String object included) | `snapshotBody` -> `uploadOf` -> `decideUpload`; synchronous: `policyOnly` | same as fetch uploads; synchronous: refused outside observe mode (l); an unreadable async body is refused outside observe mode (15); a send with no `open()` record is refused while governed (16) | Y | Y | Y | Y | Y | Y | Y |
| `navigator.sendBeacon`, chat path | `beaconChat` | destination read once; page rules and register on the text; an unremovable warn is refused (k); refused under firm rules and for a body that cannot be read at once | Y | Y (refused: cannot ask) | Y | n/a | Y | Y | Y |
| `navigator.sendBeacon`, upload | `decideUpload` / `policyOnly` | destination and body snapshot; as fetch uploads | Y | Y | Y | Y | Y | Y | Y |
| Same-origin iframes, `window.open` | `armFrame` | the same wrappers are installed | Y | Y | Y | Y | Y | Y | Y |
| `no_relay` and read-failure fallbacks | `firmStage` / `firmFiles` / `unreadableChat` / `requestFlow` catch | no relay, no answer, malformed answer: block (outside observe); unreadable chat body refused; unreadable upload `firm:unchecked` | n/a | Y | Y | n/a | Y | Y | n/a |
| Input gate: Enter / send button / form submit (isolated world) | `content-relay.js` `gateSend` -> `judge` | the relay's own engine holds the rules: `scan` (firm, truncation reported); register hit even with no text | n/a | Y | n/a | Y | Y | Y | n/a |
| Input gate: picked, dropped or pasted files | `processFiles` -> `assessFiles` (no `firmCheck`: the engine holds the rules) | firm hits for text; `unchecked` for stream, oversize, unreadable | n/a | Y | Y | Y | Y | Y | n/a |
| File scan: `scanFile` / `fileFacts` / `assessFiles` / `decideUpload` | `shield-core.js`, `content.js` | text by name, MIME or content (UTF-8 / UTF-16 sniff); over 5 MB or unreadable text is unchecked; register on every part | n/a | Y | Y | Y | Y | Y | n/a |
| Relay verdict | `content-relay.js` `onFirm`, `onFirmFiles` | one `firmHits` over the whole text; a `null` part answers `unchecked`; after redaction nothing blockable may remain | n/a | Y | Y | Y | Y | n/a | n/a |

## Gaps found by this audit and closed

1. `uploadFlow` sent the caller's live `init` (`{ ...init, body: up.body }` and `[input, init]`). Now the snapshot
   taken at the top of `window.fetch` is the only init ever sent.
2. The snapshot was taken inside `send()`, after earlier `await`s (Blob, Request, stream reads). It now runs first in
   the wrapper, for chat sends, uploads and Request flows alike (a Request is cloned).
3. `assessFiles` skipped files whose text was null (oversize, stream, unreadable): they failed open under firm
   rules. They are now `firm:unchecked` (the page asks the relay with `null`; the relay answers with the rules' own
   action; the gate's engine answers locally).
4. `onFirmFiles` / `firmHits` truncated silently (200,000 tokens, 200,000 regex characters). All text is now read up
   to hard limits, and past them the text is reported as `firm:unchecked`.
5. Text-ness was decided by name and MIME (sniffing only for unnamed raw parts). Any part is now also sniffed, so a
   `.bin` or mislabelled file that is text is read.
6. A chat body that was not a JSON object (form-encoded, plain, JSON array) skipped the firm check. It is now
   checked whole (with the decoded form of form-encoded text).
7. Text fields of an upload FormData were never checked by the firm's rules. They now are.
8. XHR chat sends were checked only for string bodies; other shapes (Blob, bytes, URLSearchParams, FormData,
   Document) went out unchecked. Same rules now apply to every shape, and synchronous ones are refused under firm
   rules.
9. `sendBeacon` to a chat path was not checked at all. Page rules and register now apply; firm rules refuse it
   outside observe mode.
10. The register hit depended on readable text (`decide ? scan(decide) : []`). `inspect()` and the gate's `judge()`
    now add the register hit whatever the body holds.

11. A Document body over XHR stayed live while the relay answered. `snapshotBody` now serialises it at `send()`; the
    string is what is checked and sent (so the request goes as text, not as a Document). Other body types were
    checked: Blob and File are immutable, ArrayBuffer views and SharedArrayBuffer are copied, URLSearchParams and
    FormData are copied (their File entries are immutable).
12. Redaction of a regex match seen from two windows left the tail unredacted. `firmRedact` now merges overlapping cuts
    into one reaching the furthest end.
13. The outer `catch` in `window.fetch`, `sendBeacon` and `XMLHttpRequest.send` passed the caller's live arguments when a
    check threw. While Shield governs outside observe mode it now fails closed; otherwise the snapshot is sent.

14. Round 3 (review findings on the audit): `FormData` repeated names (an earlier value was overwritten and unchecked),
    built-in rules skipped for JSON arrays and plain or form-encoded text, strict `decodeURIComponent` hiding a firm
    term behind one malformed `%XX`, a warn that redaction cannot remove sent anyway over XHR and sendBeacon, a flagged
    upload text field surviving "Remove", and upload text fields skipping the built-in rules. See rules (h) to (l).

15. Text-only bodies to a known upload endpoint that is not a chat path went out unread. An asynchronous XHR, fetch or
    sendBeacon body with no file entry (a text-only `FormData`, a String object) was passed through because
    `uploadOf` found no file. The XHR path now copies the body with `snapshotBody` first, like fetch and sendBeacon,
    and `uploadOf` reads a text-only form on a known endpoint as text (its fields), so the same file checks apply
    (page rules, register, firm rules, bar, refusal). On a chat path the chat checks still read it. An asynchronous
    XHR body that still cannot be read is not sent outside observe mode (network error, recorded as blocked).
    Observe mode only logs.
16. `XMLHttpRequest.open` coerced its arguments twice (once for the record, once natively), so an object whose
    `toString` changes per call made the recorded address differ from the requested one and a chat path was missed.
    Each argument is now coerced once, the same primitives go to the native call and the record, and the record is
    made only after the native open succeeded. A send with no record of its `open()` is refused outside observe mode
    while Shield governs the app. `fetch` coerces its address once in `snapshotArgs` and `sendBeacon` reads its
    destination once; a coercion error is the page's, as native would raise it.

## Not closed

- WebSocket: `WebSocket.send` is not wrapped. Apps that chat over a websocket (Copilot) are not `covered`; their
  sends are not inspected. Wrapping it would need per-app frame shapes. Needs a decision.
- Native HTML form submit that navigates the page is not intercepted in the page world; only the input gate (isolated
  world) sees Enter / send / submit on a compose box.
- Requests that are neither a known chat path nor an upload (a Blob or bytes POSTed to an unknown endpoint) are not
  content Shield governs; this is the existing boundary (telemetry posts Blobs too).
- Id-like JSON keys (`id`, `uuid`, `model`, `*_id`) are not sent to the relay as text (existing behaviour, pinned
  by a test), so a firm term stored only in such a key is not matched.
- A regex firm rule whose match is longer than 8,000 characters in a text over 200,000 characters can be missed at
  a window edge.
- A form-encoded or percent-encoded plain body (text with `%` or `+`) that matches a redact rule (the firm's or a
  built-in one) only in its decoded form cannot be rewritten (mapping it back is not safe), so it is blocked:
  fail-closed over-blocking for redact rules on that body shape.
- A multipart chat `fetch(Request)` and a chat-path multipart over XHR or sendBeacon read the form's text fields through
  the file check (built-in and firm rules, with the file bar), not the chat check: a redact hit there asks the person
  (and Remove drops the field) instead of rewriting it.
- After "Remove" drops a flagged text field the file's row stays `allowed`; the field's rule name is in that row's flags.
- `beaconChat` refuses a chat-path Blob beacon outside observe mode while Shield governs the app, even with no firm
  rules (a Blob cannot be read at once).
- Regex rules read overlapping windows, so `^`, `\b` and lookbehind patterns can also match at each window start
  (over-blocking only).
- Id-like keys: the unused `all` option of `mapLeaves` was removed; nothing sends those keys to the relay.
