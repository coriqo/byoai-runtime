# Coriqo Shield: Agent Capture — privacy notice

This extension records *that* you sent a message to an AI chat, never *what you
said*. On claude.ai, chatgpt.com, gemini.google.com and Microsoft Copilot it also
replaces personal details in the message box before you send, when your
Shield's policy says to; on claude.ai and chatgpt.com it also does so in the
network request itself. No account is needed. Signing in to Coriqo is optional,
your choice, and separate from all of this (see "If you sign in to Coriqo").

When you connect this computer, Coriqo may also ask Shield to sign a one-time code with this computer's device key, to show the key really is on this computer. The signature covers only that code, the workspace name and the public key; nothing else is signed, and the private key never leaves Shield.
It does nothing until you agree on the welcome page it opens when you install
it, and you can turn it off again at any time from its popup.

When the sign-in page opens (unless your administrator turned linking off), it asks Coriqo for the current price line with one plain GET request: no cookies or credentials, and nothing about you, your computer or your pages. The line is shown as text; if it cannot be fetched, the page says you will see the price before you pay.

If you have no Coriqo workspace, the sign-in page can send you to Coriqo to join one and pay. When you finish there, Coriqo's page may send this extension one message saying you are done. The extension acts on it only if linking is not switched off by your administrator, it started the join in the last hour, the page is the Coriqo address it uses, and the message repeats the random one-time code (state) the extension put in the join address. The join address carries only a coarse region guess (made on this device from language and time zone) and that code, no email or token; Coriqo chooses the workspace and names it in the message. If you ticked *Connect this computer to Coriqo* on Coriqo's page, the extension then signs in and, after a 5-second "Connecting this computer…" notice with a *Cancel* button, connects this computer for you, sending what "If you sign in to Coriqo" lists; if you did not tick it, nothing is connected until you press *Connect this computer*. The message carries only the code, the workspace name and the connect choice. The extension's manifest lists Coriqo's join page under `externally_connectable` for this (a local address only in unpacked development copies, not in store builds).

The sign-in page has a *Skip for now* button (also Esc). Skipping sends nothing, stores no token and enrols nothing; it only remembers, on this computer, that you skipped, so the popup shows a quiet *Sign in* entry instead of the usual offer. Signing in later clears that note.

## What it does

When you send a message on Claude, ChatGPT, Gemini or Microsoft Copilot (the exact
sites are listed in the extension's manifest), the extension notes the fact and
hands it to **Shield, an optional desktop program running on your own computer**
(`byoai-shield`). No other site is watched, except in broad mode, which only
your administrator can turn on and which is off by default (see "Spotting
unknown AI sites"). The in-page checks (stopping
secrets, replacing personal details, the warning card) run in the browser and
need no desktop program. Without Shield running, no sealed record is kept: a
few notes are held for a short while and dropped, and the extension keeps only
the local counts described below.

## What is collected

Per message you send:

| Field | Example | Why |
|---|---|---|
| `kind` | `browser.chat.request` | what happened |
| `app` | `chatgpt` | which app |
| `chars` | `42` | message length only |
| `model` | `gpt-4o` | (0.11.4) the model name, only when the page's own request states it as a top-level `model` value of plain id characters (letters, digits, `. _ : / -`, at most 100); otherwise left out. It is a name, never message text, and is recorded only after you consent. |
| `wire` | `/backend-api/conversation` | truncated endpoint path |
| `sent_at` | ISO timestamp | when |
| `flags` | `["pii:emails"]` | names of the Shield rules the message matched, never the matched text |
| `redactions` | `["emails"]` | names of the rules whose matches were replaced before sending |
| `verdict` | `redacted(1)` | what Shield's policy did: `redacted(n)`, `redact`, `block`, `blocked`, `observe` or, after the warn bar, `warned→sent`, `warned→redacted` or `warned→cancelled` |
| `text_hmac` | `hmac-sha256:3f…` | (0.11.1) only for a message that was actually sent (never one that was blocked or that you cancelled): a keyed fingerprint of the last message, so the same message seen by Shield's desktop proxy is counted once. To make it, the service worker hands the message to the paired local Shield (`POST /api/browser/hmac`, localhost only, only to a Shield pinned before that request, with the pairing secret described below), which hashes it with this computer's own key and returns only the hash. The text is not queued, stored or logged by the extension or by Shield, and goes nowhere else. Without a paired Shield there is no fingerprint. |

Pairing secret (0.11.1): so that only this extension can ask Shield for a fingerprint, the extension asks the pinned Shield once for a random secret (`POST /api/browser/pair`). It keeps it in `chrome.storage.local` (`shield_browser_pair`, with the Shield key it belongs to) only if Shield's reply is signed by that pinned key, and sends it only to that Shield. Shield stores only its SHA-256, with the extension's origin. Only the official extension (or one your administrator names) pairs on its own, and only with a one-time ticket from Shield's helper program (`com.coriqo.shield`, a native messaging host that Shield registers with your Chromium browsers when it starts, or `byoai-shield install-native-host`). Chrome lets only the listed extensions talk to that helper, which is why the extension asks for the `nativeMessaging` permission (0.12.0); the helper sends nothing but the ticket and reads nothing from the browser. An extension's address in a request can be copied by another extension, so it is never enough on its own. Without the helper the official extension does not pair (and is never offered for approval, because its address is the one another extension would copy); for any other extension, there is no secret until you approve its full address with `byoai-shield approve-browser chrome-extension://<id>` (run it without an address to see which extensions are waiting; compare with the address this extension shows on its welcome page and popup). Shield then pins the extension that paired: another extension is refused, and the secret only changes when the paired extension proves the current one, so a lost secret (a reinstall) needs you to run `byoai-shield unpair-browser`. Turning capture off keeps it, since it is a credential for local Shield and not personal data.
**Model column.** The Shield screen's Model column uses only the `model` value above and the app's own host (claude.ai is Anthropic, chatgpt.com is OpenAI, gemini.google.com is Google), so no new data leaves the page. A `model` that does not look like that provider's own (a page naming another vendor's model) is dropped by Shield; the row then shows "Provider only". Message text is never read to find a model.


Threat model: the hash and the text must never reach a web page or another browser extension; Shield tells them apart by the `Origin` the browser sets, which pages and extensions can't forge. A local process running as the same user is out of scope: it can already read `~/.byoai/shield/fingerprint.key` and the ledger, so nothing here tries to stop it (including one that takes Shield's port while Shield restarts).

A tool named in a reply is recorded as **requested** by the model, not as run: the
extension cannot see the app's servers execute anything. Shield labels these rows
"Requested by the model; not confirmed run" and never shows an executed or result state
for them. Only the tool name is kept, never its arguments or output. The extension never marks a tool as having run: execution is recorded only by Shield's own MCP interposer on this Mac (the tool name, a call id, and the size and hash of the server's answer, never its text) or reported by an app through Shield's local instrumentation hook, and the page labels those differently.

Per reply in which the AI ran tools (claude.ai and chatgpt.com), one more row:

| Field | Example | Why |
|---|---|---|
| `kind` | `browser.chat.reply` | what happened |
| `tools` | `["web.run"]` | names of the tools the AI ran on its own servers (web search, code, connectors), never what they found |
| `sources` | `9` | how many distinct sites a web search returned, never which |
| `send_id` | random | the same random id as the message it answers (also on that message's row), so a reply that finishes late is matched to the right message; it carries nothing about you |

Two more kinds of row carry no message text at all:

| Kind | Fields | Why |
|---|---|---|
| `browser.chat.attachment` | `app`, `name`, `mime`, `bytes`, `sha256`, `scanned`, `flags`, `rules_version`, `verdict` | a file was uploaded: its type, size and SHA-256, whether Shield's rules read it, the rule names that matched, the rules version and what happened (`allowed`, `blocked`, `cancelled`, `warned→uploaded`, `warned→removed`), never its content. `name` is described under "File hashing" below |
| `browser.health.unmatched` | `app`, `path` | three chat-like requests in ten minutes that Shield did not recognise (the site may have changed): the first 60 characters of the path, no query, no body. The popup then says "Shield may be out of date" |

Nothing else. The extension does not read page content, the DOM, cookies, form
fields, browsing history or the clipboard. The outgoing message is read in the
page for its length, the rule names above and, when Shield's policy is
*redact* or *block*, to replace personal details, then discarded: it is never
stored, logged or transmitted to Shield. The reply is read the same way, from
a copy of its stream as it arrives, only for the names of the tools the AI
ran and the number of sources a search returned; its text is not kept. The server side drops any unexpected
field, text included, before it reaches the record (`clean_browser_row`), and
accepts only known rule names.

## File hashing

When a file is uploaded to a covered app, the extension works out in the page
what is being sent. An upload is a form (`FormData`) that contains a file, on
any address, or a file body sent to a known upload address: claude.ai's
`wiggle/upload-file`, and the PUT to ChatGPT's file storage
(`*.oaiusercontent.com/files/<id>/raw`, sent with `XMLHttpRequest`, which the
extension now also watches, for uploads only). Nothing else counts: telemetry
that posts a text blob is not treated as an attachment.

Before a file form (`FormData`) is checked it is copied, and the copy is what is sent, so the hash and the check are of what goes out. For each file it computes the SHA-256 in the page (Web Crypto). For text-like
files up to 5 MB (`.txt .csv .json .env .pem` and the other extensions listed
in CONFIGURATION.md, or a `text/*` type) it also runs Shield's rules on the
decoded text, in the page. It sends Shield the hash, size, type, rule names,
whether the file was scanned, the version of the rules and what happened. PDFs,
images, Office files and anything over 5 MB are recorded as not scanned. The
file's content is never put in an event or kept, and no copy of the file is
kept.

The one thing that is sent about the file name: the raw `name` is in the
`browser.chat.attachment` row that goes to your local Shield (the address you
paired, on this Mac by default). Shield turns it into a keyed hash right away
and discards the name; the ledger and the sealed record keep only the hash. In
the extension the row waits in the send queue, which lives in
`chrome.storage.session` (memory, cleared when the browser session ends, not
written to disk), until it is delivered. The name is also shown
in the on-page warn card, when the per-app file policy is `warn`, and nowhere
else. Files are never rewritten: the choices are *Remove file* (the upload
fails like a network error), *Upload anyway* and *Cancel*; 60 seconds without
an answer cancels.

Already true on this Mac: Shield keeps `sha256` and the keyed name hash only in
its local ledger and sealed record. They are not part of any sync level
(`seal`, `daily`, `events`), so neither leaves the device.

## What the input gate reads

From version 0.10.0, when you press Enter in a message box, click a send
button, submit a form, pick a file, or drop or paste a file, the extension
reads the message text or the file in its own isolated part of the page (a
part the site's scripts cannot read or change) to check it against the rules
described below, before the site receives it. This happens entirely in your
browser. The text and file contents are not stored, not put in any event and
not sent to Shield or anywhere else; only rule names, lengths, a file's hash,
type, size and name (hashed by Shield) go into the record, as before. To
remove a detail it may rewrite the message box, and to stop a file it may clear
the file picker. It does not read voice input or anything you have not sent,
picked, dropped or pasted.

### Copy page check

The popup's "Copy page check" button (0.10.7) asks the open tab for the shape of
its controls and puts the answer on your clipboard. It holds the host name,
extension version, the input gate's last state word, which of the extension's
selectors matched, and for the focused field and for buttons labelled send,
submit or ask: the tag, role, `aria-label`, `data-testid` and type, each cut to
60 characters. It holds no message text and no field value. It is read through
the permission the extension already has for the tab you opened the popup on, is
not stored, and goes nowhere unless you paste it.

## What the account check reads and sends

On the four covered apps the extension can tell whether you are signed in with a work or a personal account. It runs
in the page's isolated part, only after you agreed, and only on those sites. Depending on the check for that app, it
reads one value: a field from a request the page makes to its own site (the same address, with your existing sign-in,
never another site), or one attribute on the page, or only whether a cookie of a given name exists (never its value).
Inside that one step it compares what it read with the work domains and organisation ids your administrator listed,
then throws the raw values away.

What is kept, and what can be sent, is only this per app: the kind (`work`, `personal` or `unknown`), the plan class
(`enterprise`, `team`, `free`, `paid` or `unknown`), whether the app matched your organisation (yes or no), the name of
the check, and whether that check has been confirmed against the live site. The email address, its domain, the
organisation id and any cookie are never stored, logged or sent. `unknown` means the extension could not tell; it is
never treated as personal.

The shipped checks have not yet been confirmed against the live sites. Each is marked `verified: false`, and a row
from one says so. Treat a row as a best-effort reading, not as proof of which account was used. Your administrator can
add checks for internal tools in the signed policy; those use the same four possible sources.

The rows stay in this browser. They are uploaded to Coriqo only from a browser you connected on its own, while *Share
daily counts* is ticked, with each upload (the latest row per app, not a history).

### Approved-app note

If your administrator's policy asks for it (`on_personal_account` set to `warn` or `block` for an app) and the
stored row for that app says `personal`, the extension shows one line in the same on-page bar: "This looks like a
personal account; your organisation uses a work account for <app>." It never stops, changes or reads your message.
Dismiss hides it for that app until the next day. `unknown` and `work` rows never show it. Nothing about the note is
recorded or sent. `block` does not block anything yet; it shows the same note.

## Receipts

When the extension blocks a message, replaces details in it, or you answer its warning (send anyway or cancel), it
writes a small signed record, a receipt. A receipt holds: the kind of decision, the app, the time, the names of the
rules that matched, the tier, the message length in characters, a hash of the policy in force (or `default`), the
extension version, the id of this browser's key, its position in a chain, the hash of the previous receipt and a
signature. It never holds message text, replaced values, file names or addresses; the extension builds receipts from
fixed fields and refuses any other. The format is in `docs/extension-receipts.md`.

The signing key is this browser's own, made the first time it is needed; the private half cannot be read out. Receipts stay in `chrome.storage.local` (up to 500; when full, older ones fold into one signed gap record that
says how many were folded). They leave the browser only in the same upload as the daily counts, under the same
*Share daily counts* tick, together with their public timestamps (below). A receipt shows that this browser recorded a decision; it does not show that nothing else
was sent from another browser, app or device.

### Public timestamp of the receipts (optional, off by default)

On a browser without the Shield app you can turn on *Timestamp receipts in Sigstore's public log* on the Settings
page. Chrome then asks you to allow access to `rekor.sigstore.dev`; nothing is asked at install. While it is on, at
most once a day and only when there are new receipts, the extension sends Sigstore's public Rekor log three things: a
SHA-256 hash derived from the newest receipt, a signature over it by a separate key of this browser, and that key's
public half. The log is public, so anyone can see those three values and the time they were logged; they contain no
message text, site, count, device id or receipt content. The browser keeps the log's answer, with the small signed
record the hash was made from (this browser's device id, the newest receipt's position and hash, and the time), so the
receipts can later be checked against it. Your administrator can turn this off for you (`rekor_anchor: "off"`), which
hides the switch. With the Shield app on the computer the extension never does this.

## Spotting unknown AI sites (broad mode, off by default)

Only an administrator can turn this on: the managed setting `discovery_mode`
set to `broad`, or, with that unset, your paired Shield's policy saying
`discovery_mode: "broad"`. There is no switch for you to turn it on. It also
needs capture to be on, and it needs you to allow the extension on all sites:
the Settings page shows an *Unknown AI sites* switch only when your
administrator turned broad mode on, and Chrome asks you when you switch it on.
Switching it off gives that access back. Until you allow it, nothing runs on
other sites.

When it is on, two small scripts run on every page Shield does not already
cover (the chat sites above and the admin-added sites are left out), in the top
frame only:

- one in the page wraps the page's own `fetch` and `XMLHttpRequest` without
  changing what they do. For a POST whose body is JSON text it checks whether
  the body is shaped like a call to an AI model (a list of chat messages with
  roles, `contents[].parts`, or a `prompt` with a `model`). For a reply sent as
  a stream (`text/event-stream`) it reads at most the first 64 KB of a copy of
  the stream (the page's own copy is untouched) and checks for streamed model
  output. The body, the reply and the address are never kept or passed on;
- the other passes on only which signal matched (`request_shape` or
  `stream_shape`), the shape's name and a short model id if the request named
  one, at most once per signal per page.

The extension then takes the site's host name from the tab (never from the
page) and keeps, per site, in `chrome.storage.local` `ai_discovered`: the host
name, which signals were seen, a confidence (0.9 for a request, 0.8 for a
stream, 0.95 for both), when it was first and last seen, and the model id if a
request named one. Never message text, page addresses beyond the host name,
request or reply bodies, or headers. At most 200 sites are kept; past that the
one seen longest ago is dropped. A page can make itself look like an AI tool
(it controls its own requests), so the list is a hint, not proof.

The list is shown in the popup (on that site: "looks like an AI tool") and on
the activity page (`dashboard.html`, Overview, "Unknown AI tools spotted"). On
a spotted site the toolbar icon shows a small amber dot (a warning badge, such
as the record warning `!` or offline `-`, always takes its place). If your administrator wrote a notice for these
sites (the policy or managed setting `nudge`), it shows as one line on the
page with a button to the tool your organisation approves and *Dismiss*
(hidden for that site until the next day, `discovered_nudge_dismissed`). The
notice never blocks or changes anything, and nothing about it is recorded or
sent.

Host names leave this computer only while broad mode is on, and only in
exactly these two cases, each reported to your organisation as an
unregistered AI tool (the popup and the activity page then say so):

- with a paired Shield app, one `browser.ai.discovered` row per site per day
  (sent again on a later visit if it did not arrive) goes to it on
  `127.0.0.1`: the host name, the signals, the confidence, when it was first
  seen and the model id if the contract allows it. Shield keeps and seals it
  into its record only if your administrator set broad mode in Shield's own
  policy, and names each row it kept in its reply; only those count as
  reported, for the day they were spotted. Otherwise (or with an older Shield that does not say) the extension
  sends it no more for a day and does not call them reported
  (`ai_discovered_shield_off`). Shield's own sync to Coriqo (only at its `events` level)
  then sends one `app_seen` event per site per day: the host name and the time,
  nothing else;
- in a browser connected to Coriqo on its own with *Share daily counts* on,
  the same rows (at most once per site per day) go to that workspace in a
  separate signed upload (`ai_discovered`), apart from the daily counts.

Never message text, page addresses or paths, request or reply bodies, headers,
or the last-seen time. Nothing is blocked or changed on these sites. The list
is removed when broad mode is turned off or you turn capture off.
Removing the all-sites permission (in Chrome's extension settings) stops the
scripts at once, and so does switching *Unknown AI sites* off. Turning broad
mode off stops them too but leaves the permission in place, unused; the
Settings page then offers *Remove access*.
The all-sites permission never counts as your *Allow* for an admin-added site
or for Rekor anchoring: those still need their own click.

## Consent and withdrawal

- Nothing is checked, recorded, signed or read (including the account check) until you agree on the welcome page.
- *Turn capture off* stops all of it and removes the stored receipts, the account rows, the counts, the log and the
  saved policy, and drops any upload already prepared. Turning it on again starts a new receipt chain.
- Unticking *Share daily counts* stops uploads of counts, receipts and account rows. Account rows read while it was off
  are not sent later, and receipts made while it was off are folded into one gap record so none of them is sent.
- Connecting to Coriqo again starts a new receipt chain and clears the stored account rows. Disconnecting stops uploads.

## Your organisation's own sensitive terms

If your organisation manages this extension through Coriqo, its signed policy can include a list of terms only the organisation knows are sensitive: restricted names, deal code names, account formats, internal projects. The extension checks each message against that list in the page, on this computer, with the same checks it uses for emails and keys.

- A word marked confidential reaches this computer only as a keyed hash of each word. The extension hashes the words of your message the same way and compares hashes. The word itself is not in the policy, and the hashes of your message are not kept or sent.
- Each entry has its own action: record only, warn you, mask the match (`[FIRM_1]`), or stop the message.
- A record holds the entry's identifier (`firm:` and a short code), never the matched text. The warning card shows the entry's name and the reason the organisation wrote.
- A pattern that takes too long on a message is skipped from then on, and the record says so.
- The list applies only when the signed policy locks it. A value in the local settings file is ignored. Nothing new is requested from the browser: no extra permission, no extra site, no network call.

## What it changes

On claude.ai and chatgpt.com (and chat.openai.com), when Shield's mode is
*redact* (the default) or *block*, emails, card numbers, phone numbers,
SSN-like numbers, wallet addresses and API keys in the message you send are
replaced with numbered placeholders such as `[EMAIL_1]` (the same value gets the same number within one message; the mapping is dropped after the send) before the request leaves the
page, so the AI provider never receives them. What happens is set per tier by Shield's `actions` policy
(`secret`: block, `pii`: redact, `flag`: log by default). *block* stops the
send: the chat app gets an error answer from the extension. *warn* holds the
send and shows a bar on the page with three buttons: *Send redacted* (the
default, Enter), *Send anyway* and *Cancel*. The bar names the kind of thing
found ("an AWS access key"), never the text itself. If you do nothing for 60
seconds the send is cancelled; the original is never sent without your choice. The rules
are the same ones Shield's desktop proxy uses (`shield-rules.js` is generated
from them). *Record only* (`observe`) leaves messages unchanged, and so does
an app switched off in Shield. Until the extension has heard from your Shield
it uses the default, *redact*.

On Gemini and Microsoft Copilot the network requests are only
noted, never rewritten: those sites send messages as form-encoded or websocket
traffic the extension can't safely rewrite. When those apps are turned on in
Shield (they are off in Shield's default policy, and checked like the others
until the extension has heard from your Shield), the input gate above still
checks what you send and attach there, with
the same actions: it can stop a send, rewrite the message box or clear the file
picker before the site receives anything. This is best effort and is not yet
confirmed on every page; if the extension cannot tell which field is the
message box, it leaves it alone and the popup says so. Other sends that don't go through the
page's `fetch` are noted, not rewritten. Attachments are read only as described
under "File hashing" and "What the input gate reads".

No account, device or user identifier is attached to rows, and nothing is sent
to Coriqo unless you choose to sign in (see "If you sign in to Coriqo"). The one
thing the extension itself ever sends to Coriqo is daily counts, and only from a
browser you connected to a Coriqo workspace without the Shield app, with
*Share daily counts* left ticked (see "Daily counts from a browser connected on
its own"). There is no
analytics, no telemetry, no advertising and no third-party request. The data is
never sold, and is not used or transferred for anything other than the single
purpose above (noting that a message was sent, on this computer).

## Where it goes

Only to `http://127.0.0.1:17831/api/browser` (the port is configurable, but the
extension refuses any address that is not this computer: see `isLocalEndpoint`
in `background.js`). The manifest's `host_permissions` are limited to
`127.0.0.1` and `localhost`, so this cannot be widened without a new release.
The extension only sends to a Shield that proves it holds the key it first
paired with; a different program on the same port receives nothing.

What Shield does with its own record on your computer is described in its
README. Shield can, if you choose to enrol it in Coriqo, send a signed
checkpoint (a hash and a count, no content) to a Coriqo tenant; that is a
setting of Shield, off by default, not of this extension.

## What the extension keeps in your browser

| Where | What | Lifetime |
|---|---|---|
| `chrome.storage.session` | rows waiting for Shield, at most 50 | cleared when the browser closes; older rows are dropped, never kept |
| `chrome.storage.local` `consent` | that you agreed, and when | until you turn capture off |
| `chrome.storage.local` `endpoint` | Shield's local address, if you changed it | until removed |
| `chrome.storage.local` `pinned_shield` | Shield's public key, saved when first paired | until you re-pair |
| `chrome.storage.local` `witness` / `rollback` | the highest count of sealed entries Shield reported (one number), and a flag if it later dropped | until you re-pair or accept |
| `chrome.storage.local` `shield_policy` | Shield's mode, its per-tier actions and which apps it covers, as your paired Shield reported them | refreshed from Shield; removed when you turn capture off |
| `chrome.storage.local` `ai_discovered` | only in broad mode: per site spotted, the host name, the signals seen, a confidence, first and last seen times and a model id if a request named one (see "Spotting unknown AI sites"). No text, addresses or bodies. Sent only as described there (to a paired Shield, or in a connected browser's shared upload), never the last-seen time | at most 200 sites; removed when broad mode is turned off or you turn capture off |
| `chrome.storage.local` `ai_discovered_reported` | only in broad mode with a paired Shield: per site, the day of the newest sighting Shield confirmed it kept, so it goes at most once a day | only today's entries are kept; removed when broad mode is turned off or you turn capture off |
| `chrome.storage.local` `ai_discovered_shield_off` | only in broad mode with a paired Shield that answered it does not keep these rows: until when none is sent to it (a time, no site names) | a day; removed when broad mode is turned off or you turn capture off |
| `chrome.storage.local` `discovered_nudge_dismissed` | per site, the day you dismissed your administrator's notice on it | pruned to today's date on the next dismissal |
| `chrome.storage.local` `discovery_status` | whether broad mode is on, whether it is waiting for the all-sites permission, and an error if setting it up failed (no site names) | overwritten each time it is checked |
| the extension's IndexedDB `shield-site-grants` | the site addresses you pressed *Allow* for yourself (an admin-added site in the popup, Rekor anchoring on the Settings page), so that the all-sites permission never stands in for that click. Only the extension's own pages can read or write it, never a web page or a script in one | dropped as soon as that site's permission is removed; removed with the extension |
| `chrome.storage.local` `extra_sites_status` | whether each admin-added site was set up, or why not (host names and a short reason, no content) | overwritten on each policy refresh |
| `chrome.storage.local` `health_unmatched` | the time the canary last fired, per app | until that app's sends are recognised again, or you turn capture off |
| `chrome.storage.local` `local_counts` | per app (Claude, ChatGPT, Gemini, Copilot) and per day: how many messages were checked, secrets stopped, personal details replaced and warnings shown, and how often each rule matched, by rule name. Numbers only: no message text, no replaced values, no addresses. Shown in the popup and on the activity page it opens (`dashboard.html`, "See all activity"), which reads only these counts, the activity log below, the spotted-sites list (`ai_discovered`, `discovery_status`) and, to say whether those sites are reported, whether a Shield is paired and this browser's Coriqo link and sharing choice (`pinned_shield`, `coriqo_browser_*`, the managed `coriqo_browser_sync`). Never sent anywhere, except the daily counts described in "Daily counts from a browser connected on its own", when you connected this browser on its own and left sharing ticked | the last 30 days, older days dropped on each write; removed when you turn capture off. Not counted for an app Shield is set not to check |
| `chrome.storage.local` `local_log` | one entry per checked message, for the Timeline on the activity page: when, which app (Claude, ChatGPT, Gemini, Copilot), the message length in characters, what happened (checked, details replaced, warned, stopped) and the names of the rules that matched with their tier (secret or personal detail). No message text, no replaced values, no addresses. Never sent anywhere | the newest 200 entries from the last 30 days; removed when you turn capture off. Not kept for an app Shield is set not to check |
| `chrome.storage.local` `last_capture` / `today` | one "last message noted" time per app, and today's message count | overwritten on each send; removed when you turn capture off |

| `chrome.storage.local` `coriqo_browser_device` / `coriqo_browser_share` / `coriqo_browser_state` | only for a browser connected to Coriqo on its own: the Coriqo address, the device id Coriqo gave it, the workspace name and the public key; whether you share daily counts; and which counts Coriqo already acknowledged (the same numbers as `local_counts`), the batch waiting for an answer, which spotted sites were sent today (host names, broad mode only), and why sending stopped, if it did | until you connect again |
| `chrome.storage.local` `account_rows` | the latest account check result for each of Claude, ChatGPT, Gemini and Copilot, at most four rows: the app, the kind (`work`, `personal` or `unknown`), the plan class (`enterprise`, `team`, `free`, `paid` or `unknown`), whether the app matched your organisation, the check's name and whether that check has been confirmed against the live site. No email address, domain, organisation id or cookie | until you turn capture off, share again or link again; replaced by the next check |
| `chrome.storage.local` `local_receipts` | the signed receipts described under "Receipts" below, at most 500 | until you turn capture off or link again |
| `chrome.storage.local` `nudge_dismissed` | for each app, the day you dismissed the personal-account note | pruned to today's date on the next dismissal |
| `chrome.storage.local` `rekor_anchor_choice` / `receipt_anchor_state` / `receipt_anchors` | only when you turned on the public timestamp: that choice; when the last timestamp was made, its position in the receipt chain and the last error, if any; and the newest 60 timestamps (the signed record described under "Public timestamp of the receipts" and the public log's answer) | the choice until you change it; the rest until you turn capture off or link again |
| IndexedDB `byoai-rekor-anchor-key` | only when you turned on the public timestamp: an ECDSA P-256 key, created so that the private half cannot be read out; only the service worker uses it | until the extension is removed |
| IndexedDB `coriqo-browser-key` | only for a browser connected to Coriqo on its own: its Ed25519 key, created so that the private half cannot be read out, not even by the extension; only the service worker uses it, and web pages cannot reach it | until a new connection after this browser was removed from Coriqo |

None of this contains message text. None of it leaves your computer, except the
daily counts described below and, if you turned it on, the public timestamp described above.

## Permissions, and why

- `storage`: the items above.
- `alarms`: retry sending to Shield if it was not running yet.
- `activeTab`: lets the popup show whether the tab you are looking at is
  covered, only when you open it.
- Host access to `127.0.0.1` / `localhost`: to reach Shield.
- Content scripts on the five chat sites listed above: to notice a send and,
  replace personal details in the message box (and, on claude.ai and
  chatgpt.com, in the network request). One runs in
  the page so it can see (and rewrite) the send request (it must wrap `fetch`,
  since the sites' security policies block injecting anything else); the
  other relays the text-free fact to the extension, and passes Shield's mode
  back to the page. Neither loads remote code. All code ships in the package.
- `scripting` (from 0.10.6): lets the extension add its own two content scripts
  (the same files listed above, nothing new) to an extra chat site your
  administrator switched on in Shield's policy. It is used for nothing else and
  cannot inject code of its own or from anywhere else.
- Optional host access to specific sites (from 0.10.6, currently
  `chat.mistral.ai` and `chat.deepseek.com`): not granted at install. Chrome
  asks you, for one site at a time, when you press the button in the popup that
  says which site your administrator added. Until you allow it, nothing runs
  there. A site that is not in the manifest's list cannot be added by policy,
  only by a new release.
  An administrator can pre-grant these origins on managed browsers through
  Chrome's ExtensionSettings policy; whether its `runtime_allowed_hosts`
  setting grants optional hosts (rather than only exempting them from
  `runtime_blocked_hosts`) is not verified here, so test it on one managed
  browser before relying on it.
- Optional access to all sites (`<all_urls>`): not granted at
  install, and never asked for unless your administrator turned broad mode on.
  Chrome asks only when you switch *Unknown AI sites* on in Settings, and
  switching it off gives the access back. It is used only
  to run the two broad-mode scripts described in "Spotting unknown AI sites",
  and only while broad mode and capture are on; the full checks still run only
  on the sites listed above. You can take it back in Chrome's extension
  settings at any time.
- Optional host access to `rekor.sigstore.dev`: not granted at install. Chrome
  asks only when you turn on the public timestamp on the Settings page, and
  turning it off gives the access back. It is used only to send the timestamp
  described above.

## Your choices

- **Turn it off:** popup → Details → *Turn capture off*. This stops recording
  and replacing, and removes anything still waiting to be sent, plus the
  per-app times, the count, the local counts, the saved policy and the list of
  sites broad mode spotted.
- **Remove it:** uninstalling the extension stops capture at the source.
- **Erase what Shield already kept:** Shield's Settings → Privacy → *Remove
  now* (`POST /api/privacy/scrub`). Sealed entries stay, because removing
  them would break the seal; they hold only the fields listed above.
- **Access:** `/api/receipt/<seal>` on Shield exports a verifiable receipt.
  Agent runs published to Coriqo with Shield's seal chain send the receipt of
  each agent tool call. Receipts of chat messages are never sent, and a row
  holding a message preview stays on this computer.

## If you sign in to Coriqo

Signing in is optional and separate from capture. When you press *Sign in
with Coriqo*, the sign-in address carries the workspace this browser used last,
or, if there is none, only a coarse region name (such as `uk`) guessed on this
device from your language and time zone, so Coriqo can open the right
workspace. Your language and time zone themselves are not sent. Connecting this
computer (straight after sign-in when a paired Shield app answers and there is one
workspace to choose; otherwise when you pick a workspace or press *Connect this
computer*) sends Coriqo your sign-in token, the workspace you chose, this
computer's Shield public key (the half that is not secret), a label such as
`MacIntel`, and the extension version, so Coriqo can count devices. Coriqo's
answer says whether your organisation monitors this computer, how many
monitoring seats are used and licensed, and, only for someone who may buy more,
where to do so; the extension keeps that answer with the link (`coriqo_link`)
and sends nothing back about it.

To keep you signed in, the extension stores in its own local storage (`coriqo_session`)
the refresh token Coriqo issued at sign-in, the Coriqo address and client id it came
from, your email, workspace names and the expiry time. Until this computer is connected
it also keeps the short-lived access token; once connected it drops it, and a later
step that needs one (connecting again) gets a fresh one from the refresh token and uses
it without storing it. Shortly before the access token would run out, the extension's
background worker sends the refresh token to that same Coriqo address's token endpoint
(`/oauth/token`, nowhere else, never in an address bar or a log) and stores the new
refresh token Coriqo returns; each refresh token works once.

Who can read it: only the extension's own pages (popup, sign-in, activity page) and its
background worker. The worker sets the extension's local storage to trusted contexts only
(`chrome.storage.local.setAccessLevel`, `TRUSTED_CONTEXTS`) each time it starts, and the
pages that write the sign-in do the same, so the scripts the extension runs inside AI
sites (content scripts) cannot read local storage at all. They ask the worker instead,
which answers each one with a fixed list of settings it needs (your capture choice,
Shield's mode, paused apps, the account check rows, dismissed notices, the spotted-sites
list, and only whether this computer is connected, not the link record) and never the
sign-in or any token or key. The sites themselves never see the extension's storage. If Coriqo refuses (your workspace's sign-in lifetime is over,
or the sign-in was ended in Coriqo) the extension deletes the session, keeps a note of
when and why (`coriqo_session_ended`, no token) and says "Your Coriqo sign-in ended. Sign
in again." If Coriqo cannot be reached, it keeps the session and tries again later.
Your workspace's admin sets how long a sign-in may be renewed in Coriqo. Signing out
removes the saved tokens from the extension; it does not remove this computer from
your Coriqo workspace, which your Coriqo admin does.

## Daily counts from a browser connected on its own

When no Shield app answers on this computer (and none was ever paired), *Connect
this computer* links this browser by itself: the extension makes its own device
key, signs Coriqo's one-time code with it (the code, the workspace name and the
public key, nothing else), and sends Coriqo the public key with
`device_kind: "browser"`.

Above the button is a box, ticked by default: *Share daily counts with
<workspace>: how many messages were checked, blocked or masked, per app. Never
your messages.* Only while it is ticked, at most once an hour, the extension
sends that workspace, for each app (Claude, ChatGPT, Gemini, Copilot) and day:
how many messages were checked, how many secrets were stopped, how many personal
details were replaced, and how often each rule matched, by rule name and its
tier (for example `pii:emails`). It sends only what grew since the last send, so
nothing counted before you connected (or while sharing was off) is sent. Each
send is signed with the browser's key. Only while your administrator's broad
mode is on, a separate signed send carries the sites it spotted (`ai_discovered`:
per site the host name, the signals, a confidence, when it was first seen and a
short model id; each site at most once a day), so your organisation sees them
as unregistered AI tools. If Coriqo refuses it, the extension waits a day
before trying again; the daily counts are never affected.

Never sent: message text, the values that were replaced, addresses or page
URLs, warnings shown, or anything else. Coriqo refuses any other field.

You can untick the box later in the popup, and sending stops. Your administrator
can set it for you (`coriqo_browser_sync`: `daily` keeps it on, `off` keeps it
off and hides it), or turn it off in Coriqo, in which case the extension stops
and the popup says so. If Coriqo removes this browser, the popup says
*Disconnected* and nothing more is sent. With the Shield app on the computer,
the extension never sends counts: Shield links and shares under its own policy.

### Moving this browser to another workspace

If this browser is connected on its own to one workspace and you connect it to
another, the sign-in page first asks *Move this computer from <A> to <B>?*.
Nothing is sent before you press *Move*. Then the extension asks Coriqo, with
your sign-in for the new workspace, to release this computer from the old one:
it sends the old workspace's name, this browser's public key, and a signature
by this browser's key over a one-time code, that name and the key (nothing
else is signed). Once released, the old key is deleted from this browser and a
new one is made for the new workspace. If someone else connected this computer
in the old workspace, nothing is released or connected.

### When your organisation does not monitor this computer

Connecting a computer is free; monitoring it (reporting to Coriqo and the
organisation's managed policy) is licensed per computer. A computer connected
without a monitoring seat is protected here only, with your own settings, and
reports nothing: the link answer and the popup say *Protected on this computer
only. Not monitored by <workspace>.* While it is not monitored, the extension
(and the Shield app, if it is here) sends Coriqo no counts, receipts, account
rows, spotted sites or checkpoints. The only request is the signed policy
question (its time and the policy version it has, nothing else), at most every
6 hours from the extension, or a minute apart while you open the popup, and
every 10 minutes from the Shield app, which is how it learns that monitoring
was turned on. A policy the organisation applied before stays applied. When
monitoring is turned on, sharing starts from that moment: nothing counted or
recorded while it was not monitored is ever sent (receipts made meanwhile fold
into one gap), and the popup says *Monitoring is now on* for a few days.
`chrome.storage.local` `coriqo_monitoring` keeps only Coriqo's latest answer
(on or off) and when it changed.

## The optional `discover` command

`byoai-shield discover` is separate from the extension and runs only when you
run it. It reads the config files of known AI tools in your home folder and
lists MCP server names, the program's file name, a URL's host and the names
(not values) of environment variables and headers; installed AI apps; and local
model runtimes. It records no file contents, command arguments, secrets or user
name, makes no network call by default, and writes to the screen or a file you
choose, not to Shield's sealed record.

Only if you (or your administrator's scheduled job) add `--send` does it upload
that same report, and nothing else, to the Coriqo address your administrator
configured (https only), using a discovery key that is accepted by that one
upload route and nothing else. No computer name, user name or device
identifier is added; Coriqo learns which workspace it came from from the key.
The key is never printed or logged. Coriqo stores the report as an unverified
sighting, not as evidence. Without `--send`, nothing leaves the computer.

## The app list and policy outcomes on this computer

Shield's local screen has an Applications view and a Policy column. Both are worked out on
your computer from the entries Shield already keeps (app, time, collector, rule names,
verdict). They add no new collection and read no message text. Nothing in them is sent
anywhere: `GET /api/seen-apps` and the policy fields on `/api/feed` are answered by the
local Shield to the local screen, and the answer holds app and vendor names, first and last
seen times, counts, approval status and an outcome with short reason codes, never a message,
a file name, a path or a host list. The approval list is a file you write
(`app_approval.json` beside the ledger). The apps a `byoai-shield discover` scan found are
shown only if you saved its report as `discover.json` there; the scan's file paths are not
shown. Each entry gets one of three outcomes: `violation`, `no_violation_observed` or
`insufficient_evidence` (Shield could not look). Shield never says an app or a message is
compliant.

## The record Shield keeps

Shield seals each entry into a Merkle chain signed with a key that stays on your
computer. That lets you prove the record was not edited afterwards. It holds
only the fields listed above. The extension asks before it starts, and its
popup always shows whether it is on.

## Contact

Questions or concerns: https://github.com/coriqo/byoai-runtime/issues

## Apps your organisation has restricted

If your organisation manages this extension through Coriqo, its signed policy can list AI apps its approvers have restricted or prohibited. On a page of a listed app the extension shows a card with the approver's written reason and their display name; for a prohibited app set to block, it also stops messages to that app.

- The check compares the app's name, and the site's address (with or without `www`, its parent domains and its main domain name, never a fragment of a name), with the list. It does not read your message for this, and nothing new is sent.
- A record holds the app and the verdict, never the text of the message.
- The list applies only when the signed policy locks it. A value in the local settings file is ignored. No extra permission or network call is needed.
