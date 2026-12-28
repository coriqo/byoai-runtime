# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(pre-1.0: minor versions may include breaking changes).

## [Unreleased]

## [0.4.0] - 2026-12-28

**Before you upgrade.** One approval now lets one call run. A host that has verified a signed policy can refuse every call while it does not know the payment map. A mandate's per-run cost limit now applies at the proxy, where a model with no price has its tool calls refused. Details below.

### Added
- `BYOAI_PROXY_RUN_ID` (opt-in) names the run the proxy totals and limits cost under. A caller's session id then no longer starts a new cost budget. The total is still held in memory and restarts with the proxy. Unset, nothing changes. See `CONFIGURATION.md`.
- The proxy records what each response cost against the run, so a mandate's per-run cost limit (`max_cost_usd`) now applies there without any `record_actual_cost()` call. It prices the response's usage with a built-in table; `BYOAI_PRICE_TABLE` names a JSON file that adds or replaces prices, and under a cost limit a model that is not listed has its tool calls refused. A reply whose final usage never arrives is charged an estimate. The run is the session id the client chooses, so a new id starts a new total: the limit stops a runaway agent, not a caller who means to avoid it. As before, the limit is checked when the next tool call is decided, and the running total is held in memory, so it restarts from zero with the proxy. For a streamed reply from an OpenAI-compatible backend under a cost limit, the proxy now asks for usage (`stream_options.include_usage`).
- Runs published with `publish_session` are kept in an outbox beside the ledger (`<ledger>.traces.db`) until Coriqo has them. After an outage or a restart, publishing the session again, or `flush_trace_outbox`, resumes the same trajectory, and a step Coriqo already holds is not recorded twice. `coriqo-mcp` sends queued runs when it next publishes. A queued run goes only to the server and tenant it was prepared for, and never under a looser payload mode than the current one.
- Mandate payment map (`payment_tools`): a mandate can name, per tool, the arguments that hold the amount and optionally the currency, asset class and venue. `@governed_tool`, the proxy and `coriqo-mcp` read them from the call, including parameter defaults on `@governed_tool`. A mapped tool whose call has no readable USD amount is refused (`transaction_limit_exceeded`), with or without a payment limit; so is a currency other than USD, or an amount that disagrees with the declared asset.

### Fixed
- A per-run cost limit now applies to a delegated agent. Cost recorded on a delegated gate counts against the child's total and the delegator's; before, it reached neither.

### Changed
- One approval now lets one call run. Before, an identical call passed again on the same approval. Uses are recorded in `approval_uses.jsonl` under `BYOAI_RECORDER_DIR`, which should be on persistent storage. Hosts that do not share the directory each honour an approval once. If a use cannot be read or written, the call is held.
- On a host that has verified a signed policy before, every call is refused (`policy_unverified`) while the policy in hand cannot be verified and the last verified payment map is unknown: no record for the agent, a record written by an earlier version, or a policy check or pin file that failed. It clears when a policy verifies. Where the map is known, the tools in it count as moving an asset and are refused until then.
- Publishing a session a second time no longer records it again: only steps sealed since the last publish go up, as a new run. A publish that fails because Coriqo could not be reached (or refused the sign-in, or answered 429 or 5xx) now leaves the trajectory open and queued instead of closing it as `flagged`; a refusal of the content still closes it.

## [0.3.0] - 2026-12-23

### Added
- The runtime honours the workspace's amount-reporting setting: when the mandate carries `redacted_hosts_send_amounts: false`, a host in `redacted` payload mode omits `amount_usd` from its verdicts and the dollar figures from the `detail` of payment-limit refusals in its ledger. Payment limits are still enforced, and hosts in `full` mode are unaffected.
- Signed policy: the runtime verifies the signature Coriqo sends with a mandate, pins the first signing key on first use and acknowledges the policy it applied. A later key id has to be approved by editing the pin file, so every key rotation in Coriqo needs that step on each host. A policy with an older sequence number than one already verified is not applied. After one valid signature, a missing or bad one refuses calls that move an asset (`policy_unverified`). A response that cannot be verified can only restrict the policy in hand (suspension, fewer tools, lower limits, stricter modes); anything it would loosen, including a newly approved call, waits for a verified one. A server that does not sign is unaffected. See `CONFIGURATION.md`.
- Verdicts from `@governed_tool`, the proxy and `coriqo-mcp` carry `policy_sha256`, `amount_usd`, `approval_request_id` and `arguments_sha256` where known. Note that the declared amount of a call that is not an approved one is now sent under the `redacted` payload mode; `hash-only` leaves it out.
- The signed `register_exception` (`{"observe_allowed": true, "reason"}`, not locked) is shown, never applied: the extension popup and Shield Settings say "Tool register is not enforced on computers in observe mode" with the administrator's reason; `GET /api/policy` carries it as `managed.register_exception`. A policy without the key shows no notice. It is honoured only from the signed document, and only `observe_allowed: true` counts (no `enabled` alias); a `register_exception` in the local policy file is dropped. See `docs/shield-sync-protocol.md`.

### Changed
- Tool register lock, checked again on the computer (follow-up to Coriqo's signed register lock). A page whose app is on the firm's `register_apps` is governed even when `apps` says false for it or the person paused the app, at the extension's device gates (isolated relay and page world: send, file input, drop and paste), unless the signed policy carries the observe-mode exception; a blocked app is still refused in every mode. A locked `mode` is re-checked when the policy is read, in `load_policy` and so in both `shield_guard` loaders: anything other than `observe`, `redact` or `block` reads as `redact`, and a policy with register entries and no signed exception reads `observe` as `redact` even when `mode` was not locked. The popup refuses to pause a register-matched app and says why. This is not a promise that nothing local can skip the page: the page-world config is page-controlled (a page could already forge `consented`, `apps` and `paused` there), so the network backstop and the isolated-world relay still apply, and the Python capture proxy and `shield_claude_hook` rely on the signed `apps` lock and the mode floor. The relay recomputes the lock on every sync.

### Fixed
- A mandate flagged for reassessment no longer lets an agent running `fail_open` call tools outside its scope, on its prohibited list or waiting for approval. Those calls are now refused or held as they are without the flag; calls the mandate allows still run and are flagged.
- The mandate's payment limits and asset scope now apply to tool calls gated at the proxy and by `coriqo-mcp`. Before, only `@governed_tool(asset=...)` declared what a call moves, so a payment over an approved limit was allowed on the other two paths. The amount is read from the call's arguments: `amount_usd` or an `asset` object. A tool that names its amount differently is still not checked there.
- JSON nesting depth is capped at 512 levels on every Python version. Up to Python 3.13 the stdlib parser raised `RecursionError` near 1,000 levels and several readers relied on that; Python 3.14+ parses far deeper, so on 3.15 a 100,000-level body passed the MCP detector as parsed (no "unobservable" row) and made the Shield guard's `check_raw` raise instead of deciding. A new `byoai._json_depth.loads` counts the depth first (linear, no recursion) and refuses deeper input as a `ValueError`. It is used by the MCP detector (a too-deep body is `unobservable_payload`), `shield_guard.check_raw` (a JSON body past the cap blocks as unreadable; text that only holds many brackets is still read as text), `coriqo_mcp.parse_message`, the Shield browser routes, and the proxy's chat, batch and token-count routes.

## [0.2.0] - 2026-12-16

### Added
- Network watch: Shield on macOS and Windows lists the programs connected to AI services (Claude Code, Codex, Cursor, Copilot and others, plus any script on a service's own address), with no proxy, certificate or admin rights. It shows that a program was connected, never what was sent. Applications names the program; a match on an address shared with other sites is marked possible and is never sent to Coriqo. At sharing level `events` a sighting goes out as the existing `app_seen`. `discovery_mode: "off"` turns it off. New file `shield_netwatch.py`; see `docs/coverage.md`.
- Shield has a Sync tab: when this computer last synced, what each job is doing, a Sync now button, and the programs connected to AI now. Buttons that open a new page (Open Coriqo, Connect) now work in the Mac app's own window; they did nothing there before.
- Require an account: an organisation can set `RequireAccount` (registry, macOS managed preference, or `require_account` in a root-owned `enrol.json`; default off) so people must connect Shield to Coriqo. The connect page then has no Skip, `POST /api/coriqo/skip` is refused, an earlier skip no longer counts, and the menu bar and tray apps open the page once per launch until the computer is connected. `GET /api/coriqo` gains `account_required` and `enrol_token_waiting`. Being offline never counts as not connected. Templates and steps: `packaging/mdm/README.md`, `docs/msp-zero-touch.md`.
- Shield records Claude Code without a proxy or a certificate. `byoai-shield hook claude-code` is the command Claude Code's own hooks run (SessionStart, UserPromptSubmit, PreToolUse, PostToolUse): it asks the local Shield (`POST /api/agent-hook`, refused for web pages and extensions) and stops a prompt the policy blocks, naming the rule and never the text. A hook can't rewrite a prompt, so under `redact` a card number, IBAN, SSN or a list of five or more email addresses stops it, while a loose email address, phone number or wallet address is sent unchanged and the person is told; a policy that says `block` blocks them all. A `warn` rule lets it through and says so. Tools are recorded as requested, then as reported by the app; arguments and results never leave the hook command. An app the administrator blocked (`blocked_apps`) takes no prompt in any mode. With Shield stopped or slow, Claude Code carries on. Sessions with no hooks are read from Claude Code's session files from the moment Shield starts (recorded only, verdict `observe`; `BYOAI_SHIELD_CLAUDE_TRANSCRIPTS=off` stops it). The installers add the hooks as a drop-in file in Claude Code's managed settings and remove it again. The local event envelope gains the collectors `agent_hook` and `agent_transcript`.
- Block this app (Coriqo ESP-5). A signed managed policy that locks `blocked_apps` (a sorted list of app names, each a key of the policy's `apps`) now makes Shield on the Mac refuse every send to those apps (chat, model-API and any other write such as an upload; page loads, sign-in and the usage paths still open) with "Your workspace administrator blocked this app", whatever the mode and whatever `apps` says for them (`apps: {name: false}` still means "not checked"; a block wins over it). The browser extension, working from Shield's policy, refuses chat sends and file uploads in the page and shows a card; a person's pause does not lift it. A policy without the field, with `[]` or with a value that cannot be read blocks nothing, and a newer version without the field lifts the block. The record names the app and the host, never the message. The Mac reports `"capabilities": ["blocked_apps"]` in its checkpoint `shield` block only while the capture proxy is running and this Mac's traffic goes through it (otherwise the body is unchanged), and its `stop_ack` carries `blocked_apps` (the names it enforces, sorted, at most 50) whenever the applied policy blocks apps. See `docs/shield-sync-protocol.md`. What each part refuses: the Mac proxy covers `claude`, `chatgpt`, `github_copilot`, `mistral`, `deepseek`, `groq`, `openrouter`, `together`, `gemini_api` and `azure_openai` and also refuses WebSockets; the browser extension covers `claude`, `chatgpt`, `gemini` and `copilot` (message box, send button, files, and in the page every fetch, XHR and `sendBeacon` write except a few exact sign-in routes, plus WebSockets in the page and its same-origin frames). Browser-side enforcement is best effort: page scripts that hold a clean browser function from before the extension ran, other extension contexts, cross-origin frames and a browser profile without the extension are outside it, so the Mac proxy is the stronger control; the in-process guard refuses in any mode when the caller names the app. `stop_ack.blocked_apps` lists only apps the Mac proxy can refuse, so a blocked `gemini` or `copilot` reads Not acknowledged in Coriqo. Not covered: the browser extension linked to Coriqo on its own receives no policy document, so it enforces nothing and reports no capability.
- Policy acknowledgement (Coriqo ESP-5). Shield on the Mac and the browser extension now tell Coriqo which signed policy version they applied, once per version: a `stop_ack` item (`policy_version`, `applied_at`) in the sync batch, never message text. The Mac sends it only after the signed policy passed every check and was written (a fetched but refused version sends nothing), as its own batch at the assigned sharing level (so never at `seal`, and never without a monitoring seat), with the same backoff and a frozen `batch_id` as activity batches. The last acknowledged version is saved, so a restart does not repeat it. The extension sends it for the version Coriqo's policy answer names, in its own upload like the spotted sites. `apps: {name: false}` still means "not checked". The `sync` block of the status carries `stop_ack` (acknowledged version, Coriqo's word, pending version). `blocked_apps` is not supported yet.
- Firm sensitive terms on the computer (Coriqo spec P-1). A signed managed policy that locks `firm_rules` now carries the firm's own restricted names, deal code names, account formats and internal projects, and the extension and `shield_guard` (`check`, `check_raw`) apply them. A message is split into words and numbers (NFKC, case folded), each is hashed with the policy's key (HMAC-SHA256) and a rule matches when its hashes appear in a row, so a confidential word never reaches the computer. A plain term list and a regular expression are matched too. Each rule has its own action: `flag` (record only), `warn`, `redact` (`[FIRM_1]`) or `block`. A record holds `firm:<rule id>`, never the matched text; the warn and stop cards show the rule's name and reason. A pattern that runs past `regex_timeout_ms` for a message is skipped from then on and recorded as `firm:timeout:<rule id>` (the check runs between matches, so one very slow single match still finishes). A local policy file cannot set `firm_rules`; it applies only when a signed policy names it in `locked`. No new browser permission. New file `shield_firm_rules.py`; fixed test vector in `tests/fixtures/shield_firm_rules_cases.json`.
- AI apps on the firm's tool register (Coriqo spec P-4b). A signed managed policy that locks `register_apps` now carries `{"<app name>": {"action": "warn" | "block", "reason", "decided_by"}}` (at most 500 entries, reason up to 200 characters, decider's display name up to 100). A page of a listed app (matched on the app id, its label or the host, ignoring case and punctuation; a host also matches by its parent domains, with or without `www`, and by its registrable domain's name, so "Perplexity" matches `chat.perplexity.ai`, but never by a substring or a lone subdomain label) shows a card with the reason and who decided it; `block` also stops every send there. The capture proxy and `shield_guard` (`check`, `check_raw`) apply it to API traffic: a block stops the request, a `warn` blocks on a server unless the caller asks for `on_warn="redact"`. An unknown action reads as `warn`; unknown fields are ignored. `apps` keeps its meaning (false still means skip). A record holds only `flag:register_app` and the verdict, never page text. A local policy file cannot set `register_apps`. New files `shield_register_apps.py` and `shield-register.js`.
- What is kept per AI app (Coriqo spec P-6). A signed managed policy that locks `scope_records` now carries `{"<app name>": {"keep_text": true | false, "retention_days": 7 | 30 | 90 | 365, "set_by": "<=100 chars"}}` (at most 500 entries; unknown fields are ignored). For a listed app (matched on the app id, its label or the host, by the same rule as `register_apps`, so a short name never matches an unrelated host) the entry replaces the policy-wide `keep_text` and `retention_days`: the capture proxy keeps a redacted preview only when the scope says so, the ledger deletes that app's rows after the scope's days, and the Shield feed shows a preview only where text may be kept. Every ledger row stores `records` (the `keep_text` and `retention_days` it was made under and, for a listed app, `scope` and `set_by`, which the screen can word as "set by the records decision on <name>"). `shield_guard` decisions carry the same `records`. The extension keeps its activity-log entries about a listed app for the scope's days and stores the same values on each entry; it never stores page text. An entry a device cannot read falls back to the policy-wide values. A local policy file cannot set or weaken the block. New file `shield_scope_records.py`.
- Live stop channel, an optional accelerator for the stop path. When Coriqo offers it (an admin turns it on), the gate holds one outbound HTTPS stream, signed with the device key like the mandate fetch, and fetches its mandate at once when Coriqo reports a suspend, resume or mandate change. The event is a hint: the decision still comes from the fetched snapshot, and the periodic fetch carries on unchanged, so a dropped, blocked or buffered stream only means a stop takes up to one refresh interval again. Reconnects use jittered backoff and `Last-Event-ID`; a stream that is silent for two heartbeat intervals is logged once as blocked. `BYOAI_CONTROL_TRANSPORT` is `auto` (default), `sse` or `poll`; `BYOAI_CONTROL_LEASE_S` sets this host's lease.
- Dead-man lease. Once the first heartbeat arrives, a host with no heartbeat and no successful fetch for the lease window is out of contact. `fail_closed` refuses (`lease_expired`, marked `uncontrolled`) and stays refused until a fresh snapshot confirms it may run; hearing the network again does not release it. `fail_open` keeps running, flags allowed calls and marks every verdict `uncontrolled` in the record. A host whose channel was never armed behaves as before.
- Request risk check, enforce: `POST /v1/messages/batches` and `POST /v1/complete` are scored instead of only following the posture. A batch is read entry by entry (system prompt and new turn) and one refused entry refuses the batch; a batch the check cannot read, or over 10,000 entries, is recorded as not evaluated. `/v1/completions` and `/v1/batches` still follow the posture. Observe and off are unchanged.
- Request risk check, OpenGuardrails evaluator (RS-3). `evaluator: openguardrails` sends each request to the runtime at the address in Settings and reads its findings as the risk score. Redacted mode masks emails, national ids, card numbers (also with spaces or dashes) and keys before anything leaves the host. A timeout, `429`, `5xx`, unreadable answer or an unjudged part is recorded as not evaluated and follows the agent's posture. The key is read from `CORIQO_SECRET_<NAME>`, never from Settings, and is sent only to an address listed in `CORIQO_SECRET_<NAME>_ENDPOINT`. One shared client, a cap of 16 calls in flight and a 30-second breaker after 5 failures. Response scoring and applying proposed redactions are not in this release.
- Request risk check, enforce (RS-5). A policy in `enforce` mode now refuses a request scored at or above the block threshold (or flags it when `action_above_block` is `review`), and a request that could not be scored follows the agent's posture (refused under `fail_closed`). A refusal is the provider's own error shape (Anthropic `permission_error`, OpenAI `request_blocked`), HTTP 403, one fixed sentence plus the trace id, with no score or category, and the request is not forwarded. The verdict records `mode: enforce` and `block_class_source: settings`. The `runtime` block carries `request_enforce: true`. Response scoring, `hold` and OpenGuardrails are not in this release.
- Request risk check, observe (RS-2). With proxy enforcement on, the proxy scores each model request against the policy Coriqo puts in the mandate snapshot (`request_risk_policy`) and records a verdict with `stage: "request"`: score, rule labels, evaluator, policy hash and lineage (document ids, a hash and length per `<context>` block, never text). In observe mode the request is always forwarded. Built-in rules only: prompt-injection phrases, personal and credential data, payment instructions. Lineage patterns a tenant adds must be bounded (one repeat at most, no alternation inside it, no backreference or lookaround), and a captured id that does not look like an id is sent as `unparsed:` plus a short hash. A request that could not be scored is recorded as `timeout`, `error` or `skipped` with a reason. Responses carry `x-coriqo-trace-id`; the `runtime` block carries `request_check: true`. See `docs/guides/mandate-enforcement.md`.
- Coriqo Shield monitoring seats: linking a computer is free; monitoring it (reporting to Coriqo, the managed policy) is licensed per computer. A computer linked without a seat is local-only: it keeps checking and redacting with its own settings and sends nothing.
  - Extension: the enrol answer's `monitoring`, `seats_used`, `seats_licensed`, `upgrade_url` and `can_upgrade` are read (`CoriqoLink.requestEnrolGrant`); the 402/409 `device_limit_reached` answer of older servers is still understood. A link without a seat is a success, not an error: "Connected to <workspace>. This computer is protected here; your organization hasn't turned on monitoring for it yet, so nothing is reported to Coriqo." The popup shows a neutral line, "Protected on this computer only. Not monitored by <workspace>.", with "Ask your Coriqo admin to turn on monitoring", or a *Turn on monitoring* link only when Coriqo says the person can buy. Opening the popup while not monitored asks Coriqo again (at most once a minute).
  - Extension (browser on its own): a policy answer `monitoring: "off"` or an events 402 `monitoring_not_licensed` pauses sharing (`BrowserSync.classify` → `not_licensed`, not a stop: it is not in `STOPS`). While paused only the policy is asked, every 6 hours. When it answers again, sharing starts from that moment: the `sent` baseline is reset, receipts made meanwhile fold into one gap, account rows read meanwhile are dropped, and the popup says "Monitoring is now on" for three days. The latest answer is kept in `coriqo_monitoring`.
  - Shield app: `poll_policy` and the activity sync pause the same way (`Publisher.unmonitored()`): no events, gaps or checkpoints are sent and the queue is dropped; the local seal chain keeps sealing and a managed policy already applied stays applied. Monitoring on again starts sharing from that moment. `GET /api/policy` exposes `managed.monitoring` (`on`, `off` or null), and the Shield status and console carry it too.
  - Self-hosted Shield server: `POST /v1/shield/policy` answers `monitoring: "on"` (it has no seat licensing).
- Extension: moving a browser linked on its own to another workspace. Linked to A and connecting to B (or signed in to an account without A), the sign-in page asks "Move this computer from <A> to <B>?" (`link-job.js` code `move`; nothing is sent until Move). On Move, A gives up its place first (`POST /v1/enroll/self/release/nonce`, then `/v1/enroll/self/release` with B's sign-in, signed by this browser's key over `coriqo-shield-release-v1\n<nonce>\n<A>\n<key hex>`), then B links as usual. The released key is revoked in A, so the worker forgets it and B (and any later move back) gets a fresh key. If someone else linked the computer in A (409 `held_by_someone_else`), it says A's admin must remove it there and links nothing. A 503 is retried once; 404 (not linked in A) links in B directly. A computer with the Shield app is not moved from the extension yet.

### Changed
- Shield's anchoring to the public Rekor log identifies itself with a `User-Agent`, waits as long as the log's `Retry-After` asks, and spreads its retries, so an outage does not end with every computer asking at once.
- Extension sign-in page: the note under *Connect this computer* now says connecting is free and that the organisation decides which computers it monitors, instead of "Your plan may charge for each extra computer".

### Fixed
- Browser extension: an asynchronous XMLHttpRequest, fetch or sendBeacon body that is only text (a text-only form, a String object) sent to a known upload endpoint that is not a chat path is now checked like any upload (page rules, register, firm rules, the bar) instead of going out unread; an XHR body that cannot be read is not sent outside observe mode. `XMLHttpRequest.open` coerces its arguments once, so an address object whose `toString` changes between calls can no longer hide a chat path, and a send with no record of its `open()` is refused while Shield governs the app. Observe mode only logs.
- Browser extension: the address of a send is read more carefully, the way the browser resolves it, and an XMLHttpRequest is matched against the address it resolved to when it was opened.
- Two copies of Shield started at the same moment (by an installer, or at sign-in) can no longer both seal waiting rows, which made an untouched record look changed. The second one waits a few seconds and then says Shield is already running.
- Windows: a silent upgrade (Intune, GPO) works while someone is signed in. The `setup.exe` used to stop with its files in use; the `.msi` ended the person's Shield and left their proxy pointing at it, so they could lose internet until they signed in again. Both now start Shield again in each signed-in session.
- Browser extension: a synchronous XMLHttpRequest upload in a governed app is refused outside observe mode (network error, nothing sent, each file recorded as blocked), instead of a partial check of its text fields that failed open without the engine, skipped long fields and ignored string, URLSearchParams and byte bodies. Observe mode still lets it through and logs it. A page that makes a synchronous upload to a chat path will get a network error.
- Request risk check, enforce: with the built-in rules, a request larger than the check reads (a text part over 64 KB, or over 256 KB in all) is recorded as not evaluated and follows the posture instead of being scored as clean. A POST whose path has an empty or dot segment is refused with a 400 in enforce.
- Request risk check, enforce: a check that breaks, and a body the check cannot read, are no longer a way past it. If the check raised an error after a policy applied, the request used to go through unscored and unrecorded. It is now recorded as not evaluated (`status: error`, with a reason) and follows the agent's posture: refused under `fail_closed`, forwarded and flagged under `fail_open`. An OpenAI `chat/completions` or `responses` body that is not JSON, or not an object, is handled the same way instead of being skipped.
- Request risk check, enforce: a request that resolves to no agent is no longer waved through. With no agent header, an unregistered one, or proxy enforcement off, while a registered agent is in `enforce`, the request is recorded as not evaluated (the reason says which) and follows the strictest posture among the enforcing agents: refused under `fail_closed`, forwarded and flagged under `fail_open`. With no agent in `enforce`, nothing changes.
- Request risk check, enforce: routes the Shield guard did not reach are covered. OpenAI `chat/completions` and `responses` are scored when the Shield guard is off, and case and trailing-slash variants of `/v1/messages` take the scored route. `POST /v1/complete`, `/v1/completions`, `/v1/batches` and `/v1/messages/batches` carry requests the check cannot read: they are recorded as not evaluated and follow the posture. Other POSTs that call no model (files, count_tokens) pass as before. With the mode off or observe, every route behaves exactly as before.
- Request risk check: every new turn is scored, not only the last message. The check reads all user and tool messages after the last assistant message (several tool results, or two user messages in a row), so a payload in an earlier message of the turn is no longer missed. OpenAI histories keep their turn boundaries. Earlier turns are still not re-read.
- Request risk check: the verdict on the local ledger says the mode the check ran in (`enforcement: enforce` for a request refused under enforce). It always said `observe`. Nothing Coriqo receives changes: the batch already carried `evaluation.mode`.
- Extension: a link that is "Awaiting approval" for the Coriqo address now waits in the service worker instead of the sign-in page. It checks every half minute for up to a day and connects as soon as the address is allowed, with a "You're all set" notification, even after the page is closed. Before, closing the page stopped the wait, although the popup still said "You'll be connected as soon as they do". Only the address, workspace and share choice are kept (`coriqo_link_wait`), never the pairing secret.
- Extension sign-in: a browser with no Shield app (and none ever paired) now connects itself to Coriqo right after sign-in, as a computer with Shield already did, instead of waiting for Connect. Once connected after a sign-in, the sign-in tab closes itself after a few seconds ("Keep it open" stops it).
- Extension: linking this computer to Coriqo now runs in the service worker (`link-job.js`, message `agent.linkComputer`), so closing the sign-in page mid-link no longer stops it. Its progress is kept in `coriqo_link_job`; the popup, dashboard and welcome page show "Connecting…" while it runs and the connected state when it ends. The welcome page's Coriqo button now follows the sign-in instead of always saying "Sign in and connect this computer".

### Added
- Extension: when a sign-in ended (Coriqo refused a renewal), the sign-in page now signs the person straight back in without a window while Coriqo has an active session (`launchWebAuthFlow` non-interactive; Coriqo allows its own extension's link request without a click). With no Coriqo session it resets quietly to a plain Sign in instead of an error. The popup and dashboard now say "Signed out of Coriqo. Sign in to pick up where you left off."
- Extension: after someone joins Coriqo from the extension and their computer connects, Coriqo's join page asks the extension to close its tab (`coriqo.join.close`). The extension shows a "You're all set" system notification (a click opens the dashboard) and closes that one tab. Only the tab that finished that join can ask, from the same Coriqo address, naming the same join and workspace, and only once this computer is linked there (`CoriqoLink.acceptJoinClose`). Adds the `notifications` permission. The sign-in made during the join keeps renewing itself, so the person stays signed in.
- Shield standalone installers for device management, no Python on the computer: `scripts/build_shield_standalone.py` freezes `byoai-shield` with PyInstaller and builds an unsigned `CoriqoShield-<version>-macos-<arm64|x64>.pkg` (pkgbuild) or `CoriqoShield-<version>-windows-x64-setup.exe` (Inno Setup, `/VERYSILENT`). They install for every user: the program, Shield at login (`/Library/LaunchAgents`, `HKLM\...\Run`), `byoai-shield enrol` at login from the managed preference or `HKLM\SOFTWARE\Policies\Coriqo\Shield`, and the browser helper for Chrome, Edge and Chromium. New workflow `shield-standalone.yml` builds them on macOS arm64, macOS x64 and Windows x64 and runs the built program as a native messaging host with an empty environment (`--smoke`). Steps for Jamf and Intune: CONFIGURATION.md, "Deploying Shield with an MDM". Code signing and notarization are not done yet.
- `byoai-shield install-native-host --system [--uninstall]`: registers the browser helper for every user (machine-wide manifests on macOS and Linux, `HKLM` on Windows), pointing at the standalone program. Lists only the official extension ID.
- The standalone `byoai-shield` acts as the native messaging host when Chrome starts it with an extension origin, and its login item runs the program itself instead of `python -m`. The ticket file lock works on Windows.

### Fixed
- Shield macOS installer: reinstalling over a running Shield no longer fails with "launchctl could not load the login item: Bootstrap failed: 5: Input/output error". `--install-login-item` retries the load for up to 10 seconds while the old Shield stops.

### Added
- Shield's Coriqo page (`/coriqo/connect`, the menu bar app's *Connect to Coriqo* / *Coriqo connection*): change the Coriqo address there (kept in `~/.byoai/shield/coriqo.json`; `BYOAI_CORIQO_URL` still wins and locks it), and *Disconnect from Coriqo* once connected (`POST /api/coriqo/disconnect`; the enrolment file is renamed, the record kept). Neither is offered when IT manages the connection (managed policy, MDM enrolment, or `BYOAI_CORIQO_LINK_WORKSPACES`).

### Fixed
- Extension: when Shield refuses a link request because too many are already waiting (429, `refused`, "too many pending requests"), the sign-in page now says "Too many connection requests are waiting on this computer. Ask its administrator to clear them, then try again." instead of the raw error. Shield's answer, the Coriqo address and how to clear the waiting requests are under For IT. Nothing is connected and *Connect* stays available.
- Extension tests: every puppeteer `waitForFunction` in the sign-in, link and pairing tests polls every 100 ms instead of on `requestAnimationFrame`, which headed Chrome stops while the screen is locked or the window is covered. The pairing test checks the current popup title ("Shield is on") and that the real Shield's key stays pinned after an impostor takes the port.

### Security
- What the Claude Code hook sends Shield, and the answer, is encrypted and authenticated with a key only that user can read. On a computer several people use, someone else's program on Shield's port can't read a prompt, answer for Shield or send it a false record.
- A connected computer can be enrolled again only at the Coriqo address it already reports to. Moving it needs a Disconnect first, which stays refused when an organisation manages it. With `RequireAccount` and a `ServerUrl`, only that address is accepted, over `BYOAI_CORIQO_URL` too.
- Windows: enrolment and discovery keys are read from the registry only. **A file under `%ProgramData%\Coriqo\Shield` is no longer read**; move its values to `HKLM\SOFTWARE\Policies\Coriqo\Shield`. The `.msi` takes `ENROL_TOKEN` and `SERVER_URL` only from an elevated first install, and Shield holds its port exclusively.
- Shield's pages can't be framed by another page, and request bodies have a size limit.
- The capture proxy checks a request by where it really goes, and refuses a body nested too deep to read unless the policy only records.
- Extension: where an administrator manages it, capture can't be turned off in its settings, as it can't be paused. A read with no method given is no longer taken for a send to a blocked app.
- Extension: the Coriqo sign-in (refresh token) can no longer be read from a script the extension runs inside an AI site. The service worker sets `chrome.storage.local` to `TRUSTED_CONTEXTS` on every start, as do the sign-in, popup and activity pages before they write it. The content scripts (`content-relay.js`, `shield-account-reader.js`, `discover-relay.js`) no longer touch `chrome.storage.local`: they ask the worker (`cs.storage.get` / `cs.storage.set`, `storage-gate.js`), which answers each with its own allowlist of keys, gives only "connected or not" for the link record, never hands out `coriqo_session` or any token, secret or key, and accepts writes only of the dismissed-notice keys. Changes to the allowed keys reach open tabs as `cs.storage.changed` messages. After a successful link the access token is dropped; only the refresh token and the email and workspace summary stay, and connecting again renews for a token on demand.

### Added
- Extension: stays signed in to Coriqo. The sign-in now keeps Coriqo's rotating refresh token (with the Coriqo address and client id it came from) and renews the access token shortly before it runs out: on any page that reads the session, and from the background worker on a `chrome.alarms` alarm (`coriqo-session-renew`), so nothing needs to be open. One renewal at a time across the popup, the sign-in page, the dashboard and the worker (`navigator.locks`), because a rotated refresh token used twice is refused and ends the grant. A refusal (`invalid_grant`) deletes the session and the popup and sign-in page say "Your Coriqo sign-in ended. Sign in again."; a network error keeps the session and retries. The token is no longer dropped after *Connect this computer*. Opening the sign-in page while signed in goes straight to "Signed in as …", or to the connected state. No new permission (`alarms` was already in the manifest).
- Extension: after signing in with a paired Shield app present, this computer is connected straight away. It asks only when there is a choice: several workspaces and Coriqo named none (the list opens and the pick connects), or the plan's device limit (the limit and *Connect* stay on screen).
- Shield: a Coriqo address the extension may not link to yet is no longer a dead end. Shield records a pending request (one per address, at most 5, each for 24 hours; `~/.byoai/shield/keys/coriqo_link_pending.json`) and answers `202 {"state":"pending"}`; the extension says "Waiting for this computer's administrator to allow <host>. You'll be connected when they do." and connects by itself once allowed. A person at this computer allows or denies it from a macOS dialog, the new *Pending requests* section in Shield's console (a per-boot secret only the console page carries, plus an HttpOnly SameSite=Strict cookie and an Origin check), or `byoai-shield link-host [allow|deny <host>]`. Allowed addresses go to `coriqo_link_hosts.json`, honoured next to `BYOAI_CORIQO_LINK_HOSTS`. Every request and decision is logged to `coriqo_link_hosts.log`. Console Allow also needs the person to confirm the macOS dialog naming the address (Origin must equal `http://<Host>` on 127.0.0.1 or localhost); with no dialog available it is refused and points to `byoai-shield link-host allow`. A full list (5 waiting) or more than 10 new addresses an hour refuses the new request (`429`, `too many pending requests`) and keeps the waiting ones. Dialogs queue one at a time, oldest first, and a request is marked shown only once its dialog was on screen. The log is owner-only (0600) and rotates at 256 KB, keeping one old file. When IT sets `BYOAI_CORIQO_LINK_HOSTS` or `BYOAI_CORIQO_LINK_HOSTS_LOCKED=1`, local Allow is off and the extension names the setting.
- Shield connects to Coriqo by signing in, without the extension: `GET /coriqo/connect` shows a *Sign in to Coriqo* button (it starts with a JSON `POST /api/coriqo/connect` from Shield's own page only) and runs Coriqo's OAuth sign-in (PKCE, `devices:link`, loopback redirect `/coriqo/callback`), offers a workspace choice, then proves the device key and enrols. The menu bar app's *Connect to Coriqo* opens it. New setting `BYOAI_CORIQO_URL` (default `https://app.coriqo.io`). Needs Coriqo to list the loopback redirect on the Shield client.
- Shield macOS installer (beta): `scripts/build_shield_pkg.py` builds an unsigned `dist/CoriqoShield-<version>-beta.pkg` with the menu bar app and the wheel; its postinstall sets Shield up for the signed-in user (private environment in `~/.byoai/shield/app`, start at login, browser helper) and opens the app. `packaging/macos/uninstall.sh` removes it and keeps the record.
- Mac menu bar app: the Shield window no longer gets stuck on "Shield isn't running" when it opens before Shield answers (at login, or right after installing). It shows "Starting Shield…" and retries every 2 seconds until Shield answers.

### Fixed
- Extension: a computer whose Shield is already enrolled with Coriqo is shown as connected, even when the extension's storage is empty (reloaded or reinstalled). The sign-in page, popup and dashboard ask Shield (`POST /api/coriqo/link-host` now also returns `enrolled: {workspace, device_id}` or `null`, nothing secret, paired extension only), rebuild the link record and show "This computer is connected to <workspace>" with *Open dashboard*. Linking after sign-in checks Shield first, so it asks Coriqo for nothing and sends no second link request; Shield's "already connected" answer to a link (`409`, now with `state: "enrolled"`) shows the connected card instead of an error under the form.
- Extension: the Connect page shows one card per state: a green *Connected* pill with the workspace and *Open dashboard* as the main button, an amber *Awaiting approval* pill while an address waits, and errors as one tinted line.
- Extension tests: the real-browser link test registers the `com.coriqo.shield` native host for its own profile (pairing needs its ticket since 0.12.0) and expects the new dashboard address; it had been failing on `main`.
- Extension: *Open dashboard* on the Connect screen opens this computer's own page in Coriqo (`/login?tenant=<slug>&next=/agents/devices/<device_id>`, the id from the link), or the person's device list in that workspace (`next=/my-devices`) before it is connected, instead of Coriqo's home page for whichever workspace the browser used last. The link follows the workspace picked in the list, and the link record now keeps `device_id`.

### Security
- Shield pairs the official browser extension on its own only when it presents a one-time ticket from a new native messaging host, `com.coriqo.shield` (`byoai.integrations.shield_native`), which Chrome lets only the listed extension IDs reach. An extension's Origin header alone no longer pairs. `/api/coriqo/link` and `/api/coriqo/proof` now also require the pairing secret (`X-Shield-Pair`). Shield registers the host for this user's Chromium browsers when it starts; `byoai-shield install-native-host [--uninstall]` does it by hand. The extension (0.12.0) adds the `nativeMessaging` permission. Extensions already paired keep their secret. An `approve-browser` approval now allows one pairing within 15 minutes; older approvals are not honoured. Without the helper (a browser it does not register, or Windows for now) the official extension cannot pair; it is never offered to `approve-browser`, and Coriqo linking waits for the pairing.

### Added
- Shield desktop proxy covers Azure OpenAI (`azure_openai`, off by default): the
  `*.openai.azure.com`, `*.cognitiveservices.azure.com` and `*.services.ai.azure.com`
  suffixes, deployments and `/openai/v1/` chat paths, OpenAI chat parsing. A new
  signature, `model.azure-openai.chat`, reports provider `azure_openai`; the model
  comes only from the body's `model` field, never from the deployment name in the path.
- Shield base app catalog grows from 15 to 1,150 entries, built by
  `scripts/import_shield_catalog.py`. A sidecar,
  `shield_catalog_apps_meta.json`, records each entry's category, AI-native or
  AI-enabled, and trust tier (`listed` or `candidate`; none is auto-trusted).
  Shared infrastructure and generic platform hosts are rejected. See
  `docs/shield-signatures.md`, "Base app catalog".

### Changed
- Extension: the *Connect Shield to Coriqo* screen is shorter. After sign-in it shows the signed-in line with an *Open dashboard* link (the Coriqo address in use), one *Connect this computer* button and a folded *What Coriqo will see*; the browser-only note appears only when no Shield app is found. A successful link replaces the form with "This computer is connected to <workspace>". A `BYOAI_CORIQO_LINK_HOSTS` refusal now says the computer's administrator has not allowed that Coriqo address, with the exact setting under *For IT*; Shield's own message (`POST /api/coriqo/link`, `/enrol`, `/proof`) is reworded to match.

### Fixed
- Shield Wave 0/1 review: path matching is linear and capped at 4 `*`; entry expiry
  and timestamps are enforced at match time and validated strictly (400-day cap);
  list-derived catalog entries state their real origin and licence; a new
  `load_app_catalog()` binds tier to the catalog by hash; the duplicate model
  entries moved out of the app catalog; Hugging Face is `ai-enabled`; the
  adapter drops malformed rows and reports blocked, tool-result and governed
  outcomes correctly; ports, `..` and traversal model names no longer match.
- The device-signed single-trace call (`record_signed_trace`) now takes an
  optional `payload_mode` and sends `X-Coriqo-Payload-Mode` like
  `record_trace` and `record_traces`. It sent no header before, so Coriqo could
  not tell a `redacted` or `hash-only` trace from a `full` one. Against a
  Coriqo that does not read the header yet it is ignored.
- One older ledger row no longer blanks the Shield window. Rows from older
  versions (tool calls with `input_preview`, old-format prompts) carried the
  flag tiers `secret` and `flag`, which the window's API contract does not
  name, so the whole feed failed to parse and the window said "Can't reach
  Shield". The server now serves every flag tier as `agent`, `high`, `pii` or
  `conduct` (a credential is `high`), a credential in such a row counts as high
  risk and matches the "Blocked or high risk" filter, and a running tool call
  with no seal yet no longer fails the schema. The window also reads rows one
  by one: a row it cannot read stays in the list as "An entry from an older
  Shield version that this window cannot show", never as clean. Stored rows,
  seals and receipts are unchanged.
- With a mandate loaded from a file, suspend acknowledgements and tool-approval
  requests no longer fail silently. The file mandate's id (`sha256:...`, longer
  than Coriqo's 36-character limit) is now sent as `null`, which Coriqo records
  as an unversioned mandate, the same as verdict batches. The local ledger keeps
  the full hash. Needs a Coriqo release that accepts a null `mandate_version_id`
  on these two routes.

### Added
- The Shield window's Timeline has paging. It shows "Showing 26 to 50 of 312
  events" with Previous, Next, a page count and a rows-per-page choice (25, 50
  or 100); the page, size and the two filters are in the address
  (`?tab=timeline&page=3&size=50&when=7&need=warn`), so a reload or Back returns
  to the same page. The filters now count every event Shield holds, not only the
  newest 200. A page holds still while new events arrive and offers "N new
  events". Each empty state says why, with a Clear filters button. The Trust
  tab's activity list uses the same pager wording.
- `GET /api/feed` takes `need`, `since`, `anchor` and `focus`, and reports
  `matched`, `newer`, `capacity`, `newest_id` and `focus_item`. With no
  parameters it returns what it did before. A malformed `limit` or `offset` now
  falls back to its default (the reply echoes the value used) instead of failing.
  Shield keeps its latest 400 events in memory; the Timeline says so when the
  list is full and older ones are only in the ledger file.
- The Shield window's Ledger and Trust tabs page on the server like the
  Timeline. The Ledger used to list the sealed rows of only the newest 200
  events, with no pager and no honest total; it now shows "Showing 26 to 50 of
  299 sealed records" with Previous, Next, a page count and a rows-per-page
  choice, filters by date and result, and keeps its page, size and filters in
  the address (`?tab=ledger&page=2&size=50&when=7&need=warn`). Trust pages its
  activity list the same way (`?page=2&size=50&need=warn&when=7&q=card`, text
  search included) and its figures (checked, flagged, high risk, tool calls, in
  browser) are exact counts over everything Shield holds today, not the page on
  screen. Both tabs offer "N new records since you opened this page", say why a
  list is empty (nothing sealed yet, or filters hide everything) and tell an
  unreachable Shield from an error answer. Shield still lists its latest 400
  events; both tabs say so when the list is full. The ledger file and the seal
  chain are unchanged.
- `GET /api/feed` also takes `sealed=1` (only rows with a seal), `q` (text
  search over a row's words, app and rule names) and `summary_since` (a date, or
  empty for all time), which adds `summary` with exact `checked`, `flagged`,
  `high_risk`, `mcp` and `browser` counts since that date. All three apply
  before paging, so `matched` and `has_more` describe the filtered list. `newer`
  now counts only the arrivals that match the filters. With no parameters the
  reply is what it was.
- An enrolled device can publish a run to Coriqo with its own signature, with no
  service-account API key in the environment. `CoriqoAgentsClient.for_device()`
  and `make_publish_client()` build the client; `publish_session` then uses
  Coriqo's device-signed run routes, and `coriqo-mcp --shield-dir` does the same
  at close when no API key is set. With the API key variables set, behaviour is
  unchanged. Coriqo must have "Hosts may publish runs with their own device
  signature" switched on (Settings > Agent evaluations > Record completeness, off
  by default); a refusal is logged once with that location. The device picks the
  run id, so a retried open or close is safe.

### Changed
- Shield's screens now follow one design standard, and the extension is 0.10.9
  because its popup and welcome page changed. One tokens file
  (`web/src/styles/tokens.css`) holds every colour, size, radius, shadow and
  icon size for the Shield window, the Shield server console and, through a
  generated copy (`shield-tokens.css`, written by
  `scripts/gen_extension_tokens.py`), the popup and welcome page. Filled
  buttons use the seal's navy instead of the azure; the reticle seal and the
  sans wordmark replace the old square and the old shield-and-tick drawing;
  labels are sentence case in the system face; controls are 44 px below 960 px
  and show one focus ring; dark mode follows the system setting on every
  surface. The toolbar icons are now the seal on the navy tile, drawn from the
  same seal definition by `scripts/gen_extension_icons.py` (needs Pillow; run
  it with `--check` to see whether they are current). Hashes and ids no longer sit inside sentences (a short form with a
  copy button instead), "No exception", "Flagged" and "Blocked" replace "Clean",
  "Caught" and "Stopped", and the server policy form shows the setting names
  the Shield window uses. The popup's privacy line now says your words are
  checked in the page and, by default, not stored or sent (a redacted preview stays on the computer only if Shield's keep-text setting is on), matching the welcome page, and
  Settings says that Gemini and Copilot messages are checked in the message box
  (best effort) instead of "unchanged". No behaviour, API field or stored value
  changed. `web/src/styles/shieldStandards.test.ts` fails on a colour literal,
  a font size off the scale, uppercase labels, an icon off the 12/16/20/24/32/48
  scale, a control under the target size, an azure button fill, a second brand
  mark, a title in title case, and any token pair under WCAG AA in light or dark;
  `web/tests/ui/liveStandards.mjs` drives every screen at 1440, 768 and 390 px
  in both themes.
- Browser extension 0.10.8 (Chrome Web Store readiness): the store summary
  (`manifest.json` description) is now 111 characters, under the store's 132
  limit, and says only what the code does. The popup no longer offers "Sign in
  to Coriqo": the privacy notice says there is no account, and the sign-in page
  needs a Coriqo service that is not available yet (`login.html` and `login.js`
  stay in the package, unlinked). PRIVACY.md, the welcome page, the popup and
  the README now say the same thing about replacement: personal details are
  replaced in the message box on Claude, ChatGPT, Gemini and Copilot, and also
  in the network request on Claude and ChatGPT; Gemini and Copilot are best
  effort and not yet confirmed on every page. Release links in this file point
  at `coriqo/byoai-runtime`.

### Fixed
- Browser extension 0.10.8: PRIVACY.md is no longer listed in
  `web_accessible_resources`. Only the extension's own pages open it, and
  listing it let the chat sites detect that the extension is installed.
- Browser extension 0.10.7: Microsoft Copilot messages are checked even when the
  page's message box is not the old `textarea#userInput`. The input gate now
  falls back to a visible textarea, contenteditable or `role=textbox` field
  (shadow roots included) on Enter, the send button and a form submit, and
  recognises send buttons by `data-testid` containing `submit`, `type=submit`,
  or a label of "send", "submit" or "ask". Search boxes, rename and other
  dialogs are never edited. If the gate cannot tell which field is the message
  box it leaves it alone and records why (`data-shield-gate`); the popup shows
  that reason as one line with where to fix it, and a new "Copy page check"
  button copies the page's control shapes (tag, role, label, `data-testid`; no
  message text, no field values) for us to fix selectors without live access.
  Not yet confirmed on a signed-in Copilot page; covered by jsdom tests of the
  three known box shapes.

### Added
- Browser extension 0.10.6: an administrator can switch on a known AI chat site
  through Shield policy (`extra_sites`, default none) without a new extension
  release. Curated list (`optional_sites.json`, one source for the manifest's
  `optional_host_permissions`): `chat.mistral.ai` and `chat.deepseek.com`, each
  confirmed on the vendor's own site. New `scripting` permission, used only to
  register the extension's own two content scripts on a listed site. Each site
  needs the user's permission, asked from a button in the popup that names it;
  nothing runs there before. No `https://*/*` or all-sites pattern. Policy
  validation refuses wildcards, paths, ports, hosts outside the list, bad names
  and selectors; removing a site needs `acknowledge: less_private`; managed
  policy can lock the key. Because the manifest gains a permission, Chrome may
  ask again on update. Not yet confirmed in a browser.

### Fixed
- `coriqo-mcp --mandate FILE`: verdict batches are no longer refused with a 422
  (`string_too_long`) that dropped the whole batch. A file mandate's id is
  `sha256:<64 hex>`, longer than the 36 characters Coriqo accepts for
  `mandate_version_id`, so it is now sent as `null` (Coriqo counts it as
  unversioned). The local ledger still records the full hash. A Coriqo-issued
  mandate version id is sent unchanged.
- A verdict batch Coriqo refuses with any permanent 4xx (not only 422) is parked
  as `rejected` and logged once at WARNING with the status, the field name and
  the number of verdicts, never their values. Retryable statuses (401, 403, 408,
  409, 423, 425, 429) are still resent.
- Browser extension 0.10.5: Copilot is now covered on copilot.com.
  copilot.microsoft.com redirects there, and the manifest listed only the old
  host, so no extension script ran on the page the user ends up on. The host is
  added to the manifest (content scripts and the privacy notice resource),
  `sites.json`, the popup and Shield's host-to-app map. Because the manifest
  gains a host, Chrome asks for permission again on update. A new test fails
  when a host in `sites.json` is not matched by a manifest content script. The
  store description now says what is true: Gemini and Copilot get the input
  gate only, and personal details are replaced on Claude and ChatGPT. Not yet
  confirmed on copilot.com in a browser.
- Browser extension 0.10.5: Microsoft 365 Copilot Chat (work account) is now
  covered on copilot.cloud.microsoft and on m365.cloud.microsoft/chat only (not
  the rest of the Microsoft 365 app). Both are named in Microsoft Learn's
  "Manage Copilot Chat" page. Copilot's selectors in `sites.json` are
  unchanged and probably do not match this product, so the input gate uses its
  generic message box and send button there. Not yet confirmed in a browser.

### Added
- **`coriqo-mcp --shield-dir DIR` sends device receipts.** Off by default. Each
  gated `tools/call` gets a sealed Shield `tool.call` row carrying `payload_hash`
  (the digest of the call, equal to the step's `args_hash`) and
  `mandate_verdict` (`allowed`, `flagged`, `blocked`, `pending_approval`),
  signed with the recorder's device key. An allowed call also gets a `tool_use`
  ledger event holding the tool name and that digest, never the arguments, in
  every payload mode. Each MCP connection is its own run; at shutdown, when
  decisions are being sent to Coriqo and the API credentials are set, each run
  goes up through `publish_session(..., seal_chain=...)`. Denied and pending calls
  have a sealed row but no step.
- **Held calls send their arguments with the approval request, in payload mode
  `full` only.** Coriqo keeps the amount they state and a SHA-256 fingerprint;
  the approved call's ledger entry carries `approval_id` and `amount_usd`,
  never the arguments, so Coriqo can check the action stayed within the
  approved amount. `BYOAI_APPROVAL_SEND_ARGS=0` opts out under `full`.

- `coriqo-mcp` enforces tool pins. New `--server NAME` (the server's key in
  `tool_pins.servers`) and `--pin-hold-timeout SECONDS` (default 10). The
  runtime fetches the server's full tool list itself (every page, at most 100
  pages and 5000 tools) after the host's `initialize`, on each
  `notifications/tools/list_changed` and when a call names an unseen tool, using
  its own `byoai-pin-` request ids and, over HTTP, the host's `Mcp-Session-Id`.
  A `tools/call` is held while that runs. Each tool's definition and
  annotations are hashed (RFC 8785) and compared with the pins: a mismatch
  follows `on_drift`, an allowed tool with no pin follows `on_unpinned`, and a
  tool not seen and checked in time counts as unpinned. `flag` allows and flags;
  `refuse` denies and, under `enforce`, hides the tool from `tools/list`;
  `shadow` never blocks. Recorded verdicts gain optional `pin_status`,
  `definition_sha256` and `server` (absent for an agent with no pins). `tool_pins` and
  `tool_pin_policy` are now read from the snapshot; `class_actions` is carried
  but not interpreted. The runtime's own answers are never relayed to the host
  (HTTP and event streams too); over HTTP its first fetch waits until the
  upstream has accepted the host's `notifications/initialized`; paged fetches to
  one upstream are spaced at least 1 second apart across sessions; inventories
  are kept per session and credential fingerprint; a tool the host was shown
  differently from what the runtime fetched counts as drift; and the legacy
  two-endpoint SSE transport (a 202 to the runtime's request) stops fetching,
  so pinned tools are refused under `enforce` and flagged under `shadow`. A
  pinned tool that cannot be checked in time (not seen, failed or timed-out
  fetch, stale list) follows `on_drift`, not `on_unpinned`; a name listed twice
  differently to the host, on one page or across the pages of one list, counts as drift. Under `enforce`, `coriqo-mcp` refuses to start without
  `--server` when the mandate pins tools.
- The mandate file reader is now at format revision 1.4 (accepts `tool_pins`,
  asset scope and payment limits) and the golden tool-hash vectors are vendored
  with a checksum test.
- The mandate gate reads `required_fields` from the snapshot (fields the runtime
  must understand, like the JWT `crit` header). A field it cannot read is
  recorded as `unreadable_keys` and the gate refuses to evaluate: denied under `enforce` with `fail_closed`, allowed and flagged
  otherwise, with a reason telling you to upgrade byoai-runtime. Other unknown
  keys are ignored and logged once at INFO. Key names are sanitized.

### Fixed
- Running from a mandate file now passes every field the reader accepts to the
  gate. A file that set `max_transaction_usd_per_day`, `max_transaction_usd` or
  `asset_scope` (format v1.2 and v1.3) loaded cleanly and enforced none of them;
  they are now enforced. A file with `tool_pins` (v1.4) passes them to the gate
  as required, so they are never silently ignored. A test fails if the reader gains a field that is not
  mapped.

## [0.1.1] - 2026-12-13

### Fixed
- Shield now pairs on sight with the Chrome Web Store build of the extension (id `jmfkiapbjoeaacihimbafjpogjajgmdn`). The store assigns its own ID (the upload drops the manifest `key`), so Shield 0.1.0 knew only the development ID `jbbongpiablbbmfflcaafjbeejeododc`: the browser helper refused the store build a ticket and it waited for `byoai-shield approve-browser`. Both IDs are now official (`OFFICIAL_EXTENSION_IDS`), and the helper's `allowed_origins` lists both. The macOS MDM profile (`coriqo-shield-browser-extension.mobileconfig`) force-installed the development ID from the store, where it does not exist; it now names the store ID. Docs no longer say the store listing is unpublished.

## [0.1.0] - 2026-11-17

First release without a pre-release suffix: `pip install byoai-runtime` no longer
needs `--pre`. PyPI's latest was `0.1.0a4`; `0.1.0a5` to `0.1.0a7` were tagged but
never published, so this release includes everything listed under them and below.

The package is a beta (`Development Status :: 4 - Beta`). The README lists what is
a stable contract (the seal format and its verification, the ledger and checkpoint
ingest wire format, the `coriqo-verify` commands and exit codes, the versioned
mandate file format) and what is provisional. CI now also runs on pull requests.

### Added
- **Signed heartbeat as a chain entry (C2).** The running recorder writes a
  `heartbeat` event (`{last_seq, device_time, interval_s}`) every
  `BYOAI_RECORDER_HEARTBEAT_SECONDS` (default 900), a normal chain entry covered
  by the device-signed checkpoints, at most one per start. `0` writes one
  `interval_s: 0` heartbeat saying they are off. While the thread runs, both
  upload bodies carry `runtime: {version, capabilities: ["heartbeat_chain_v1"],
  heartbeat_interval_s}` (self-asserted; the released routes and the
  `rejected`/`seq_end` shape are unchanged). `coriqo-verify --max-heartbeat-silence
  SECONDS [--heartbeat-gap A-B] [--allow-no-heartbeats]`, the new `coriqo-verify
  bundle FILE.json`, and the matching `verify_ledger`/`verify_bundle` arguments
  fail on spacing, tail, declared-off windows and no heartbeats (off by default);
  clock inconsistencies are advisory notes unless `--strict-clock`. Windows are
  accepted by name (`A-B`, `tail:N`, `off:N`). Contract: `docs/seal-format.md` §4.4 and §11.6.
- **Fix: checkpoints stay verifiable under concurrent writers.** A checkpoint now
  takes its `seq_end` and the chain hash it signs together from the ledger under
  its lock, and a late `note()` cannot shrink the window. Before, two threads
  noting out of order could produce a checkpoint that failed verification.
- **Agent-signed token actions.** `AsyncCoriqoAgentsClient.request_token_action()`
  posts an agent's token action to Coriqo's
  `POST /api/v1/token-ops/actions/agent-signed`, signed with the device tuple
  scheme. Needs an approved `request_id`; retried on 429/502/503/504 within the
  client's `RetryPolicy` (a landed first attempt makes the retry a 409, never a
  second action).
- **Device receipts reach the Coriqo run.** `publish_session(seal_chain=...)`
  posts each step's sealed Shield row to `.../device-receipts` after the traces
  and before the close. A 422 is a `device_receipt_refused` finding in the
  receipt store, any other failure `device_receipt_unsent`; both show in
  `coriqo-verify --receipts`, and neither loses the run. A row holding a message
  preview stays on the device (`device_receipt_withheld`).
- **Shield tool rows can carry `payload_hash` and `mandate_verdict`** in their
  sealed payload, from the `tool.call` row, so Coriqo attaches a receipt to its
  step and compares verdicts. A row without them seals as before.
- **`coriqo-verify receipt <file> --pubkey <key>`** runs the seal, inclusion and
  signature checks on one device receipt. Exit 0 verified, 1 failed, 2 unreadable.
- **Asset class, venue and payment limits are enforced from the Coriqo
  mandate (DA-2).** A call that carries asset details is checked in order
  against the mandate's asset classes, its venues, `max_transaction_usd` and
  `max_transaction_usd_per_day` (rolling 24 hours, allowed calls only, in this
  process). A breach is denied with `asset_class_not_allowed`,
  `venue_not_allowed`, `transaction_limit_exceeded` or
  `daily_transaction_limit_exceeded`. Declare the details with
  `ProposedAction(asset={...})` or `@governed_tool(asset=...)`. A call with no
  asset details is not checked and behaves as before; so does a mandate with no
  asset scope or limits. `MandateSnapshot` gains `asset_classes`, `venues`,
  `max_transaction_usd` and `max_transaction_usd_per_day`, all optional on the
  wire.
- **The stop grace period is a mandate setting.** `stop_grace_s` (mandate
  format v1.1) comes from the agent's mandate in Coriqo or a v1.1 file, is read
  when the suspension lands, and sits between `--grace` and the older
  `x-stop_grace_s` extension. Unset, nothing changes.
- **Suspension reaches the workers the gate cannot see (TI-25).**
  `MandateGate(on_suspend=...)` (also `mandate_gate(...)` and
  `gate.add_suspend_hook()`) calls your hooks once when a snapshot moves the
  agent into `suspended`, so you can stop your own queue's consumers or
  workflow runs: Redis, NATS, Celery revoke, Temporal cancel. Examples are in
  `byoai.recorder.suspend`; none of those libraries is a dependency. Hooks may
  be sync or async; each one's return, failure or time-out is written to the
  ledger as a `worker_stop_ack` event (new `EventKind.WORKER_STOP_ACK`) with
  when it was called and when it answered. A gate with no hook behaves as
  before.
- `coriqo-mcp` stops the server it started when the agent is suspended:
  SIGTERM to its process group, then SIGKILL to anything left after the grace
  period (`--grace`, else the mandate file's `x-stop_grace_s` extension, else
  5 seconds), and records the exit as a `worker_stop_ack`. An agent already
  suspended at start-up never has its server started. Either way
  `coriqo-mcp` exits with status 3. New flags: `--on-suspend MODULE:FUNCTION`
  (repeatable) and `--on-suspend-timeout`. On the way out, `coriqo-mcp` now
  sends the ledger's unsent entries once more (`Recorder.close(final_ship=True)`),
  so the record of the stop reaches Coriqo in the same run instead of waiting
  for the next one.
- **`coriqo-mcp`: check an MCP server's tool calls against a mandate.**
  `coriqo-mcp --mandate coriqo.mandate.yaml -- <server command>` (stdio) or
  `--http --upstream <url>` (streamable HTTP and SSE). Each `tools/call` goes
  through `MandateGate` and the denial latch; the decision and a SHA-256 of
  the arguments go to the device-signed ledger; a refused call gets an MCP
  error result with the fixed sentence and never reaches the server; under
  `enforce`, `tools/list` shows only allowed tools. Default `mode: shadow`
  refuses nothing. New extra: `byoai-runtime[coriqo-mcp]`. A benchmark test
  measures the overhead; the README quotes the measured numbers.
- The runtime reads `coriqo.mandate.yaml` v1 directly
  (`byoai.recorder.mandate_file`), with the reference reader vendored
  byte-for-byte as `byoai/recorder/mandate_format.py` and a test that fails if
  the copy drifts.
- Mandate snapshots act on `prohibited_tools`, `on_violation`
  (`deny`, `deny_and_halt_run`, `alert_only`) and `environment`
  (`BYOAI_MANDATE_ENVIRONMENT`), and keep `output_inspection` for later. A
  snapshot without them decides exactly as before.
- `VerdictRecorder(checkpointer=...)` and `arguments_sha256` on verdict
  records (added only when a caller passes one).

### Fixed
- A tool on `approval_required_tools` ran at the proxy seam and through
  `@governed_tool` while it waited for approval: `RequireApproval` is neither
  an `Allow` nor a `Deny`, and both seams treated anything that was not a
  `Deny` as allowed. Both now refuse the call, report the request once, and do
  not latch it.

### Changed
- **Default behaviour of approval arguments.** In `redacted` (the default) and
  `hash-only` payload modes no arguments and no `amount_usd` leave the host, so
  an approval cannot sign off an above-limit action in Coriqo. Set
  `BYOAI_RECORDER_PAYLOAD_MODE=full` to enable that.
- **Behaviour change: in the default `redact` mode a detected secret now stops
  the send (`403`) instead of being replaced.** Shield's policy has a new
  `actions` map (`secret`, `pii`, `flag`, each `block`, `warn`, `redact` or
  `log`; defaults `block`, `redact`, `log`). The strictest action of a
  message's hits wins, `observe` logs everything, and lowering a tier needs
  `"acknowledge": "less_private"`. `credential_assign` always warns. Three
  rules, `executable_masquerade`, `tool_intent` and `password_said`, are
  log-only now. Placeholders are numbered per message (`[EMAIL_1]`) instead of
  `[redacted-email]`.

### Added
- Gemini and Copilot can be turned on in Shield (`input_only_apps` in
  `/api/policy`): the input gate checks what is sent and attached there, though
  their traffic still can't be read. Settings says so.
- **Extension 0.10.0: an input gate.** Wrapping the page's network calls can't
  reliably stop a send (claude.ai sent through a hidden iframe's own `fetch`,
  then retried with other body types), so the message and the files are now
  checked when the user hands them to the page: Enter (not Shift/Alt/Ctrl/Cmd,
  not during IME composition) or a click on send in the compose box, a form
  submit, a picked file, a drop and a paste. The listeners run in the
  extension's isolated world, in the capture phase from `document_start`, so
  they run before any page handler and the page can't patch or read them. They
  use the same rules, `actions` and `files` policy as the network wrapper
  (`block` stops the event and shows a notice; `warn` shows the bar, and
  *Send anyway* / *Upload anyway* re-dispatch once through a one-shot flag;
  `redact` rewrites the box so the app sees the placeholders; a file that is
  blocked or removed never reaches the app's uploader). The network wrapper
  stays as the backstop. Gemini and Copilot get the gate too: the first
  protection for them beyond a record. New files: `shield-core.js` (the rule
  engine both worlds load, moved out of `content.js`), `sites.json` (message
  box, send button and file input selectors per app; the gate falls back to
  generic ones) and the generated `shield-sites.js`. Browser rows for sends and
  files now carry `stage` (`input` or `network`), and the network wrapper adds
  the `gate_id` of a send the gate just decided so the two rows can be matched;
  the Shield server accepts both. Text and files are read in the isolated world
  for rule names, counts and hashes only.
- **Shield for your own chat app.** New `byoai.shield_guard` (`check(body, files=)`
  returns `allow`, `warn`, `redact` or `block` with rule labels, redacted body and
  per-file facts) over the existing rules. `byoai-cache` gains an opt-in guard,
  `BYOAI_SHIELD_GUARD=off|observe|enforce` (default `off`), on `/v1/messages`,
  `/v1/chat/completions` and `/v1/responses`: `403` `coriqo_shield_blocked` in the
  provider's error shape, redacted bodies forwarded, streaming untouched, and a
  `shield_guard` recorder row without text. Also `byoai.shield_guard.fastapi`
  middleware and a plain-JS Express example in `examples/shield_guard_express/`.
- **Shield file evidence.** A per-app `files` policy (`allow`, `warn`, `block`;
  default `allow`; lowering needs `acknowledge: less_private`) applies to every
  uploaded file. Text-like files up to 5 MB are also read by the existing rules.
  The desktop proxy hashes each multipart file part (or an upload-path body)
  and records `desktop.chat.attachment` with `sha256`, `name_hash`, `scanned`,
  `flags` and `rules_version`; these rows are now shown and sealed. `warn`
  blocks there. `rules_version` is written into `shield-rules.js` by the
  generator. New `byoai shield check-file <path>` prints hash match, rules
  reproduce and seal verifies. `sha256` never syncs. Shield gains a Files
  setting per app and shows type, size, hash and "Not scanned" on file rows.
  The browser extension (0.9.0) does the same in the page: it recognises
  uploads by shape (a `FormData` with a file, claude.ai `wiggle/upload-file`,
  ChatGPT's pre-signed PUT to `*.oaiusercontent.com`, which it now watches over
  `XMLHttpRequest` for uploads only), hashes and checks the file, and asks first
  on `warn` (*Remove file*, *Upload anyway*, *Cancel*). `browser.chat.attachment`
  rows gain `sha256`, `scanned`, `flags`, `rules_version` and `verdict`, plus
  the raw `name` for the local Shield to hash and drop (see the extension's
  PRIVACY.md). Telemetry blobs (`/api/v2/rum`) and ChatGPT's `prepare` and
  `realtime` calls no longer count as attachments or unrecognised sends. The
  desktop proxy also treats ChatGPT's file-storage PUT as an upload.
- Extension 0.9.5: FormData chat bodies are checked (their text fields, redacted
  in place), a Blob body that can't be read is refused rather than sent, and
  the page can read `window.__shieldVersion` to confirm which build a tab runs.
- **Extension 0.9.4: a refused message can't be resent another way.** Found
  live: after Shield refused a message, claude.ai resent it with a stream
  body, which the extension let through unread. Stream, byte and
  URLSearchParams bodies on chat endpoints are now read and checked, a body
  that can't be read is refused while Shield governs the app, and chat sends
  over `XMLHttpRequest` get the same decision as over `fetch`.
- Extension 0.9.3: a blocked message now says why ("Shield stopped this
  message: it contains an AWS access key. It wasn't sent"), where before the
  app just put the text back in the box. ChatGPT's `sentinel` and `bazaar`
  calls no longer trip the "Shield may be out of date" check. After reloading
  or updating the extension, refresh open Claude and ChatGPT tabs: a tab
  opened before the reload keeps the old code until it is refreshed.
- **Extension 0.9.2: sends through a hidden iframe are checked too.** claude.ai
  sent a message through a same-origin `about:blank` iframe's native `fetch`,
  so it went out past every rule (the page's own wrapped `fetch` saw and
  refused a first attempt). Same-origin frames now get the page's `fetch`,
  `XMLHttpRequest` and `sendBeacon` wrappers: when their `contentWindow` or
  `contentDocument` is read, when they're added to the page, when
  `window.open` returns them, and when the extension runs in them
  (`all_frames`, `match_about_blank`). Requests made from web workers are
  still not checked.
- Extension 0.9.1: after Shield stops, removes or cancels a file, the page shows a
  notice that it wasn't uploaded (claude.ai and ChatGPT keep showing the file as
  attached after its upload fails).
- **Shield browser extension 0.8.0: a warn bar, health events and attachment
  facts.** A tier set to `warn` holds the send behind a bar in the page (send
  redacted, send anyway, cancel; 60 s without an answer cancels, and the
  original is never sent on a timeout). The desktop proxy has no UI in another
  app, so it treats `warn` as `redact`. Unrecognised send-looking POSTs (three
  in ten minutes, none inspected) emit `browser.health.unmatched` /
  `desktop.health.unmatched` and the popup says Shield may be out of date. A
  file attached in the page is recorded as `browser.chat.attachment` (type and
  size only in 0.8.0; hashed and checked from 0.9.0).
- **Desktop proxy: new app toggles, off by default.** `github_copilot`,
  `mistral`, `deepseek`, `groq`, `openrouter`, `together` and `gemini_api`.
  Fixtures come from public API documentation and are untested against live
  traffic. Cursor, Windsurf and Perplexity are not covered. Host matching is
  now exact or on a dot boundary instead of a substring.
- **Shield records which tools the AI ran for a browser reply.** Web search,
  code, connectors and memory run on ChatGPT's and Claude's own servers after
  the message has left, so no browser or proxy can stop them; until now they
  were invisible too. The extension (0.7.0) reads a copy of the reply stream
  as it arrives, keeps only tool names (`web.run`) and how many sites a search
  returned, and files a `browser.chat.reply` row. Shield attaches it to the
  message it answers, seals it with that message, and shows it as "Web
  search", "Code run" and so on in Activity and the detail view. Verified
  against ChatGPT's live stream; claude.ai's Anthropic-style tool blocks are
  read the same way.
- **The Shield browser extension (0.6.0) now replaces personal details
  before a message leaves the page.** Before this, *Replace personal details*
  and *block* only reached traffic that went through the desktop capture
  proxy; a message typed into ChatGPT or Claude in Chrome went out unchanged
  and was recorded as a length only, with no rule hits. On claude.ai and
  chatgpt.com the page capture now runs the proxy's own rules on the message
  fields of the send (`prompt`, `messages[].content` including ChatGPT
  `parts`, `input`) and, per the paired Shield's `GET /api/policy`, rewrites
  them (`redact`), also stops credential text or executable names with a
  `403` (`block`), or leaves them alone (`observe`, or an app switched off).
  Browser rows now carry `flags`, `redactions` and `verdict`, rule names
  only; `clean_browser_row` keeps just known names, and the Shield screen
  shows browser sends as redacted, stopped or flagged like desktop ones.
  The rules ship as `shield-rules.js`, generated by
  `scripts/gen_extension_rules.py` and checked against the Python rules by a
  test; `tests/fixtures/shield_redaction_cases.json` is run against both
  sides. Gemini and Copilot are still record-only in the browser, and
  Shield's Settings and the extension popup now say so. The consent version
  goes to 2, so an upgrade asks again before anything is rewritten.
- **Shield managed mode (Phase 1 of the MSP plan).** An enrolled Shield can
  now be put under central policy: it polls `POST /v1/shield/policy` (signed
  like the existing checkpoint post) every 10 minutes, at start, and on
  "Send now"; verifies the signed envelope (Ed25519 over the canonical
  document, tenant match, device null-or-own, version newer than what's
  applied, a pinned signing key) and stores it at
  `~/.byoai/shield/managed_policy.json`. Locked settings in the document
  override the local choice everywhere Shield reads policy; everything else
  stays the device's own. `POST /api/policy` refuses a change to a locked
  key with `409 Set by <managed_by>`; `GET /api/policy` reports
  `managed: {by, version, locked, fetched_at, error}`. A signed
  `policy: null` document unmanages the device. Every failure mode (bad
  signature, wrong tenant/device, rollback, unknown signing key, or just a
  failed poll) keeps the previously applied policy — never fail-open. The
  signing key is pinned from the enrolment response, or (already-enrolled
  devices) fetched once from `GET /api/v1/checkpoints/public-keys`. The
  Settings screen shows a "Managed by …" banner and disables locked
  controls. Every checkpoint/heartbeat now also reports its applied
  `policy_version` in the `shield` block, so drift is visible from Coriqo.

- **Self-hosted Shield server (Phase 1.5 of the MSP plan).** A free,
  single-org control plane, `byoai.shield_server` (`create_app(config)`) and
  the console script `byoai-shield-server` (`serve` / `mint-token` /
  `admin-token`), install via `byoai-runtime[shield-server]`. It speaks
  Phase 1's exact wire protocol — enrolment, device-signed checkpoints, the
  signed policy poll, and the public-keys endpoint — so the released
  `shield_publish.Publisher` enrols and reports to it with **no code
  changes**, only a different address. Own storage: single-use enrolment
  tokens (hash-only at rest, revocable, expiring), an append-only signed
  policy table (one monotonic version per org, `unique(version)`, a
  `threading.Lock` around every write), and per-device shield state; reuses
  `byoai.ingest.IngestStore` for enrolments and checkpoints and mounts the
  existing read-only `/v1/console/*` fleet router and the built console
  behind the admin bearer token. Deleting a device's policy override
  re-issues the org default at a fresh version (or a signed `policy: null`
  with no default), so a device never receives a version lower than one it
  already holds — the same override-delete-reissue rule Coriqo's Phase 1
  keeps. Proven against the real client: an integration test runs
  `shield_publish.Publisher` against `create_app()` over an httpx ASGI
  transport through the whole lifecycle (enrol, publish, admin sets policy,
  device polls and applies it with no drift, revoke, refusal state).

- **Enforced budgets (AD-11).** Three new mandate fields —
  `max_run_cost_usd`, `max_calls_per_minute`, `max_run_steps` — checked
  entirely locally in `decide()`, no I/O, alongside suspension. A breach is
  an ordinary `Deny` (reasons `budget_cost_exceeded`/
  `budget_call_rate_exceeded`/`budget_step_limit_exceeded`), sealed through
  the same verdict-reporting call every other denial already uses — no new
  endpoint. `max_calls_per_minute` is a sliding 60s window;
  `max_run_steps` counts distinct `step_index` values per `trajectory_id`;
  `max_run_cost_usd` is checked against a running per-trajectory total
  updated via the new `MandateGate.record_actual_cost()` (since `decide()`
  runs before a call and can't know that call's own cost). All three deny
  under both postures and regardless of `mandate_enforcement`, same as
  suspension and approval-required tools.

- **Approval-required tools (AD-10).** A third mandate tier between allowed
  and denied: `MandateSnapshot.approval_required_tools` marks a tool as
  needing a human decision before it may run. `MandateGate.decide()` returns
  a new `RequireApproval` verdict — never a live network wait, per the
  local-only decide() contract — computed 100% from cached state, with a
  `request_id` deterministic on `(tool, trajectory_id, step_index)` so a
  retried identical call resolves to the same pending request. Callers
  explicitly invoke the new `MandateGate.report_approval_request()` after
  seeing a `RequireApproval` (decide() itself stays pure — no I/O), which
  posts to a new `AsyncCoriqoAgentsClient.request_tool_approval()` as a
  best-effort background task. Once a human resolves it in Coriqo, the
  outcome — approve or deny that exact request — arrives in
  `resolved_approvals` on the host's next scheduled mandate-snapshot fetch,
  the same "resume on refresh" shape AD-9's suspend handling already uses,
  rather than any new push channel or blocking wait.

- **Suspend acknowledgement (AD-9).** `MandateGate` now fires an
  `on_suspend_observed` callback the moment a fetched snapshot transitions an
  agent from not-suspended into `suspended` — once per suspend cycle, not on
  every repeat fetch of an already-suspended snapshot. `mandate_gate()` wires
  this to a new `AsyncCoriqoAgentsClient.ack_suspend()` call, posted as a
  best-effort background task so it never blocks `decide()` or the refresh
  loop: Coriqo now shows a specific host as "confirmed stopped" rather than
  only a control-plane "suspended" flag with no evidence any host applied it.

- **The fleet console, served by one Mac.** `byoai-shield` now answers the
  console's read-only fleet API (`GET /v1/console/fleet`, `/fleet/devices`,
  `/fleet/findings`, `/fleet/coverage`) from its own seal chain, so
  `/console/<tenant>/fleet` on :17831 shows this Mac's real ledger instead of
  an empty screen. `byoai.integrations.shield_console` holds the rules: the
  chain is re-walked and the checkpoint signature re-checked on every read —
  the one host where "intact" is produced by the read path, not deferred to a
  verify job — so the Integrity panel gains an optional `local` evidence block
  (Merkle root, entry count, walk time, device id, and where the shipment goes).
  Receiving-side facts (batches arrived, ship lag, countersignatures) are null,
  never zero; the ship backlog is reported only while connected. Browser-relay
  and desktop wall-clock stamps are resolved against the clock that actually
  wrote each seal (`sent_at` is UTC, `wall_clock` is local). The fleet screen
  gained a live auto-refresh chip; the Coverage screen now publishes the
  shell's health dots and its real inclusion denominator instead of falling
  back to "unknown". Contract note: `Device.batches_received` became nullable
  in `web/src/api/schemas.ts`; every server that knows the number still sends
  an int, so no existing backend changes.

- **Devices register — `/console/<tenant>/fleet/devices` (design frame 10).**
  The overview's and the health dots' `Devices →` target is now a real screen:
  one row per enrolled device from the same `/v1/console/fleet/devices`
  contract, sorted quietest-first (never-heard-from above gone-quiet above
  reporting). A seq never renders without its device — the `.seq-scoped`
  token carries the device tail inline — and each liveness and key state
  keeps its own words ("never" is not a zero duration, "unverified — not a
  pass" is not red, the unchecked key note names the missing pubkey rather
  than implying a failure). The register publishes the shell's coverage and
  integrity dots from its own rows; ingest, which the endpoint does not
  carry, is left un-claimed rather than borrowing yesterday's green. Works
  on every host that answers the contract, local Shield included.

- **Findings list — `/console/<tenant>/evidence/findings`.** The `all N →`
  link off the overview now opens the full list: every open finding as a
  `.finding` row — severity dot, the CLI's own plain-language sentence, a
  device link, and its seq/range/session ref rendered through the shared
  `finding.ts` helper so the overview panel and this page can never drift on
  how a finding is addressed. The empty state says which of the two kinds of
  "no findings" you are reading: the local host re-hashed every entry on the
  read that produced the list; a fleet server's empty list can equally mean
  no verify job ran, and an absent check is not a pass. The shell's
  integrity dot published from this page keeps the same rule — an empty list
  reads `unknown`, not green, because the list cannot tell a clean walk from
  no walk.

- **Mandate verdict stream — `GET /v1/console/verdicts` and
  `/console/<tenant>/mandate/verdicts` (spec §6.5).** The `mandate stream →`
  link off the denial panel now opens a real screen. On this host every
  sealed interaction already carries its outcome, so the stream is the ledger
  read by decision: a stop is `denied`, a rule hit that still passed is
  `flagged`, the rest `allowed`, each addressed by device·seq. The posture
  banner is read from the live (managed-locked) policy mode, and
  `observe_flagged` is the whole value of observe — "N actions would have
  been stopped" — sent as `null` under enforcement rather than a `0` that
  would claim a counter that mode never runs. `latches` groups repeat denials
  after a first, the fact a flat verdict table hides. The page's shell dot
  says "observing" or "enforcing" from what the stream read, and the empty
  window is silence, not a clean pass.

- **Ledger and sealed-entry detail — `GET /v1/console/ledger`,
  `GET /v1/console/entries/<device_id>/<seq>` and their screens.** The rail's
  Ledger opens the sealed record itself, newest-first and cursor-paginated by
  chain height (the cursor is the oldest seq shown, so an entry sealed
  mid-browse cannot shift the page under the reader). `head()` and
  `missing_ranges()` are computed by the read that answers the request — a
  contiguous ledger is a result, not a stored claim, and the off-scope gap
  banner can only stay silent because the walk that just ran proved there is
  nothing to show. `sessions`/`trajectories` answer `null` on this host: they
  are ship-side rollups a single Mac does not compute, and an empty list
  would claim an answer it cannot give. Every `device·seq` link across the
  console (findings, register, verdict stream, latches) now lands on the
  entry page: the payload verbatim — no message text was ever sealed, the
  fingerprint keyed to the device — its Merkle fold path with sibling steps,
  the signed checkpoint's coverage of that height, and the portable
  offline-verifying receipt at `/api/receipt/<seal>`. A wrong device says
  "this host holds no ledger for that device"; a seq beyond the head says "a
  sealed entry is never absent" — the two absences are different facts and
  the endpoint names which.

- **Runtime (proxy) — `/console/<tenant>/runtime` on the cache host, spec
  §6.6.** The last section of the rail that reads a different API: the
  proxy's own `/v1/stats*` and `/v1/toggle`, fetched outside the fleet
  contract but through the same schema-validating client (a `base` option in
  `apiFetch`, not a second fetch stack with weaker rules). Two blocks side
  by side: *Estimated* wears the API's own "do not cite" warning
  permanently — the methodology string renders as first-class UI, never a
  tooltip — and *Tokenizer-verified* shows the durable totals with the
  percentage muted and caveated inline while `sample_count` is too small to
  support a rate. History is small multiples per model (one point per
  sampled request, oldest → newest), because variance must be visible before
  an aggregate is trusted; `retention_days: null` reads "all time — no prune
  has run in this process", never zero. The optimizer toggle is optimistic
  with explicit rollback and a stated failure. And because three hosts serve
  one build, the screen classifies a 404 as a fact about the host: Shield
  and the org server answer "Not the proxy" honestly instead of rendering a
  wall of zeros that would read as a quiet proxy.

- **Enrollment — `GET /v1/console/enrollment` and
  `/console/<tenant>/settings/enrollment`.** The blind-spot's counterpart
  screen: the overview says an unenrolled device is invisible, and this
  closes the loop by showing what *this* Mac's enrolment actually is — the
  organisation it ships to (or "not enrolled — nothing leaves this Mac"),
  the ship line's real state from the publisher (enrolled at, last send as a
  duration, next attempt with `0` normalised to *never*, unsent entries only
  while connected, the refused-device flag, the last error verbatim), the
  managed policy if any, and the invariant-4 sharing disclosure computed
  from the **effective** level — so a hand-edited local `sync: events` in
  policy.json, which the managed merge already collapses back to `seal`,
  cannot open a disclosure hole through the console either. The privacy-first
  claim is rendered as evidence, not assertion: ledger rows, rows still
  carrying text, sealed-with-text count, and the real file paths, all read
  from disk at request time.

### Fixed
- **A failed browser send marked the wrong message.** The status row walked
  the feed oldest-first, so a send that failed marked the oldest message to
  that app as failed instead of the newest.
- **Browser sends showed in UTC, and each one was listed twice.** The
  Shield screen showed a browser message at the extension's UTC stamp
  (18:18 for a message sent at 13:18 in Chicago); it now shows this Mac's
  local time, like every other row. The seal still binds the UTC stamp, so
  earlier browser rows aren't sealed again on restart; the fleet console
  and fleet sync read feed items as local time for every source, and only
  sealed payloads as UTC for browser rows. And the extension's
  Enter/click fallback, meant for sends that don't go over `fetch`, filed a
  second length-less row for every send the page capture had already
  recorded; the relay (extension 0.6.1) now holds the fallback row for up
  to 5 seconds and drops it when the page capture reports the same send.

## [0.1.0a7] - 2026-08-26

### Added
- **The console is served by the package.** `pip install byoai-runtime` then
  `byoai-cache console` serves the operator UI at
  `http://localhost:8787/console/` — one process, one port, no Node toolchain
  at the user's end. Built assets ship inside the wheel; a source checkout
  without a front-end build gets a 503 naming the build command rather than a
  404 or a blank page.
- **`/v1/console/*`** — a read-only HTTP surface over `byoai.ingest`, mounted
  into the proxy app behind the same auth gate as the rest of the API. The
  console now reads real shipped evidence instead of fixtures.

### Fixed
- **`pip install "byoai-runtime[agent-context-cache]"` produced a CLI that
  could not start.** `main.py` imports `..recorder.proxy_gate` at module scope
  for out-of-mandate denial, and that reaches `cryptography`, which lived only
  in the `recorder` extra — so `byoai-cache` raised `ModuleNotFoundError` on
  every invocation. Broken since the proxy gate landed and never caught,
  because nothing ever installed the built wheel and ran it. Found by doing
  exactly that while cutting this release.
- **The build no longer ships a console with no assets.** `build.yml` ran
  `python -m build` with no front-end step while `console_static/` is
  gitignored, so a released wheel would have installed cleanly and then 503'd
  the moment anyone opened the console. The release build now compiles the
  front end and fails outright if the assets are absent — an asset-less wheel
  that installs fine is worse than a build that stops.
- **`web/src/lib/` was never committed.** A bare `lib/` pattern inherited from
  the Python gitignore template silently matched it, so three source modules
  were skipped by `git add -A` without a word and the front end could not be
  built from a clean clone.
- **`byoai-cache status`/`console` report where the proxy actually is.** Both
  printed a URL derived from the current invocation's flags, so
  `start --port 9000` followed by a bare `console` handed you `:8787`.
- **The ingest rate chart stopped losing its last minute.** An entry received
  exactly at the window end fell one past the final bucket; since the window
  ends at *now*, this hit most requests and produced a false dip in the one
  chart used to spot a stalled recorder.

### Changed
- Device-side facts the ingest side cannot see — backlog, pending
  checkpoints, oldest unshipped — are reported as `null` rather than `0`, and
  the console renders them as unknown. Zero would have claimed "nothing
  outstanding" from data nobody has.

## [0.1.0a6] - 2026-08-26

### Added
- **Ingest read model (`byoai.ingest`).** `recorder/shipper.py` posted signed
  batches outward and nothing read them back, so there was no way to ask which
  enrolled devices had reported and what was missing. `IngestStore` is that
  side: a tenant-scoped store of accepted evidence plus the enrolment records
  needed to notice evidence that never arrived. Tenancy is derived from the
  enrolment that bound a device, never read off the request — batches carry no
  tenant identifier at all. Enrolment is a first-class table because it is the
  only thing that distinguishes a device that went quiet from one that never
  existed. Dedupe is scoped per device (a global `entry_hash` index let one
  device suppress another's evidence), liveness separates evidence from
  contact (an empty or replayed batch is contact, not proof of life), and both
  write paths share one guard so they cannot drift apart again.
- **Console front end (`web/`), not shipped in the wheel.** A Vite/React
  operator UI over the recorder's evidence, currently running against a mock
  API. `packages = ["src/byoai"]` keeps it out of the distribution; it is
  source-only until the HTTP layer between it and `byoai.ingest` exists.

### Changed
- **CI now runs on tags only.** Lint, type-check, docs build and the test
  matrix no longer run on every push or pull request to `main`; they run when
  a `v*` tag is pushed, or on demand via `workflow_dispatch`. This keeps CI
  spend proportional to releases, at the cost of nothing validating `main`
  between them.

### Fixed
- **`publish_session`'s `final_output` now honors `payload_mode` instead of
  always shipping raw.** Every other field `coriqo_agents.py` sends to Coriqo
  — tool call args/results, ledger inputs — was already digest-only, gated by
  `BYOAI_RECORDER_PAYLOAD_MODE`. The run's final decision text was the one
  exception: it shipped as literal, unredacted prose regardless of mode, so
  an agent whose output restated data from a tool result (a name pulled off a
  document, an amount from a transaction) sent it to Coriqo in the clear even
  under `redacted`/`hash-only`. `publish_session` takes a new `payload_mode`
  parameter (default `redacted`, matching the recorder's own default) and now
  passes `final_output` through the new `redact.redact_free_text` under
  `redacted` (masks known secret/PII substrings — email, SSN, credit card,
  API/AWS key — wherever they appear in the sentence; text with no fixed
  shape, like a name, still isn't caught, see that function's docstring) or
  drops it under `hash-only`. Callers should pass their `Recorder`'s
  `payload_mode` through explicitly (see `examples/agent_showcase`).
- **Proxy enforcement now covers the OpenAI-compat bridge.** That handler returns
  before the Anthropic path's enforcement point, so a tenant routing a model
  through `BYOAI_OPENAI_COMPAT_MODELS` got no enforcement at all — silently,
  while everything reported the agent as enforced. Both the buffered and
  streaming branches are gated now, by the same enforcer.

### Changed
- **`@governed_tool(capture_arguments=…)` now defaults to `False`.** A governed
  tool's arguments routinely carry account numbers, customer identifiers and
  credentials, and nothing redacts them yet, so capturing them by default meant
  a package built to produce a defensible record was quietly collecting secrets.
  Opt in per tool once the arguments are known to be safe.
- **`Verdict.__repr__` and `ProposedAction.__repr__` no longer render
  `detail` / `arguments`.** The dataclass-generated reprs put the denied tool,
  its mandate and the call's arguments into any log line, traceback or f-string
  that formatted them — including one an integrator writes back into a model's
  context. `MandateDeniedError` already kept `detail` out of `str()`; this
  closes the same hole on the verdict object itself. Read `.detail` and
  `.arguments` explicitly when logging for an operator.

### Added
- **`publish_session` takes a `redactor` parameter for name-level PII
  redaction.** The default `redact_free_text` only catches fixed-shape
  secrets/PII (email, SSN, credit card, API/AWS key) in a decision's
  `final_output` — a documented, deliberate limit, since general name/address
  detection needs something closer to NER, and bundling a model would add
  real weight (a non-trivial dependency plus cold-start cost) to a path
  meant to add near-zero latency per governed call, with no one choice
  fitting every integrator's accuracy/latency budget. `redact.TextRedactor`
  (`Callable[[str], str]`) is the new pluggable seam: pass your own
  (spaCy, a DLP SDK, a hand-rolled list) to `publish_session`'s `redactor`
  argument for detection beyond the default. Only called under
  `payload_mode=PayloadMode.REDACTED`.
- **Mandate enforcement at the proxy (`byoai.recorder.proxy_gate`).** Every
  `tool_use` block in a model response is now decided by the same `MandateGate`
  `@governed_tool` uses, before the agent sees it — enabled with
  `BYOAI_PROXY_ENFORCEMENT=1` and `BYOAI_MANDATE_AGENT_ID`. A denied block is
  withheld and replaced by a synthesized `tool_result` carrying only the fixed
  `MODEL_MESSAGE`, so the agent's loop handles it as an ordinary tool failure
  and never learns which tool it asked for; if nothing survived, `stop_reason`
  becomes `end_turn`. Streaming holds back only the frames of an unfinished
  `tool_use` block, never the response. Denials route through the same denial
  latch, so a repeat at the proxy counts toward the same halt threshold as one
  through the decorator, and every verdict is recorded through the same
  recorder. This exists because the buyer frequently does not own the agent's
  source, which is all `@governed_tool` can reach — and it covers only tools
  the model requests through the intercepted API, so the two seams are meant to
  run together.
- **`Reason.AGENT_UNRESOLVED`.** A proxy request whose agent cannot be resolved
  has no mandate to decide against, and is now decided by posture — `fail_closed`
  withholds, `fail_open` allows and flags — rather than silently allowing. Never
  latched: a misconfiguration should not halt a run.
- **Verdict recording and batched shipping (`byoai.recorder.verdicts`).** Every
  gate decision — `allowed`, `flagged` and `blocked` alike — is now appended to
  the local hash-chained ledger as a `mandate_verdict` event and queued for
  Coriqo, instead of reaching the integrator's process logs and nothing else.
  Allows are recorded because the denominator is what makes the denial count
  mean anything. The ledger is the authoritative record and shipping is strictly
  downstream of it: a denial is written whether or not Coriqo is reachable, and
  `record()` never raises into a tool call. `MandateGate.decide()` is unchanged
  and still performs no I/O — recording happens at `@governed_tool`'s
  enforcement seam, after the verdict exists.
  A latched repeat is not N identical rows: the first denial records
  `out_of_scope`, the next attempt `repeat_denied` with `attempts: 2`, and the
  one that trips the halt threshold `run_halted` with `halted: true`, with the
  run and the principal alongside them in the local event.
  `VerdictShipper` drains a durable `VerdictOutbox` into
  `POST /api/v1/agent-runtime/agents/{agent_id}/verdicts/batch` in batches of at
  most 200, device-signed; Coriqo seals one governance event per batch. A batch
  is claimed under a persisted `batch_key` before the request goes out, so a
  resend is the same batch. Tool arguments are never part of any of it — the
  record keeps `arguments_captured`, a count, and never a key or a value.
- **`AsyncCoriqoAgentsClient.record_verdict_batch` is retryable**, unlike every
  other write in the client, which stays non-retryable. The objection to
  retrying a write — a resent publish duplicating a governance record — does not
  apply here: `batch_key` is device-chosen and unique per device server-side, a
  repeat replays the stored result with `duplicate: true` and seals nothing, and
  concurrent duplicates race a unique index where the loser gets a `409` asking
  it to retry. `409` therefore joins the retry set for that one call. `422` does
  not: an over-cap batch, a `flagged`/`blocked` verdict with no reason, or a
  verdict naming a mandate version belonging to another agent are statements
  about the batch, so the shipper parks it (keeping the rows, marked `rejected`)
  rather than looping. The cap and the missing-reason case are caught before the
  request is built.
- **Mandate drift is surfaced to the operator.** Coriqo anchors a batch on the
  agent's current mandate version and reports `anchor_mandate_version_id` and
  `stale_mandate_version_count`; `VerdictShipResult` carries both and the shipper
  logs a `WARNING` naming the drift, so a host whose snapshot has aged learns it
  from the response rather than by reading the chain later.
- **`EventKind.MANDATE_VERDICT`**, the ledger event kind the above writes.
- **Denial latch (`byoai.recorder.denial_latch`).** A denial used to stop one
  call and nothing else, so an agent that ignored the refusal could attempt the
  same out-of-mandate tool for as long as its loop ran, and nothing counted it.
  The latch is keyed on `(run, principal, tool)`: the first denial is remembered,
  every later attempt at that tool is refused straight from the latch **without
  re-running the scope check** — the same tool against the same snapshot cannot
  answer differently — and at `BYOAI_MANDATE_HALT_THRESHOLD` attempts (default 3,
  counting the first denial) the run is halted. A halted run refuses every
  subsequent call, in-scope tools included, with `MandateRunHaltedError` (new, in
  `byoai.errors`, subclassing `MandateDeniedError`), so an existing handler still
  stops the call while `isinstance` / `exc.halted` tells a supervising loop "this
  tool is refused" from "this run is over"; `exc.attempts` and `exc.run_id` carry
  the finding. The model-facing string is the same fixed `MODEL_MESSAGE` across
  first denial, repeat and halt — escalating detail as an agent tries harder
  would hand it a hint sheet exactly when it is probing the control — while the
  count and the halt go to the operator `WARNING` and to `LatchedDenial.attempts`
  for the packet that will seal verdicts. The run is `ProposedAction.trajectory_id`,
  else the run bound by `run_scope()`, else a fallback id belonging to the
  `MandateGate`, so unrelated agents in one process never share a bucket and the
  latch is never silently off. Latch state is per-process and in memory: a run
  spanning processes, or a restarted host, starts counting from zero. Only scope
  denials are latched: a suspension, a stale snapshot and a missing one are all
  transient, and remembering them would turn one refresh blip into a permanently
  halted run. A new mandate version clears that agent's buckets, and its halt if
  it was that agent's doing, because that is the one thing that can change the
  answer; it is tracked per agent rather than per run so a delegator and its
  delegated child, which hold different versions, do not wipe each other's count.
- **Delegated scope attenuation (`byoai.recorder.delegation`).** When one agent
  hands work to another, the second has no mandate of its own for that run. Its
  effective scope is the intersection of its own mandate with the delegator's
  effective scope at the moment of delegation, pinned to the delegator's
  `mandate_version_id`, so delegation can only narrow and spawning a sub-agent is
  never a route to a tool the parent was refused. The child's standing mandate is
  untouched. `delegated_gate(parent, child)` returns a `DelegatedGate`, a
  `MandateGate` subclass that wraps the child's gate rather than replacing it —
  suspension, staleness and the fail-open/fail-closed fork still decide, and the
  delegated scope only narrows the result — so `@governed_tool` needs no separate
  wiring. `delegation_policy` must be `attenuated`; `none`, absent or
  unrecognised raises `DelegationRefusedError`, as does passing
  `max_delegation_depth` (where `0` forbids delegation and `null` leaves the
  policy as the only gate). An undeclared delegation gets the empty scope, which
  denies by rule rather than by accident. `intersect_tools` branches on `is None`
  and nothing else: unrestricted ∩ X is X, anything ∩ `[]` is `[]`. The delegated
  gate also keeps the delegator's gate and asks it first, so suspending or
  narrowing the delegator reaches the sub-agent it lent authority to within one
  refresh interval rather than never. `mandate_enforcement` and
  `max_delegation_depth` attenuate along with the tools — the delegator's dial
  decides whether a delegated breach blocks, any `enforce` up the chain enforces,
  and the depth limit is the tightest one anywhere up the chain. This applies
  to *delegation* between different agents, not to *nesting* — a sub-run of the
  same agent is already covered by that agent's one mandate.
- **`@governed_tool` (`byoai.recorder.governed_tool`).** The decorator integrators put on their own
  tool functions, and the seam where a mandate denial actually stops something: the gate is
  consulted first and on a `Deny` the wrapped function is never entered. One decorator handles sync
  and async tools, preserves `__name__`, `__doc__` and the signature via `functools.wraps` plus an
  explicit `__signature__`, defaults the tool name to `fn.__name__` and takes `name=` when the
  Python name and the approved name differ. A denial raises `MandateDeniedError` (new, in
  `byoai.errors`, deriving from `ByoAIError`), which is terminal and non-retryable by construction:
  `str(exc)` is the fixed `MODEL_MESSAGE` and nothing else — that string is what agent frameworks
  feed back into the model — while the tool, mandate version, staleness and reason live on
  `exc.verdict` / `exc.operator_detail` and in a `WARNING` logged on the raising path. `retryable`
  is `False` and there is no `retry_after`, so it cannot be mistaken for a transient provider error.
  A `Flag` still runs the function, which is what `mandate_enforcement: observe` is for. The gate
  is resolved per call from `@governed_tool(gate=…)` (a gate or a zero-argument factory) then from
  `set_default_gate()` / `use_gate()`, held in a `ContextVar` so two agents in one process do not
  share a mandate and tests do not leak bindings. With no gate bound, or a no-op gate from an
  unenrolled host, the decorator runs the function and logs one line.
- **Local mandate enforcement (`byoai.recorder.mandate`).** `MandateGate.decide()` answers whether
  a proposed tool call is inside the agent's approved scope from a cached snapshot, with no network
  I/O on the decide path — an agent whose availability depended on a governance service's is not
  one a bank ships. The snapshot refreshes on a background interval of half the per-agent
  `max_staleness_s`, handles Coriqo's `304` as "unchanged, still fresh", and survives a failed
  refresh with the cached snapshot intact, so a blip cannot become an outage. Verdicts are `Allow`,
  `Flag` (allowed and recorded, which is what `mandate_enforcement: observe` is for) and `Deny`,
  each carrying `reason`, `mandate_version_id` and `snapshot_age_s`; a `Deny` is terminal and its
  `model_message` is one fixed sentence, because a denial that explains itself is a hint sheet for
  routing around the control. `enforcement_posture` (`fail_open`/`fail_closed`) governs only the
  cases the gate cannot evaluate — a stale snapshot or none at all — while a suspended agent denies
  under both. `allowed_tools: null` (unrestricted) and `[]` (nothing permitted) stay distinct.
  New env vars `BYOAI_MANDATE_POSTURE` and `BYOAI_MANDATE_MAX_STALENESS_S` cover the window before
  the first snapshot lands. With no Coriqo identity configured the gate is a logged no-op; a static
  API-key identity is refused with `EnforcementIdentityUnavailableError`.
  `AsyncCoriqoAgentsClient.fetch_mandate_conditional()` is the conditional (`If-None-Match`) fetch
  behind it; `fetch_mandate()` is unchanged.
- **Enrollment records the Coriqo tenant.** `byoai-recorder-enroll` takes `--tenant-slug`, and a
  `tenant_slug` in the enrollment response takes precedence over it; either way it is persisted in
  `enrollment.json` and exposed as `CoriqoIdentity.tenant_slug`. An enrolled device can now set
  `X-Tenant-Slug` on signed enforcement requests from its own state, instead of also needing the
  legacy publish-only `BYOAI_CORIQO_TENANT_SLUG` in its environment.
  `AsyncCoriqoAgentsClient` resolves the tenant from an explicit `tenant_slug=`, then the identity,
  then `BYOAI_CORIQO_TENANT_SLUG`, and still refuses a signed call with none of them before it
  reaches the network. An `enrollment.json` written before this change loads unchanged, falls back
  to the env var, and logs one warning per process naming the re-enrollment command.
- **One Coriqo identity resolver (`byoai.recorder.identity`).** `resolve_identity()` returns the
  device-enrolled Ed25519 identity when this host has one, falls back to the static
  `BYOAI_CORIQO_API_KEY` credentials (publish-only, warned about once per process), and returns
  `None` when neither is configured. `CoriqoIdentity.require_enforcement()` is what mandate
  enforcement calls: it hands back a signer for a device identity and raises
  `EnforcementIdentityUnavailableError` for a static key, which cannot sign and, carrying
  `governance:approve`, would let an agent edit its own mandate. Key material stays inside
  `byoai.recorder.keys` — the identity holds a `Signer`, never raw bytes. New errors
  `CoriqoIdentityError` and `EnforcementIdentityUnavailableError` derive from `ByoAIError`.
  `CoriqoCredentials` and `CoriqoAgentsClient` are unchanged.
- **Async, retrying Coriqo client (`byoai.recorder.coriqo_async`).** `AsyncCoriqoAgentsClient`
  mirrors the synchronous client on `httpx.AsyncClient`, for the mandate-enforcement path: a
  runtime that refreshes a cached policy snapshot on a background interval can't block its event
  loop for a round trip, and shouldn't read one transient blip as a failed refresh. `RetryPolicy`
  retries 429/502/503/504 with exponential backoff and jitter and honours a server-sent
  `Retry-After` (and the `retry_after` on a `RateLimitError` from a transport hook) — but only for
  idempotent reads. Writes are sent once: a resent trace or verdict is a second decision in the
  record. The one opt-in exception, `RetryPolicy(retry_writes=True)`, covers `register_agent` with
  an `external_id`, which is Coriqo's own idempotency key.

  Enforcement calls (`fetch_mandate`, `record_verdict`, `record_signed_trace`) authenticate with
  the device key from `resolve_identity()` and never send `X-API-Key`, signing each attempt over
  canonical JSON of `{body_sha256, method, path, public_key, timestamp}` with the query string in
  the path and the signer's own key inside the signed bytes. A static-key identity raises
  `EnforcementIdentityUnavailableError` at the client. Errors keep the sync contract:
  `CoriqoAgentsError` with `status_code`/`detail`, `AgentSuspendedError` on 423.

  The synchronous `CoriqoAgentsClient` is unchanged.

- **`byoai.recorder.keys.load_device_key()`** — the load-only half of
  `load_or_create_device_key()`, returning `None` instead of minting a keypair when the directory
  has no key. It still reconciles an interrupted rotation first, so a confirmed staged key is
  promoted rather than reported absent.

### Changed
- `CoriqoAgentsError` now derives from `ByoAIError` as well as `RuntimeError`, so one
  `except ByoAIError` covers every runtime failure. Existing `except RuntimeError` code keeps
  working.

## [0.1.0a5] - 2026-08-14

### Added
- **Agent recorder (`byoai.recorder`, opt-in).** With `BYOAI_RECORDER_ENABLED=1`, `byoai-cache`
  seals every `tool_use`/`tool_result` pair the agent exchanges with the model into a local
  hash-chained SQLite ledger, signed in checkpoints by a device-held Ed25519 key. It tees bytes
  that have already been forwarded, so it never blocks or delays the token stream, and a recording
  failure is logged rather than failing the request unless `BYOAI_RECORDER_STRICT=1`. Ships behind
  its own extra: `pip install --pre "byoai-runtime[recorder]"`.

  New console scripts: `coriqo-verify` (offline verification — re-derives every hash from the
  stored ledger rather than trusting it, catching a tampered row, a deleted one, or a forged
  checkpoint signature), `byoai-recorder-enroll`, and `byoai-recorder-rotate-key` (rotates a
  device key with cross-signed continuity, so the handoff is itself sealed into the chain).

  `BYOAI_RECORDER_PAYLOAD_MODE` chooses what payload bytes reach the ledger — `hash-only`,
  `redacted` (the default; masks detected secrets and PII), or `full`. `payload_hash` always
  commits to the raw, unredacted payload regardless of mode, so redaction never weakens the
  evidence. Events carry `trace_id`/`span_id`/`parent_span_id` attribution, so a ledger holds
  enough lineage to reconstruct sub-agent trees and resumed sessions without changing the chain's
  flat, append-only shape.

- **Publishing runs to Coriqo's agent API (`byoai.recorder.coriqo_agents`).** Registers an agent
  with a Coriqo instance and publishes each recorded run as a trajectory plus one decision trace
  per sealed step, so Coriqo holds the agent registry, the mandate each agent may act under, and
  its own hash-chained trail of what the agent did.

  Two properties make what lands there evidence rather than telemetry: steps are read back out of
  the sealed ledger (nothing is published that wasn't recorded first), and each step's
  `args_hash`/`result_hash` are the ledger's own `payload_hash` values, with the row's
  `entry_hash` cited as an external grounding anchor. Both stores therefore commit to the same
  bytes — a hash off a Coriqo trace resolves to the sealed row behind it, and `coriqo-verify`
  still checks the ledger offline. Only digests cross the wire, never raw payloads.

  Nothing here runs automatically: session boundaries and agent identity are application concepts
  the recorder can't infer, so the caller drives it. Configured with `BYOAI_CORIQO_URL`,
  `BYOAI_CORIQO_API_KEY`, and `BYOAI_CORIQO_TENANT_SLUG`; unset means nothing is published.

- `Ledger.read_session()` — reconstructs one run from the ledger by `session_id`, replacing the
  hand-rolled SQLite query callers were otherwise writing.

- **`examples/agent_showcase`** — a runnable demo of nine banking and healthcare agents with a
  UI, live Anthropic/OpenAI calls (falling back to recorded transcripts when a key is absent),
  sealed replay, a tamper demo, and end-to-end Coriqo publishing. Serves on port 8001, since a
  local Coriqo API binds 8000.

### Fixed
- Recorder key revocation could be bypassed: stale-key detection gated on the device-controlled
  `ts_device` field, which the schema itself documents as untrusted, so a device could keep
  signing with a revoked key and backdate `ts_device` to slip past detection. Detection now keys
  off the `KEY_ROTATED` event's own trusted `seq`.
- `rotate_key()` promoted a staged key with two non-atomic `os.replace` calls, leaving a crash
  window with no live private key — after which key loading would silently generate a brand-new
  random orphan identity. Promotion now resolves deterministically to either the old or the new
  key after a crash at any point, never a third one.
- The `record_failure` marker inherited the `session_id` of whichever dropped event happened to
  be last in a batch, mislabelling earlier sessions' drops; it now uses a device-level sentinel.
- `byoai-recorder-enroll` crashed with a raw traceback when the on-disk device key was truncated
  or corrupt, instead of the clean `enrollment failed: …` exit — which is precisely the situation
  someone runs the command to recover from.
- Recorder robustness: `extract.py` no longer silently drops `tool_use` input when a delta arrives
  before its content-block start (it emits a parse-failure marker instead); the shipper no longer
  advances its watermark past server-rejected checkpoints; and Rekor audit-path reconstruction is
  iterative rather than recursive, so an adversarial `hashes` list can't exhaust the stack.

### Changed
- **Docs correction.** README and CONFIGURATION described the recorder's device ledger sync
  (`/v1/enroll`, `/v1/ingest/batch`) as an available feature. No Coriqo serves those endpoints —
  the client is built against the spec and exercised only against the mock server under
  `tests/recorder/`. Both documents now say so, and point at the agent API above as the
  integration that works today.

## [0.1.0a4] - 2026-08-10

### Fixed
- `SessionDedup` could replace an agent's task prompt with a dedup placeholder. It hashed every
  user-turn `text` block over 2,000 chars, but such a block is the *instruction*, not a file
  snapshot — a long prompt sent through the proxy came out the other side as
  `[byoai-runtime: Duplicate file snapshot detected (SHA: ...)]` and the model never saw the task.
  Dedup now considers `tool_result` blocks only and never rewrites user text.
- Dedup is no longer keyed on cross-request session state, which made it non-idempotent: the hash
  was recorded on first sight, so resending an identical body had the *second* copy collapsed. A
  client retrying a failed call therefore got a gutted request, and the failure looked like the
  environment was eating prompts. Occurrences are now compared within a single request body, so
  an identical resend produces an identical upstream request. This also makes the placeholder's
  claim true by construction — the surviving full copy is always present in the same request,
  where the old wording could point at content the model could no longer see.

  Consequence: `REDIS_URL` and `BYOAI_SESSION_TTL_SECONDS` no longer influence dedup. The hash
  stores are unchanged and still exported; dedup simply doesn't consult them.

## [0.1.0a3] - 2026-08-07

### Fixed
- Capped the core dependency at `httpx>=0.25,<1.0`. Installing an alpha requires `pip install
  --pre`, and `--pre` allows pre-releases for *every* package in the resolve, not just this one —
  so the uncapped requirement pulled `httpx 1.0.dev3`, whose API no longer has `httpx.Timeout`.
  A clean `pip install --pre "byoai-runtime[agent-context-cache]"` on 0.1.0a2 therefore installed
  a `byoai-cache` that raised `AttributeError` on import. Same hazard applies to any dependency
  that publishes a pre-release; this is the one that bit.

## [0.1.0a2] - 2026-08-07

### Fixed
- Docs told you to install the `byoai-cache` proxy with a bare `pip install byoai-runtime`, which
  produces a console script that fails on import: the proxy needs FastAPI, uvicorn, and redis, and
  the base package depends only on `httpx`. The correct install is
  `pip install --pre "byoai-runtime[agent-context-cache]"`, now used in the README, CONFIGURATION,
  and the getting-started extras list (which was also missing the `flask` and `agent-context-cache`
  extras entirely).

### Breaking
- Removed `Runtime(cache_ttl=...)`. TTL is now configured in exactly one place —
  `cache={"default_ttl": ...}`, or the matching arg on a pre-built `CacheStore`.
  `MemoryCache`/`RedisCache` now default `default_ttl` to `3600` (was `None`), so a cache
  built with no `default_ttl` no longer caches forever by accident.

### Added
- `BYOAI_RETENTION_DAYS` (default `90`) caps how long rows live in the proxy's durable SQLite
  log, applied once per proxy start. Previously the log was append-only with no ceiling, so the
  file and the unfiltered `SUM()` queries behind `/v1/stats/permanent` both grew with uptime.
  `0` restores the keep-forever behavior.
- `byoai-cache prune [--days N] [--no-vacuum]` applies the retention window on demand, for a
  proxy that has been running for months without a restart. The delete is safe against a live
  instance; reclaiming the freed space is not, so pass `--no-vacuum` (or stop the proxy) if one
  is running — `VACUUM` takes an exclusive lock that WAL mode does not let readers through.

- `docs/guides/testing.md` — testing a `Runtime`-based app without a real API key, Redis, or
  Postgres, using the existing in-process adapters (`providers=`/`vector_store=`/`embedder=`
  bare functions, `cache={"provider": "memory"}`, `MemoryJobQueue`).
- `Message` gained `tool_call_id`/`tool_calls`, completing the OpenAI-compatible tool-calling
  round trip (sending a tool result back). See `docs/guides/providers.md`.
- `MemorySemanticCache`/`RedisSemanticCache` and `PgVectorStore` gained `metric=`
  (`cosine`/`dot`/`euclidean` or `cosine`/`l2`/`inner_product` respectively, plus a custom
  callable for the semantic caches) instead of a hardcoded metric.
- `ProviderRouter`/`Runtime` gained `selection=` (`"ordered"` default, `"round_robin"`, or a
  custom callable) controlling which provider is tried first each call.
- `byoai.integrations.flask` (`attach`/`get_runtime`/`execute`/`stream_response`) — a Flask
  (WSGI) bridge to `Runtime`'s asyncio-native providers via a background event-loop thread.
  Requires the new `flask` extra; see `docs/guides/flask.md`.
- `Runtime.execute()`/`.stream()` gained `system_prompt=` (per-call override) and
  `provider_metadata=` (forwarded into the provider's own request payload, e.g. Anthropic's
  `metadata.user_id`).
- `Message.content` now accepts a list of provider content blocks, not just plain text;
  `ExecutionResult` gained `finish_reason`/`raw`. Anthropic/Bedrock/Vertex handle list-valued
  content today — see `docs/guides/providers.md`.
- `StreamChunk` gained `tool_call`, so a forced-`tool_choice` streaming call now actually
  yields content instead of nothing. Fixed across Anthropic, Bedrock/Vertex,
  OpenAI-compatible, and every transport (`transport.stream_frames()`, FastAPI/Flask SSE).
- `AnthropicProvider`/`AnthropicBedrockProvider`/`AnthropicVertexProvider` gained
  `cache_system=` for Anthropic's server-side prompt caching, and now parse
  `cache_read_input_tokens`/`cache_creation_input_tokens` into `Usage`.
- `providers=`/`vector_store=` now accept a bare async function directly — no class required —
  matching the existing `embedder=`/`Pipeline.add()` pattern.
- `AnthropicBedrockProvider`/`AnthropicVertexProvider` (`llm={"provider": "bedrock"/"vertex"}`)
  — Anthropic models via AWS Bedrock or Google Vertex AI. New `bedrock`/`vertex` extras.
- `PipelineNotFoundError`/`AllProvidersFailedError` — PEP 8-compliant names for the two
  exceptions that lacked the `Error` suffix (old names remain as aliases).
- `Runtime.aclose()` as an alias for `close()`.
- All library-owned HTTP clients send a `User-Agent: byoai-runtime/<version>` header.
- `default_params=` on `OpenAICompatProvider`/`build_openai_client` for query parameters
  applied to every request (how the Azure preset now passes `api-version`).
- Library logging on the `byoai.*` loggers (silent by default via `NullHandler`).
- CI now measures test coverage; the release workflow runs the full test matrix before
  publishing and pins the PyPI publish action to a commit SHA; builds are checked with
  `twine check --strict`.

### Changed
- `InMemoryHashStore` now caps hashes per session (`max_hashes_per_session`, default 5,000,
  oldest evicted first) in addition to the existing session cap, so peak memory is bounded by
  the two caps rather than growing with the length of any single conversation.
- `RedisHashStore` keeps mirroring every add into its in-memory fallback. Skipping the mirror
  while Redis is healthy would save memory, but it makes correctness depend on detecting
  recovery and replaying state between two stores; that was implemented, reviewed, and reverted
  after each edge case (partial failures, per-session vs. store-wide health, TTL expiry,
  concurrent writes mid-replay) turned out to be a way to silently report already-sent content
  as new. The mirror's cost is bounded by the `InMemoryHashStore` caps above.
- README's Quickstart now leads with a minimal "Hello world" example before the fuller
  "Production Setup" one.
- `build_cache`, `PgVectorStore`, `make_redis_client`, and the `azure_openai`/`pinecone`
  provider presets now raise `ConfigurationError` on invalid or missing config (a stale `url`
  left over from switching `provider` to `"memory"`, `min_size`/`max_size` pool kwargs colliding
  with the typed constructor args, `sentinels`/`service_name` given without `mode="sentinel"`,
  missing API keys) instead of silently ignoring it or failing later with an opaque error.
- `transport.parse_payload` raises `ConfigurationError` when a top-level field (e.g. `model`)
  collides with the same key inside `options`, instead of letting `options` silently win.
- `OpenAICompatEmbedder.embed_batch()` reorders responses by each item's own `"index"` field
  instead of trusting response order, fixing a silent vector/text mismatch against backends
  that return embeddings out of request order.
- README's vector-database list now only lists adapters that actually ship (pgvector,
  Pinecone, Qdrant), with a pointer to the `byoai.vector_stores` plugin mechanism for the rest.
- `Pipeline.remove()`/`.replace()` accept `name=` to target one stage among several of the same
  `stage_type`. Calling either with no matching criteria now raises `ConfigurationError`
  instead of silently matching nothing.
- Documented two known `RedisStreamQueue`/`RuntimeWorker` gaps in `docs/guides/workers.md`: no
  reclaim (`XCLAIM`/`XAUTOCLAIM`) for a crashed consumer's pending entries, and `RuntimeWorker`
  doesn't own or close the queue's connection.
- CI now gates on `pyright` (previously advisory); fixed ~60 pre-existing type errors this
  surfaced, mostly Optional-narrowing gaps in the Redis-backed adapters.
- `AnthropicProvider`/`GeminiProvider`'s construction-time API-key check now only backs off for
  an actual auth header in `default_headers=`, not any unrelated header.
- `PgVectorStore.search()` offloads embedding-literal construction to a thread above 1024
  dimensions, avoiding event-loop stalls on large vectors, and hoists invariant SQL parts out
  of the per-call query string.
- Version is now single-sourced from `src/byoai/_version.py` (`pyproject.toml` reads it
  dynamically), so `byoai.__version__` can no longer drift from the published package version.
- Robyn integration maps runtime errors to real HTTP statuses (`400`/`404`/`429`/`502`) instead
  of a blanket `422`.
- `AnthropicProvider`/`GeminiProvider` raise `ConfigurationError` at construction when neither
  an API key nor `default_headers` are supplied, instead of failing later with a 401.
- `Retry-After` headers in RFC 9110 HTTP-date form are now honored, not just delay-seconds form.
- pgvector filter compiler binds metadata field names as query parameters instead of splicing
  them into SQL text.
- OTel spans use GenAI semantic-convention attribute keys (`gen_ai.*`) — dashboards filtering on
  the old ad-hoc keys (`provider`, `model`, `input_tokens`) need updating.
- `MemorySemanticCache` runs its similarity math in a worker thread past 4096 entries.
- `ExecutionResult.context`/`RequestContext.documents` are precisely typed; `Runtime`'s
  `embedder=`/`semantic_cache=` are typed against their protocols.

### Fixed
- `ProviderRouter.complete()`/`.stream()` pass a shallow copy of `self.providers` to a custom
  `selection=` callable instead of the live list, so an in-place-mutating callable can no
  longer corrupt the router's provider order for every future call.
- `Runtime`'s non-cosine-metric threshold guard now reads the semantic cache's actually-resolved
  metric instead of re-deriving a `"cosine"` default, fixing a silent always-miss for
  plugin caches whose default metric isn't cosine.
- `RuntimeWorker._process()` no longer silently swallows an exception from
  `queue.push_result()`/`.ack()` raised after the runtime already answered; now logged and
  counted via the new `RuntimeWorker.errors`.
- Streaming adapters (OpenAI-compatible, Anthropic, Gemini) now raise `ProviderError` on an
  in-band `error` event mid-stream, instead of silently delivering a truncated generation as a
  clean success.
- FastAPI's `stream_response()` turns a mid-stream runtime error into a clean terminal SSE
  event instead of tearing the connection.
- Azure OpenAI preset passes `api-version` as a real query parameter (previously baked into
  `base_url`, where it broke httpx's path concatenation).
- `byoai.integrations.flask`'s bridge no longer hangs a request thread on shutdown or leaks
  provider connections behind in-flight/abandoned streams. `close()` now cancels pending
  futures, finalizes idle streams concurrently, and bounds total shutdown time to the
  requested `timeout` instead of stacking per-phase timeouts.
- `ContextResolver`'s session-history coercion no longer turns a tool-call-only assistant
  turn's `content: null` into the literal text `"None"`. That turn and its now-unanswerable
  `"tool"` replies are dropped, and adjacent same-role messages are merged at the resulting
  seam so truncation/dropping can't leave a provider-rejected same-role/wrong-starting-role
  history.
- Synchronous `execute()` now catches `concurrent.futures.CancelledError` and wraps it in
  `ByoAIError`, matching `stream_response()`'s existing behavior.
- `stream_response()`'s SSE loop no longer mislabels a genuine empty-message `ByoAIError` as
  `"request cancelled"`.

### Security
- `PgVectorStore` redacts a DSN's embedded password (`postgresql://user:pass@host` →
  `postgresql://***@host`) before a connection failure can leak it into an error message.

## [0.1.0a1] - 2026-07-29

Initial alpha release.

### Added
- Core runtime: `Runtime`, `Pipeline`/`PipelineStage`, `Middleware`, request context, and the
  structured error hierarchy (`ByoAIError`, `ProviderError`, `RateLimitError`, `AllProvidersFailed`, etc.).
- Provider router with fallback/failover, `httpx`-based OpenAI-compatible, Anthropic, and Gemini
  providers, plus an `embedder=` adapter for any OpenAI-compatible `/embeddings` endpoint.
- Cache adapters: in-memory and Redis (standalone/cluster/Sentinel), with namespaced isolation
  from existing application keys.
- Semantic (intent) cache — serve similar, not just identical, queries from cache via embedding
  similarity, in-process (`MemorySemanticCache`) or shared across workers on Redis
  (`RedisSemanticCache`).
- Vector store adapters for pgvector, Qdrant, and Pinecone, including a cross-provider AST filter
  parser and a `VectorRetrieve` pipeline stage for retrieval-augmented generation.
- Plugin system: unrecognized `provider` values for `llm=`, `cache=`, `vector_store=`,
  `embedder=`, and `semantic_cache=` resolve through Python entry points.
- OpenTelemetry tracing (`byoai.telemetry.otel`): one span per execution, per-stage child spans,
  provider lifecycle span events, and OTLP export (gRPC or HTTP) to an existing collector.
- `orjson`-backed hot-path JSON codec (`perf` extra) for lower-overhead request/response encoding.
- FastAPI integration (`byoai.integrations.fastapi`): `attach`, `get_runtime`, SSE `stream_response`.
- Robyn integration, WebSocket transport, and background queue workers.
- MCP integration (`byoai.integrations.mcp`): expose a runtime as an MCP tool server (`execute` /
  `execute_stream` tools) over stdio or streamable HTTP, standalone or mounted into an existing
  FastAPI/Starlette app.
- `CONFIGURATION.md`: authoritative parameter-by-parameter reference across every component.
- Provider adapters gained `retryable_status=` overrides and gateway-friendly path overrides
  (`chat_path=`/`messages_path=`/`embeddings_path=`); the embeddings adapter transparently chunks
  large `embed_batch()` calls via `max_batch_size=`.
- `RuntimeWorker` gained a `shutdown_timeout=` for bounded graceful shutdown;
  `MemoryJobQueue`/`RedisStreamQueue` gained backpressure/trim controls (`maxsize=`, `maxlen=`).
- Benchmark suite for JSON encoding, runtime throughput, and multi-process Robyn scaling
  (72.5k req/s aggregate across 8 processes on the cache-hit path).

### Fixed
- `byoai.integrations.robyn`'s SSE stream route (`POST /byoai/stream`) crashed with
  `AttributeError: 'dict' object has no attribute 'set'` on every call — it passed a plain dict
  as `StreamingResponse(headers=...)`, but Robyn's default-SSE-header code calls `.set()` on it,
  which only Robyn's own `Headers` type supports. Wrapped in `Headers(...)`.
- A malformed (non-JSON) 200 response — e.g. a misconfigured gateway returning an HTML error
  page — leaked a raw `json.JSONDecodeError` past every provider adapter (`OpenAICompatProvider`,
  `AnthropicProvider`, `GeminiProvider`, `OpenAICompatEmbedder`) instead of a `ProviderError`,
  breaking the router's retry/fallback and error-typing contract. Added a shared
  `parse_json_response()` helper used by all four.
- `SemanticCacheLookup` only caught `ByoAIError` around the embedder/store call, so a
  user-supplied `embedder=` callable (explicitly a supported use case — any
  `async (str) -> list[float]`) raising a plain exception (`ConnectionError`, `TimeoutError`,
  etc.) failed the whole request instead of degrading to a cache miss, contradicting the
  documented "a semantic-cache or embedder hiccup must never fail a request" guarantee.
  Broadened to catch any exception.

[Unreleased]: https://github.com/coriqo/byoai-runtime/compare/v0.1.0a5...HEAD
[0.1.0a5]: https://github.com/coriqo/byoai-runtime/compare/v0.1.0a4...v0.1.0a5
[0.1.0a4]: https://github.com/coriqo/byoai-runtime/compare/v0.1.0a3...v0.1.0a4
[0.1.0a3]: https://github.com/coriqo/byoai-runtime/compare/v0.1.0a2...v0.1.0a3
[0.1.0a2]: https://github.com/coriqo/byoai-runtime/compare/v0.1.0a1...v0.1.0a2
[0.1.0a1]: https://github.com/coriqo/byoai-runtime/releases/tag/v0.1.0a1
