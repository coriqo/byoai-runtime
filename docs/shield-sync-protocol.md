# Shield Sync protocol

What a Shield device may tell Coriqo about its activity, and exactly how.
Shield's promise is "what happened, never what was said": nothing below carries
message text, a preview, a matched snippet, or a fingerprint of the text.

The whole thing is enforced in code on both ends. The device builds each event
field by field from an allowlist
(`src/byoai/integrations/shield_sync.py`), and Coriqo validates with a closed
schema and rejects a batch that carries any other field.

## Levels

Set by the signed managed policy (`"sync"`), never by the local policy file.
The device sends at most the level it was given, and the person is always told
who receives what (`GET /api/policy` → `sharing`).

| Level | What leaves the device |
|---|---|
| `seal` (default) | Only the signed checkpoint (`POST /v1/checkpoints/batch`). No activity. |
| `daily` | Per day, per app: message count, caught count per rule, redacted and blocked counts. Aggregated on the device, so per-message rows are never sent. |
| `events` | One row per message or tool call, fields below, and one `app_seen` row per AI app seen on the network that Shield can't read. |

Turning sharing on does not send the past: only activity after the level
changed is sent. Turning it down drops anything still waiting to be sent.

## Request

`POST {coriqo}/v1/shield/events`, signed exactly like the checkpoint post: the
body is canonicalised, signed with the device's Ed25519 key, gzipped, and sent
with `x-coriqo-device` and `x-coriqo-signature`.

```json
{
  "device_id": "dev_…",
  "sent_at": "2026-09-26T10:03:00Z",
  "level": "events",
  "policy_version": 7,
  "batch_id": "9f2c…",
  "events": [ … ],
  "gap": {"from": "…", "to": "…"}
}
```

- `device_id`, in the body and in every event, is the id Coriqo returned at
  enrolment (`enrollment.json`), not the key-derived id the seal chain and
  `x-coriqo-device` carry. Coriqo finds the device by its signing key and
  refuses a batch that names any other id. Events queued under another id
  before an upgrade are re-addressed before they are sent.
- `level` must equal the level Coriqo has assigned to the device. If not:
  `409 {"error": "level_mismatch", "assigned": "daily"}` and the device
  re-fetches its policy.
- `events` (level `events`) or `daily` (level `daily`), never both. Up to 200
  events per batch.
- `batch_id` identifies a batch. A batch that was sent but not acknowledged is
  resent exactly as it was (the same events, the same `batch_id`), whatever has
  been queued since, so a lost reply can never double-count. Coriqo de-duplicates events by `(device_id, event_id)` and daily
  batches by `batch_id`.
- `gap` appears once, on the first batch after events were dropped locally (a batch with no events is sent if nothing else is waiting)
  (offline longer than the retention window, or past the local cap), so a
  dashboard can show "no data" instead of a quiet period.
- A batch is sent only after a checkpoint that covers every event's `seal` has
  been accepted.
- `422 {"error": "schema", "field": "…"}`: the whole batch is rejected. The
  device drops it rather than retrying the same bytes.

### Event

```json
{
  "event_id": "b3f1c0ffee",
  "occurred_at": "2026-09-26T10:02:11Z",
  "device_id": "dev_…",
  "person_id": null,
  "source": "browser | desktop | mcp | agent",
  "app": "claude | chatgpt | gemini | copilot | <mcp client name>",
  "kind": "message | tool_call | app_seen",
  "chars": 184,
  "verdict": "allowed | redacted | blocked | observed",
  "flags": [{"tier": "pii", "rule": "emails"}],
  "redactions": 1,
  "tool": "search_files",
  "seal": "a1b2c3d4e5f60718",
  "provider": "google",
  "model": "gemini-2.5-pro",
  "covered": true
}
```

- `provider` and `model` are ids, never text. `provider` is the model vendor
  Shield read or inferred from the app (`anthropic`, `openai`, `google`, …) or
  `null`. `model` is sent only when Shield read the model name from the traffic
  and it fits the provider's naming; otherwise `null`. A desktop message whose
  provider is known but whose model isn't waits up to two minutes for its
  reply, since some providers (Gemini) name the model only there.
- `covered` is `false` when Shield could not read the send (no rule names, a
  file it did not scan, an app whose chat traffic went unrecognised). Coriqo
  must not count such an event as checked.
- `kind: "app_seen"` is an app Shield saw on the network but cannot read
  (pinned or binary traffic: Cursor, Codeium, Windsurf, Perplexity), at most
  once per host per day. It carries `app` (the app catalog's id, as Shield's
  apps view names it, else the host), `occurred_at`, `covered: false`
  and nothing else: `seal`, `chars`, `tool`, `provider` and `model` are `null`,
  `flags` is empty, `verdict` is `observed`. It has no seal because nothing
  about the traffic was recorded. At `daily` level it is not counted.
  With `source: "browser"` it is an AI site the browser extension's broad
  mode spotted (a sealed `browser.ai.discovered` row on the device, kept only
  when Shield's own policy says `discovery_mode: "broad"`; otherwise Shield
  drops them and its reply to the extension says `"skipped":
  {"browser.ai.discovered": n}`; the extension counts a sighting as reported
  only when the reply's `discovered_kept` names its `row_id`, which also covers
  a retried row written earlier, and marks it for the local day it was
  spotted), with the
  same fields: `app` is the host, `seal` is `null` here too, and the signals
  and confidence stay on the device, since the event schema has no field for
  them.

  An `app_seen` event with `source: "desktop"` also comes from the network watch
  (`shield_netwatch.py`): a program with a connection open to an AI service, at
  most once per program, host and day. `app` is the program's id when it is a
  known AI program (`claude_code`, `codex`, `cursor`, …), else the service's
  catalog id or host. Another program's own file name is never sent, and neither
  is a match on an address the service shares with other sites.

- `flags` are rule ids from Shield's fixed rule set; the text a rule matched
  is never included.
- `app` (for MCP clients) and `tool` are names a vendor chose, truncated to 40
  characters and limited to `[A-Za-z0-9 ._-]`; anything else is dropped.
- `chars` is the message length. `redactions` is a count, not what was
  redacted.
- `seal` links the event to the signed chain, so any event can be exported with
  a receipt and checked offline.
  The receipt (`byoai.receipt.v2`) carries the signed checkpoint exactly as
  the device signed it: `kind`, `root_hex`, `height`, `ts`, `device_id`,
  `public_key_b64` and `sig`. The signature is Ed25519 over
  `sha256(0x00 || JCS(checkpoint without sig))`, so dropping or changing any
  field, `kind` and `ts` included, fails the check.
- `person_id` is `null` from the device; Coriqo binds it from the device's
  person, set by the organisation.

### Daily row

```json
{"date": "2026-09-26", "app": "claude", "messages": 41,
 "flags": {"pii:emails": 2}, "redacted": 2, "blocked": 0}
```

`date` is the device's local calendar day.

## Backoff

Activity sync has its own retry state, separate from the checkpoint's: a
failing events route never slows or blocks the seal. A backlog is sent in up to ten batches per window. Failures back off from one
minute, doubling, capped at six hours, honouring `Retry-After`. Events are kept
in a persisted outbox and dropped only after a `200`.

## Spotted AI sites from a browser connected on its own

A browser linked to Coriqo without the Shield app (`device_kind: "browser"`)
sends the AI sites its broad mode spotted in a separate signed upload to the
same route, never inside its daily-counts batch:

```json
{"device_id": "…", "sent_at": "2026-12-01T12:00:00Z", "level": "daily",
 "batch_id": "<64 hex>", "daily": [],
 "ai_discovered": [{"v": 1, "domain": "chat.example-ai.com",
                    "signal": ["request_shape"], "confidence": 0.9,
                    "first_seen": 1764400000000, "model": "example-1"}]}
```

Each row is a `browser.ai.discovered` contract row
(`tests/fixtures/coriqo_contract/browser.ai.discovered.json`); at most 50, each
host at most once per local day, only while broad mode and sharing are on.
`batch_id` is sha256 over the device id, the day and the hosts with their first
sighting. A batch sent without a definite answer is resent with the same rows
and `batch_id` (only `sent_at` is fresh) until it gets a 2xx or 4xx; hosts
spotted meanwhile wait for the next batch. Coriqo must accept this body (the
private half), drop a repeated `batch_id`, and should also de-duplicate rows
by (device, domain, day), since a host can come again in a later batch. A 2xx marks the
hosts sent; any 4xx (or a 2xx whose `ai_discovered.status` is `rejected`) holds
spotted sites for a day; offline or 5xx is retried on the next hourly tick. Its
outcome never affects the counts upload, and theirs never affects it.

## Policy acknowledgement (`stop_ack`)

A device acknowledges the managed-policy version it applied, never text:

```json
{"device_id": "…", "sent_at": "2026-12-16T12:00:00Z", "level": "events",
 "batch_id": "<32 hex>", "stop_ack": {"policy_version": 7, "applied_at": "2026-12-16T11:59:40Z"}}
```

- Sent once per applied version, in its own batch with no events or daily rows,
  at the level Coriqo assigned. A computer sharing at `seal` sends no batches,
  so it sends none. The Mac sends it only after the signed policy was verified
  and written; a refused or rolled-back version sends nothing.
- `batch_id` and `applied_at` are fixed when the acknowledgement is queued; a
  resend after a lost reply is the same batch, with the activity backoff
  (Mac) or the hourly tick (extension). The last acknowledged version is
  persisted, so a restart does not repeat it. A newer version replaces a waiting
  older one.
- Coriqo answers `stop_ack.status`: `accepted`, `stale` (an older version than
  assigned) or `unknown_version`. All three end the acknowledgement; a 4xx is
  never resent (a 402 pauses and is queued again from the applied version).
- `apps: {name: false}` still means "not checked". The browser extension on its
  own cannot block a site, so its acknowledgement confirms the version only.

### Tool register lock and the observe-mode exception

Coriqo signs `mode` and `apps` as locked whenever the firm's tool register (`register_apps`) has an entry, with `mode` set to `redact` or `block` and every Shield app switched on in `apps`. Four checks on the computer back that up:

- **Governed whatever `apps` says, and whatever a pause says.** A page whose app matches a `register_apps` entry is governed even if `apps[app]` is false or the person paused the app in the popup, at every device gate of the extension (send, file input, drop and paste, in the isolated relay and the page world). The popup refuses the pause and says the firm's tool register lists the app. The relay recomputes this from the current policy on every sync, not from the previous one. A blocked app (`blocked_apps`) is still refused in every mode. Without a register match, `apps: {name: false}` still means "not checked".
- **Locked `mode` is checked again on read.** `load_policy` (and so `load_effective_policy` and `shield_guard.load_policy_from`) reads a locked `mode` only when it is `observe`, `redact` or `block`; anything else reads as `redact`, never weaker and never an error.
- **Observe mode floor on read.** When the effective policy lists `register_apps`, carries no valid `register_exception` and its mode reads `observe`, `load_policy` reads `redact`, even if the signed document did not lock `mode`.
- **Observe-mode exception.** When the tenant turns the exception on, Coriqo leaves `mode` and `apps` unlocked and signs `register_exception: {"observe_allowed": true, "reason": "<=500 chars"}` (not locked). The register is then not enforced on computers in observe mode, so the lock above does not apply. Shield shows "Tool register is not enforced on computers in observe mode" with the recorded reason in the popup and in Settings (`managed.register_exception` of `GET /api/policy`). A policy without the key shows no notice. The exception is read only from the signed document: Shield reports it in `managed.register_exception`, the extension reads it only from there, and a `register_exception` key in the local policy file or a local settings write is dropped. Only `observe_allowed: true` counts; there is no `enabled` alias.

What this does and does not promise. On the extension's device gates a pause, `apps` and a local observe mode cannot skip a register-matched page. The page-world config is controlled by the page (a page could already forge `consented`, `apps` and `paused` there), so the isolated-world relay's own gate is the part a page cannot change. The Python capture proxy and `shield_claude_hook` rely on the signed `apps` lock and the mode floor above.

### Blocked apps (`blocked_apps`)

"Block this app" is a separate, additive policy field. `apps: {name: false}` keeps its meaning (not checked); it is
never a block.

- **Policy.** `document.policy.blocked_apps` is a sorted array of app names, each a key of the same policy's
  `apps`, at most 50, and `"blocked_apps"` is in `document.locked`. Absent means no block; Coriqo never sends `[]`.
  A newer version without the field lifts the block. A device reads the field only from a signed, locked policy
  (a local file can never set it) and ignores what it cannot read: not a list, names that are not strings of 1 to 64
  characters or not keys of `apps`, duplicates. Nothing readable left means no block.
- **Enforcement.** The Mac's capture proxy refuses every write to a blocked app's hosts (chat, model-API, uploads, anything but a read) with a 403 and
  the words "Your workspace administrator blocked this app", whatever the mode, whatever `apps` says for it and
  whether or not the person paused anything. GET, HEAD and OPTIONS still pass, and so do a few exact sign-in routes (such as `/oauth/token`, `/api/auth/callback`, `/login`) and the usage paths, each only with a small body (8 KB at most) and no file content type; a nested path never matches. The record is a `desktop.verdict.denied` row with
  `flag:blocked_app`: the app and the host, never the message. The browser extension, when it works from Shield's
  policy (paired with Shield on the Mac), refuses chat sends and file uploads in the page and shows a card with the same words.
- **Capability.** The Mac's checkpoint `shield` block carries `"capabilities": ["blocked_apps"]` (an array of up
  to 8 strings matching `^[a-z][a-z0-9_]{0,39}$`) only while that build enforces the above: the capture proxy is running and this Mac's traffic goes through it. Every reason the protection check gives must be a known harmless one (`policy_monitor_only`, `no_apps_enabled`); an unknown reason means not enforcing. Otherwise the key is absent and the checkpoint is exactly what it was before. The ack names follow the same check, at queue time and again at send time. Coriqo orders a block only
  for a computer that reports it. The browser extension on its own sends no checkpoint and no capability.
- **Acknowledgement.** When the applied policy carries `blocked_apps`, `stop_ack` gains `blocked_apps`: the
  names this Mac enforces now, sorted, de-duplicated, 1 to 64 characters each, at most 50. It is omitted when the
  applied policy blocks nothing. The names are fixed with the batch when it is queued, so a resend is identical. A new
  version that adds or removes names is a new version and is acknowledged again; the same version is never
  acknowledged twice, restarts included. Everything above for `stop_ack` still holds.

- **What this build can refuse.** Each surface refuses only what it can see, and the acknowledgement claims only what the
  Mac itself enforces.
  - *Mac capture proxy:* `claude`, `chatgpt`, `github_copilot`, `mistral`, `deepseek`, `groq`, `openrouter`,
    `together`, `gemini_api` and `azure_openai`. It refuses every write and every WebSocket (an upgrade request, and any
    message on a socket already open, which is dropped and the connection closed). Only a few exact sign-in routes and
    one usage route pass as writes, and only with a small body, a clean path (no dot segments, encoded slashes, empty
    segments) and never a chat path.
  - *Browser extension* (when paired with Shield): `claude`, `chatgpt`, `gemini` and `copilot`. It stops the message box
    and the send button, and picked, dropped and pasted files. In the page, while the app is blocked, it refuses every
    write (fetch, XHR and `sendBeacon`, one rule) except a few exact sign-in routes with no body or a small text
    body; reads still load. A body that is not text, a chat route (Gemini's batch RPC included) or a path that could
    be read two ways is refused. WebSockets are refused in the page and in same-origin frames.
    **Browser-side enforcement is best effort.** It cannot reach page scripts that got a clean browser function before
    the extension ran, other extension contexts, a cross-origin frame, or a browser profile without the extension. The
    Mac proxy is the stronger control, because it sees the traffic whatever the page does.
    The Mac cannot check that the extension is installed, so it never claims it.
  - *In-process guard* (`shield_guard.check` and `check_raw`): refuses in any mode when the caller names the app
    (`app=`). A call with no app name cannot be matched and is not refused.
  - `stop_ack.blocked_apps` lists only the names in the proxy list above. A blocked name outside it (for example `gemini`
    or `copilot`) is left out, and Coriqo shows that block as Not acknowledged.

```json
"stop_ack": {"policy_version": 12, "applied_at": "2026-12-16T10:00:00Z", "blocked_apps": ["chatgpt", "claude"]}
```
