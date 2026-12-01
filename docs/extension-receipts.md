# Extension receipts

When the browser extension blocks, redacts or warns about a message, it writes
a signed receipt. Anyone holding the browser's public key can check a set of
receipts offline with `byoai.recorder.receipts_verify.verify_receipts`.

## What a receipt proves, and what it does not

A receipt proves that **an enrolled browser recorded this decision**. It does
not prove that the user could not get around it. The browser key lives in a
browser the user controls: the user can disable the extension, use another
browser or profile, or use an app the extension does not cover, and none of
that produces a receipt. Read receipts as evidence of what the extension saw
and did, not as evidence that nothing else happened.

## Fields

A receipt is a JSON object with exactly these fields. Any other field,
including any field holding message text, makes the receipt invalid.

| Field | Type | Rule |
|---|---|---|
| `v` | integer | `1` (not `true`, not `1.0`) |
| `kind` | string | `block`, `redact`, `warn_sent`, `warn_cancelled` or `gap` |
| `app` | string | identifier: `[a-z0-9][a-z0-9._-]{0,63}` |
| `at` | integer | milliseconds since the Unix epoch, `0 <= at < 2^53` |
| `rule_ids` | list of identifiers | at most 64 |
| `tier` | string | identifier |
| `chars` | integer | length of the checked input; on a `gap`, the count of receipts it covers |
| `policy_hash` | string | 64 lowercase hex, or `default` |
| `ext_version` | string | dotted numbers, e.g. `0.12.0` |
| `browser_key_id` | string | `"bk_" + hex(SHA256(raw_public_key))[0:16]` |
| `seq` | integer | position in this browser's chain, `0 <= seq < 2^53` |
| `prev` | string | 64 lowercase hex, see below |
| `sig` | string | 128 lowercase hex: the raw 64-byte Ed25519 signature |

A `gap` receipt has `app: "none"`, `tier: "none"` and an empty `rule_ids`.

## Bytes and signature

This adds no new byte format. It reuses the frozen rules in
[seal-format.md](seal-format.md):

- **Signed bytes** are `C(receipt without "sig")`, where `C` is the RFC 8785
  canonical JSON of §3. This is the same rule a checkpoint uses (§6.3).
- **Signature** is Ed25519 (§6.2), checked with `keys.DeviceKey.verify`. On the
  wire the 64 signature bytes are written as lowercase hex instead of
  `"ed25519:" + base64`. The verifier converts the hex to the §6.2 form and
  checks the same bytes with the same function.
- **`prev`** is `hex(SHA256(signed bytes of the previous receipt))`, bare hex
  as for Merkle hashes (§2). The first receipt of a chain (`seq` 0) has
  `prev` = 64 zeros.

## Chain rules

One browser key makes one chain. The verifier rejects the set unless:

1. Every row has the exact field set and types above.
2. A pinned public key is given, every `browser_key_id` equals the id derived
   from it, and every signature checks against it. With no key nothing can be
   checked, so the result is always `ok=False`. With `require_pinned=True` the
   reason says the pinned key is missing.
3. `seq` increases by exactly one from row to row, and each `prev` equals the
   hash of the row before it. No `seq` and no signature appears twice.
4. A hole in `seq` is allowed only where a signed `gap` receipt fills it: a gap
   with `chars = n` at `seq = s` covers seqs `s-n .. s-1`, and its `prev` is the
   hash of the last receipt kept before the hole.
5. The chain must be anchored. If it starts at `seq > 0`, the caller must pass
   `expect_first_seq`; without it the result is `ok=False`, so dropping the
   front of a chain cannot verify by accident. With it, the chain must start
   there (a gap at the start counts from `s - n`).
6. If `expect_head` is given, the hash of the last row equals it. This catches
   a cut-off tail. Without it, dropping the newest receipts cannot be detected.

The verifier never raises. Bad input of any kind (wrong types, huge numbers,
missing fields, non-object rows) gives `ok=False` with reasons.

## Limits

- A later segment that is anchored with `expect_first_seq` verifies on its own.
  Its first `prev` cannot be checked without the earlier rows, so the caller
  should verify it together with the rows before it when it has them.
- Without `expect_head`, a missing tail is not detected.
- A browser that clears its extension storage starts a new chain at seq 0 with the genesis `prev`, and nothing in the
  receipts marks the reset. Only the receiver can catch it: Coriqo keeps the latest head and seq it saw for each
  browser key and verifies each new batch with `expect_head` and `expect_first_seq` set from that. A chain that
  restarts at seq 0 after the receiver has seen a higher seq is a reset, and is reported as one.
- When the local store reaches its cap, all stored receipts fold into one signed `gap` receipt. If the gap covers
  seq 0 onward it carries the genesis `prev`; a later fold carries the hash of the last folded row.
- The `browser_key_id` is 64 bits of the key hash. It names the key; the
  signature check against the pinned key is what binds a receipt to it.

## Account state in the upload

When sharing is on, each upload also carries the latest account row per app (at most four): account kind (work,
personal or unknown) and plan class, plus whether the app matched the work org and the probe result. It never contains
an email address, a domain or an org id. These rows are current state, not a log: they are resent with each upload and
never acknowledged, and a refused `accounts` part is held back for an hour without affecting counts or receipts.
Turning sharing off, withdrawing consent, disconnecting or linking again stops them and clears the stored rows.

## Rekor anchors

A browser with no Shield app on the computer can anchor the head of its receipt chain in Sigstore's public Rekor log
(`rekor.sigstore.dev`), so a later reader can check that the receipts up to that point existed by the log's time and
were not rewritten after. With the Shield app present the extension never anchors; Shield anchors its own seal chain
([seal-format.md](seal-format.md) §10.4).

**When.** Off until the person turns on *Timestamp receipts in Sigstore's public log* on the Settings page. That click
asks for the optional host permission `https://rekor.sigstore.dev/*`; it is never asked for at install, and turning the
switch off gives the permission back. An administrator can force it on with the managed key `rekor_anchor: "on"` (the person still allows the permission once in Settings, as Chrome policy cannot grant it) or off with `rekor_anchor: "off"`
(the switch is then hidden). While on, an hourly alarm checks and anchors at most once every 24 hours, only when the
chain's newest `seq` is higher than the last anchored one, only while capture is on, and only while no Shield app
answers or was ever paired. A failure is retried after 1, 2, 4 ... minutes, up to 6 hours apart, and never blocks
anything else.

**Head.** The extension builds one object for the newest stored receipt:

```json
{"kind": "byoai.receipt_head.v1", "device_id": "dev_...", "seq": 41,
 "head_hash": "<64 hex>", "at": 1764400100000, "sig": "ed25519:<base64>"}
```

- `device_id` is derived from the browser's public key exactly as `byoai.recorder.keys.derive_device_id` does
  (`"dev_"` + the first 26 characters of base32 of `SHA256(raw public key)`, no padding).
- `seq` is the newest receipt's `seq`; `head_hash` is `hex(SHA256(its signed bytes))`, the value the next receipt's
  `prev` would carry. `at` is milliseconds since the Unix epoch, from the browser's clock.
- The head's 32 bytes are `SHA256(C(head without "sig"))` (`receipts_verify.receipt_head_subject`). The browser key
  signs those 32 bytes; `sig` is in the §6.2 encoding (`"ed25519:" + base64`).

**Log entry.** The 32 bytes are anchored exactly as a Shield checkpoint is (seal-format §10.4): a `hashedrekord`
entry with `sha256` of the 32 bytes, a DER ECDSA P-256/SHA-256 signature over them by the browser's anchor key, and
that anchor public key. Nothing else goes to the log: no device id, seq, hash, time, site or count. The anchor key is
a separate non-extractable WebCrypto ECDSA P-256 key kept in the extension's IndexedDB (`byoai-rekor-anchor-key`).
The browser's Ed25519 key binds it with the §10.4 statement
`"byoai-rekor-anchor-key-v1\n" || device_id || "\n" || hex(sha256(anchor SPKI DER))`. A `409 Conflict` from the log is
handled as in §10.4.

**Stored anchor.** Kept in `chrome.storage.local` `receipt_anchors` (the newest 60):

```json
{"type": "rekor_hashedrekord_v1", "head": {<head>}, "binding": {<binding>}, "rekor": {<as in §10.4>}}
```

Turning capture off, or linking the browser to a Coriqo workspace again (which starts a new receipt chain), removes the
stored anchors with the receipts. A browser linked to Coriqo that shares daily counts also sends the anchors it has
not sent yet (at most 5 per upload) as `receipt_anchors` next to the receipts. If Coriqo refuses that part, anchors are
held back for 24 hours and the rest of the upload goes without them.

**Verification** (`receipts_verify.verify_receipt_anchor`, and `verify_receipts(..., rekor_anchors=[...])`; offline,
never raises). With the browser's public key pinned, an anchor verifies only when:

1. the head has exactly the fields above, `kind` is `byoai.receipt_head.v1`, and `device_id` is the one derived from
   the pinned key;
2. `sig` verifies with the pinned key over the head's 32 bytes;
3. the Rekor entry passes every §10.4 check against the pinned Rekor key (default: the shipped public-good key):
   `logID`, signed entry timestamp, inclusion proof, the log's signed checkpoint, `data.hash = sha256(32 bytes)`, and
   the entry signature over the 32 bytes with the entry's key;
4. the binding is signed by the pinned key and names the entry's key.

`verify_receipts` then checks each anchor against the rows given. Every anchor passed must verify. An anchor whose
`seq` is a row must have that row's hash, or the chain was rewritten after it was anchored. An anchor whose `seq` is
past the last row means the tail was cut off; both fail. An anchor for a seq that is not among the rows (an earlier,
already dropped segment, or rows later folded into a `gap`) neither passes nor fails. `anchored` in the result counts
the anchors that verify and match a row. With `require_rekor=True` the result fails unless that count is at least
one; without it a missing anchor is not a finding. Pass only the anchors of the chain being checked.

What an anchor adds: the receipts up to the anchored head existed at the log's `integratedTime`, so they cannot have
been rewritten later without the anchor failing. It does not prove the browser's clock (`at`) was right, and, like the
receipts, it says nothing about what happened outside the extension.

## Checking receipts from a file

`byoai-verify receipts` (the same command as `coriqo-verify receipts`) checks a JSON file of receipts: either a list of
receipts, or an object with a `receipts` list. It runs `verify_receipts` with the key pinned.

**Getting the file.** The extension's Settings page has *Receipts → Download*. It saves
`coriqo-receipts-<date>.json`: `{"kind": "byoai.extension_receipts.v1", "browser_public_key": <hex>, "receipts": [...],
"rekor_anchors": [...]}` (`rekor_anchors` only when there are some). The verifier ignores `kind` and
`browser_public_key`; that key is there for convenience only. A file can carry any key, so pass `--pub` a key obtained
separately (for example from Coriqo, which received it when the browser linked), not one read from the file.

```
byoai-verify receipts receipts.json --pub <64 hex characters> [--expect-first-seq N] [--expect-head HEX]
                      [--rekor-key PEM] [--require-rekor]
```

**What an anchor list can and cannot prove.** A verified anchor whose `seq` is a receipt in the chain must match
that receipt, and one past the chain's end is a cut-off tail; both are findings. An anchor whose `seq` is no longer a
receipt (dropped from the start, or folded into a signed gap, which the extension does honestly when unsent receipts
fill its store) proves nothing about the receipts supplied and is listed in `uncovered_anchor_seqs`, not failed. An
anchor inside the chain that no receipt or gap covers is a finding. The anchors checked are the ones supplied with the
receipts, and whoever supplies them can leave one out. To catch a chain rewritten after it was anchored, take the
anchors from an independent source: the copy Coriqo received, or the Rekor log searched by the browser's anchor key.

When the file is an object, its optional `rekor_anchors` list is checked as in "Rekor anchors" above, against the
Rekor key in the `--rekor-key` PEM file (default: the shipped public-good key). `--require-rekor` fails unless at least
one anchor verifies and matches a receipt. On success the line adds `, <n> Rekor anchor(s) verify` when there are any.

`--pub` is the browser's public key as 64 hex characters (the extension's `public_key_hex`); base64 is accepted too.
It prints `OK: <n> receipts verify` and exits 0, or `FAIL: first failing seq <n> (row <i>): <reason>` and exits 1.
A chain that does not verify, including bad receipt data, exits 1. A file that cannot be read, a bad key, bad usage and `--help` print a message and exit 2, because nothing was verified; the command never raises. Pass
`--expect-first-seq` when the file does not start at seq 0, and `--expect-head` (the hash of the newest receipt) to catch
a cut-off tail. Chain rules 1 to 6 above apply unchanged.

## What the extension holds locally

Receipts are kept in the extension's local storage (at most 500; a full store folds into one signed `gap` receipt) and
upload with the daily counts only while *Share daily counts* is on. Turning capture off removes them and the next one
starts a new chain at seq 0. Receipts made while sharing was off are folded into a single `gap` so none is uploaded.
