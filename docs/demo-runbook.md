# Demo runbook: five scenarios

Steps you can follow in your own browser, with your own accounts. Nothing here needs a script that signs in for you.
Run each scenario once and write down what you saw; "Expected" is what this branch is built to do, and a line marked
**not built** is a gap, not a failure.

## Before you start

1. Load the extension unpacked from `src/byoai/browser_extension` (`chrome://extensions`, Developer mode, Load unpacked).
2. Open its welcome page and agree. Nothing is checked until you do.
3. Optional, for scenarios 3 and 4: run the Shield desktop app on this computer (`byoai-shield`) and pair the extension
   with it from the popup.
4. Optional, for the Coriqo columns: connect this browser to a Coriqo workspace from the popup and leave *Share daily
   counts* ticked. Uploads happen at most once an hour; to see one sooner, open the popup and use its refresh/send
   control if present, or wait.
5. Open the extension's service worker console for the checks below: `chrome://extensions`, the extension's
   *service worker* link.

The shipped account checks are marked `verified: false`. A result below is a best-effort reading until
`scripts/probe_check.md` has been done for that app.

## 1. Personal account, no single sign-on

Steps:
1. Sign in to ChatGPT (or Claude, Gemini, Copilot) with a personal account whose email is on a consumer domain
   (gmail.com, outlook.com, hotmail.com, yahoo.com, icloud.com, proton.me or aol.com).
2. Reload the page and wait about 5 seconds for the account check.
3. In the service worker console run `(await chrome.storage.local.get('account_rows')).account_rows` .

Expected:
- A row for that app with `account_kind: "personal"`, a `plan_class`, `org_match: false` and `probe_verified: false`.
  No email, domain or organisation id appears anywhere in it.
- With a policy that has `on_personal_account: {"chatgpt": "warn"}` (set it in the policy file or from Coriqo, locked),
  one line appears at the top of the page: "This looks like a personal account; your organisation uses a work account
  for ChatGPT." Dismiss hides it until tomorrow. Your message is never touched.
- With a work account, or when the check cannot tell (`unknown`), no line appears.
- In Coriqo (connected, sharing on): the browser's upload carries the same row, and nothing else about the account.
  **Not built:** attributing the event to a named user, and the admin view per user.

## 2. Customer details pasted into ChatGPT

Steps:
1. Make sure Shield's mode is *redact* (the default).
2. In ChatGPT, paste a made-up record, for example: `Jane Roe, jane.roe@example.com, card 4111 1111 1111 1111`, and send.
3. Open the popup, then *See all activity*.
4. In the service worker console run `(await chrome.storage.local.get('local_receipts')).local_receipts`.

Expected:
- The message that reached ChatGPT shows `[EMAIL_1]` and a card placeholder, not the values.
- The popup counts one message checked and the details replaced; the dashboard lists the rule names (for example
  `pii:emails`), the length, and no text.
- `local_receipts` holds a new entry of kind `redact` with the app, rule names, tier, character count and a signature.
  It holds no message text.
- With a secret (a made-up key such as `sk-ant-` followed by 30 letters) the send is stopped, a notice says so and the
  receipt kind is `block`.

## 3. A desktop app or other tool that is not a browser

Needs the Shield desktop app and its proxy in use for that app.

Steps:
1. Start the proxy (`byoai-shield`) and route the app through it as described in CONFIGURATION.md (Shield section).
2. Use the app for one request.
3. Open Shield's screen, Applications and the feed.

Expected:
- A row for the request showing the app, host and model when the request states it; or
- an honest "not covered" row when the app cannot be routed through the proxy. Shield never calls an app compliant.
- The browser extension alone shows nothing for this scenario; it only sees the covered sites.

## 4. An agent calls an external tool

Needs the Shield desktop app with its MCP interposer in front of the server.

Steps:
1. Configure the interposer around one MCP server (CONFIGURATION.md, Shield MCP section).
2. Have the agent call one tool.
3. Open Shield's feed.

Expected:
- A row with the server name and the tool name, and, for a result, the size and hash of the answer, never its text.
- The row is part of the sealed record: `coriqo-verify <ledger>` reports it verified.

## 5. Proof that a block happened, without the desktop app

Steps:
1. With only the extension, connected on its own to a Coriqo workspace (or just local), cause one block as in scenario 2.
2. In the service worker console run
   `copy(JSON.stringify((await chrome.storage.local.get('local_receipts')).local_receipts))` and paste into
   `receipts.json`.
3. Get the browser's public key: `await BrowserKey.publicKeyHex()` in the same console.
4. On any computer with this repo installed run:
   `byoai-verify receipts receipts.json --pub <that hex>`
   If the file does not start at seq 0 add `--expect-first-seq <first seq>`.

Expected:
- `OK: <n> receipts verify (head ...)` and exit status 0. Change one character inside the file and run it again: you get
  `FAIL: first failing seq <n> ...` and exit status 1.
- The receipts show that this browser recorded the decision. They do not show that no other browser, profile or app was used.

## What to write down

For each scenario: pass, fail or not built; the exact text of anything unexpected; the extension version from the popup.
