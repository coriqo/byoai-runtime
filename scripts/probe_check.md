# Checking the four account probes live

Each shipped probe in `src/byoai/browser_extension/account-probes.json` is `"verified": false`. It stays that way until
you have confirmed, on the live site, that it reads what it says it reads. Do this yourself in your own browser, with
your own accounts. Never paste an email address, token or organisation id anywhere outside your own DevTools.

How a row is decided (`shield-accounts.js`), so you know what to compare:
- `work` needs an organisation id in the policy's `work_tenant_ids`, or a work plan the page states (and not someone
  else's organisation or domain), or an email on a domain in `work_domains`.
- `personal` is set only when the email is on a consumer domain (gmail.com, outlook.com, hotmail.com, yahoo.com,
  icloud.com, proton.me, aol.com). A free plan alone gives `unknown`, never `personal`.
- Anything else is `unknown`. The plan class comes from the probe's `plan_classes` table.

## Common steps for every probe

1. Open the site signed in, then open DevTools (Network and Console tabs).
2. Find the account value the probe reads (below) and note what it looks like. Look only; do not copy it.
3. In the extension's service worker console run
   `(await chrome.storage.local.get('account_rows')).account_rows`
   after reloading the site and waiting 5 seconds.
4. Compare the row with what the page shows. Check: `account_kind`, `plan_class`, `org_match`, that `probe_id` is the app.
5. Confirm the row holds no email, domain, organisation id or cookie value (it has exactly seven fields).
6. Repeat with a second kind of account if you have one (work and personal). One account is not enough to verify.

## Claude (`claude`)

- Reads: a same-origin GET of `/api/account` on claude.ai with your sign-in; the fields `email_address`, the plan at
  `memberships[0].organization.billing_type` and the organisation at `memberships[0].organization.uuid`.
- Check: Network tab, filter `account`, reload; open the response. Does the JSON have those three paths? Is the plan
  value one of the keys in the probe's `plans` (`enterprise`, `team`, `free`, `pro`, `max`)? If the plan value is
  different (for example another word for a paid plan), the class will be `unknown`.
- Compare: a personal account gives `personal` with a consumer email; a work account gives `work` with a work plan.

## ChatGPT (`chatgpt`)

- Reads: a same-origin GET of `/backend-api/me`; `email`, `plan_type` and `orgs.data[0].id`.
- Check: Network tab, filter `me`, reload; open the response. Do those paths exist? Is `plan_type` one of the probe's
  `plans` keys (`enterprise`, `team`, `business`, `free`, `plus`, `pro`)? The account may need a sign-in token the page
  adds itself; if the request returns 401 for the reader, the row will be `unknown` and the probe is not verified.
- Compare: as above, with a work seat and a personal sign-in.

## Gemini (`gemini`)

- Reads: the attribute `aria-label` on the element matching `a[aria-label^="Google Account"]`. The reader takes an email
  in it as the email, otherwise the text as the plan label.
- Check: Elements tab, search the selector. Does exactly the signed-in account link match? What does its `aria-label` say?
- Compare: a personal Google account should show a consumer email domain; a workspace account usually a company domain,
  which only counts as work when listed in `work_domains`. The plan labels in the probe (`workspace`, `free`,
  `advanced`) may not appear in this attribute at all; if not, expect `plan_class: unknown`.

## Copilot (`copilot`)

- Reads: the attribute `data-account-type` on the first element matching `[data-account-type]`.
- Check: Elements tab, search `data-account-type` on copilot.microsoft.com and on m365.cloud.microsoft. Does the
  attribute exist at all, and what values does it take? The probe expects `m365`, `entra`, `msa` or `free`.
- Compare: personal Microsoft account against a work account. If the attribute is missing, the probe cannot work and
  must be rewritten before it can be verified.

## When a probe does not match

Do not flip `verified`. Change the probe's `source` or tables (or ask for a different source kind), add a fixture test
for the new shape, and check again.

## Flipping `verified`

Only after steps 1 to 6 above hold for that app on at least one work and one personal account:

1. In `account-probes.json` set that one probe's `"verified": true`.
2. The test `test_probe_data_is_valid_and_unverified` in `tests/integrations/test_shield_ext_accounts.py` asserts every
   probe is unverified. Change it to allow the probes you have verified, by name, and keep it failing for the rest.
3. Add a line to `docs/extension-receipts.md` or the release note naming which app was checked, when, and by whom.
4. A probe in a policy sent from an administrator can never claim `verified`; only this shipped file can.
