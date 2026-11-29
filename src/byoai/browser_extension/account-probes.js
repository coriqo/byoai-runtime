// GENERATED from account-probes.json (tests fail if they differ). Loaded as a content script in the isolated world,
// so no web page can read it and the manifest exposes nothing to websites.
;(function (root) {
  root.__shieldAccountProbes = {
  "probes": [
    {
      "id": "claude",
      "hosts": [
        "claude.ai"
      ],
      "verified": false,
      "source": {
        "kind": "page_json",
        "path": "/api/account",
        "email": "email_address",
        "plan": "memberships[0].organization.billing_type",
        "org": "memberships[0].organization.uuid"
      },
      "plans": {
        "enterprise": "work",
        "team": "work",
        "free": "personal",
        "pro": "personal",
        "max": "personal"
      },
      "plan_classes": {
        "enterprise": "enterprise",
        "team": "team",
        "free": "free",
        "pro": "paid",
        "max": "paid"
      }
    },
    {
      "id": "chatgpt",
      "hosts": [
        "chatgpt.com",
        "chat.openai.com"
      ],
      "verified": false,
      "source": {
        "kind": "page_json",
        "path": "/backend-api/me",
        "email": "email",
        "plan": "plan_type",
        "org": "orgs.data[0].id"
      },
      "plans": {
        "enterprise": "work",
        "team": "work",
        "business": "work",
        "free": "personal",
        "plus": "personal",
        "pro": "personal"
      },
      "plan_classes": {
        "enterprise": "enterprise",
        "team": "team",
        "business": "team",
        "free": "free",
        "plus": "paid",
        "pro": "paid"
      }
    },
    {
      "id": "gemini",
      "hosts": [
        "gemini.google.com"
      ],
      "verified": false,
      "source": {
        "kind": "dom",
        "selector": "a[aria-label^=\"Google Account\"]",
        "attr": "aria-label"
      },
      "plans": {
        "workspace": "work",
        "free": "personal",
        "advanced": "personal"
      },
      "plan_classes": {
        "workspace": "enterprise",
        "free": "free",
        "advanced": "paid"
      }
    },
    {
      "id": "copilot",
      "hosts": [
        "copilot.microsoft.com",
        "m365.cloud.microsoft"
      ],
      "verified": false,
      "source": {
        "kind": "dom",
        "selector": "[data-account-type]",
        "attr": "data-account-type"
      },
      "plans": {
        "m365": "work",
        "entra": "work",
        "msa": "personal",
        "free": "personal"
      },
      "plan_classes": {
        "m365": "enterprise",
        "entra": "enterprise",
        "msa": "free",
        "free": "free"
      }
    }
  ]
}
})(typeof window !== 'undefined' ? window : globalThis)
