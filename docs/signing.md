# Signing the Shield installers

The build (`scripts/build_shield_standalone.py`) signs only when the environment names the
identities; without them it builds unsigned, as every pull request build does. In CI,
`v*` tag builds and manual runs on `main` use the GitHub environment **`release-signing`**,
which holds everything below. Pull requests and other branches never get it: a branch
could change the build script and have anything signed as Coriqo.

| What | Signed with | Why it matters |
|---|---|---|
| macOS program (every Mach-O file, hardened runtime) | Developer ID Application | notarization needs it; EDR tools trust it |
| macOS `.pkg` | Developer ID Installer, then notarized and stapled | Intune for Mac needs a signed pkg; Gatekeeper |
| Windows `byoai-shield.exe`, tray app | Azure Trusted Signing | SmartScreen, Defender and EDR reputation |
| Windows `setup.exe` (and its uninstaller), `.msi` | Azure Trusted Signing | the same, and Intune/GPO policies that require signed packages |

## 1. Apple (macOS)

1. Join the Apple Developer Program as an **organization** (needs a D-U-N-S number;
   $99/year). The certificates then name Coriqo, not a person.
2. In Certificates, IDs & Profiles create a **Developer ID Application** and a
   **Developer ID Installer** certificate (Account Holder role). Install both in your
   Mac's keychain, select both with their private keys in Keychain Access, and export
   them as one `.p12` with a strong password.
3. In App Store Connect > Users and Access > Integrations, create a **Team API key**
   with the Developer role. Download the `.p8` (once only) and note its Key ID and the
   Issuer ID.
4. In GitHub: Settings > Environments > `release-signing` (create it). Protect it:
   **Required reviewers** (you), so every signing run waits for your approval, and
   **Deployment branches and tags**: *Selected*, the branch `main` and the tag pattern
   `v*`. Protect `main` and add a tag ruleset for `v*` so only admins can push them. Add:

| Kind | Name | Value |
|---|---|---|
| secret | `MAC_CERTS_P12` | `base64 -i certs.p12` |
| secret | `MAC_CERTS_PASSWORD` | the `.p12` password |
| secret | `NOTARY_KEY_P8` | `base64 -i AuthKey_XXXX.p8` |
| variable | `MAC_SIGN_APP` | `Developer ID Application: Coriqo … (TEAMID)` |
| variable | `MAC_SIGN_INSTALLER` | `Developer ID Installer: Coriqo … (TEAMID)` |
| variable | `NOTARY_KEY_ID` | the key ID |
| variable | `NOTARY_ISSUER` | the issuer ID |

Exact identity names: `security find-identity -v` on the Mac where they are installed.

## 2. Microsoft (Windows): Azure Trusted Signing

Trusted Signing (about $10/month) issues short-lived certificates in Azure, so there is
no key file to keep or leak, and its certificates get SmartScreen reputation like an EV
certificate.

1. In an Azure subscription, create a **Trusted Signing account** (Coriqo's region,
   e.g. East US: endpoint `https://eus.codesigning.azure.net/`).
2. Complete **identity validation** for the organization (Coriqo's legal name and
   address; takes days). Then create a **Public Trust** certificate profile.
3. Create an app registration (Microsoft Entra ID) for GitHub, add a **federated
   credential** for this repository with entity type *Environment* and name
   `release-signing` (the subject `repo:coriqo/byoai-runtime:environment:release-signing`,
   which the environment's branch and tag rules above already limit), and give it the **Trusted Signing Certificate Profile Signer** role
   on the Trusted Signing account. No client secret is created: GitHub signs in with OIDC.
4. Add to the `release-signing` environment (all variables, none secret):

| Name | Value |
|---|---|
| `AZURE_CLIENT_ID` | the app registration's client ID |
| `AZURE_TENANT_ID` | the tenant ID |
| `AZURE_SUBSCRIPTION_ID` | the subscription ID |
| `TS_ENDPOINT` | e.g. `https://eus.codesigning.azure.net/` |
| `TS_ACCOUNT` | the Trusted Signing account name |
| `TS_PROFILE` | the certificate profile name |

## 3. Turn it on

Once both are set up, set the repository variable `SHIELD_REQUIRE_SIGNING=1`
(Settings > Secrets and variables > Actions > Variables). A tag build then fails instead
of drafting an unsigned release. To try signing before a release, run the workflow by
hand on `main` (Actions > Shield standalone installers > Run workflow): it signs and
checks the signatures, and drafts nothing. On any other branch it builds unsigned.

## Locally

The same environment variables sign a local build: `SHIELD_MAC_SIGN_APP`,
`SHIELD_MAC_SIGN_INSTALLER`, `SHIELD_NOTARY_KEY` (path to the `.p8`),
`SHIELD_NOTARY_KEY_ID`, `SHIELD_NOTARY_ISSUER`; on Windows `SHIELD_TS_ENDPOINT`,
`SHIELD_TS_ACCOUNT`, `SHIELD_TS_PROFILE` after `az login` and
`dotnet tool install -g sign --prerelease`. `SHIELD_MAC_SIGN_APP=-` signs ad hoc, which
tests the hardened runtime on your Mac without a certificate.
