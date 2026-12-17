# Coriqo Shield: MDM files

Ready-made files for deploying Shield with Intune, Jamf, Kandji, Group Policy or an RMM tool.
Push the installer (`.pkg` / `.msi`, see `CONFIGURATION.md`, "Deploying Shield with an MDM")
together with the files below. Nobody on the computer has to click anything.

## macOS (`macos/`)

| Profile | What it does | Edit before upload |
|---|---|---|
| `coriqo-shield-enrolment.mobileconfig` | Enrolment token and server address (`com.coriqo.shield`), and opens the menu bar app at login (`com.coriqo.shield.app`) | Replace `REPLACE_WITH_ENROL_TOKEN`; change `ServerUrl` only for a private Coriqo server. Optional: set `RequireAccount` to `<true/>` (see "Require an account") |
| `coriqo-shield-login-items.mobileconfig` | Marks Shield's login items as managed (macOS 13+): no "background item added" notice, and users cannot switch them off | Nothing |
| `coriqo-shield-browser-extension.mobileconfig` | Force-installs the Shield extension in Chrome and Edge | Nothing |

- **Jamf Pro:** Computers > Configuration Profiles > Upload.
- **Kandji:** Library > Custom Profile.
- **Intune:** Devices > macOS > Configuration > Create > Templates > Custom, then upload the file. Intune for Mac also needs the installer signed (`docs/signing.md`).

The enrolment profile holds a secret, so scope it to your computers only, and revoke the
token in Coriqo if the profile leaks. The extension profile needs the Chrome Web Store
listing to be published. Until then, use the self-hosted `update_url` described in
`docs/msp-zero-touch.md`. When the installers are signed, you can add a `TeamIdentifier`
rule (your Apple team ID) to the login-items profile, so it also covers any later Shield
login item.

## Windows (`windows/`)

The settings reach Shield through `HKLM\SOFTWARE\Policies\Coriqo\Shield` (`EnrolToken`,
`ServerUrl`, `RequireAccount`). The `.msi` sets only the first two. Use whichever of these suits your tool. You need only one:

| Option | Use with |
|---|---|
| `msiexec /i CoriqoShield-<ver>-windows-x64.msi /qn ENROL_TOKEN=<token>` | Intune line-of-business app, SCCM, RMM tools: one step for install and enrolment |
| `Coriqo.admx` + `en-US/Coriqo.adml` | Group Policy (copy both files to the PolicyDefinitions store) or Intune (Devices > Configuration > Import ADMX, then a profile from *Imported Administrative templates*) |
| `intune-set-enrolment.ps1` | Intune platform script (run as SYSTEM, 64-bit) or any RMM tool's script runner |

For the browser extension on Windows, use Chrome's and Edge's own policy templates
(`ExtensionSettings`, or Intune's settings catalog). The registry form is in
`docs/msp-zero-touch.md`.

## Require an account

`RequireAccount` (off by default) makes connecting Shield to Coriqo a requirement instead of
an offer. Shield's connect page then has no Skip, and the menu bar or tray app opens that
page once each time it starts until the computer is connected.

- **With a token:** Shield connects by itself at login, and the person only sees the page if
  that has not happened about 3 minutes after the app starts.
- **Without a token:** leave out `EnrolToken` (in the profile, delete the key and its
  `REPLACE_WITH_ENROL_TOKEN` string; in the Intune script, set `$Token` to `''`). Each person
  signs in to Coriqo. If you run your own Coriqo server, set `ServerUrl`: the sign-in uses it.
- **Keep the setting in place** after the token is used. Remove only `EnrolToken`.
- **What it stops:** only AI tools that check with Shield first can be held until the person
  connects. Other AI tools keep working, and Shield keeps its record on the computer either way.
- **Offline:** a computer that is already connected is never held because it can't reach Coriqo.
- It does not check which workspace the person joins. To pin that, set
  `BYOAI_CORIQO_LINK_WORKSPACES` (see `CONFIGURATION.md`).

`byoai-shield doctor` shows whether the setting is on, and why if Shield is ignoring it.

## The capture certificate: nothing to push

On Windows the installer creates the capture proxy's certificate itself and trusts it for
the whole computer, so there's no prompt and no certificate profile to push. Each
computer gets its own certificate (in `C:\Program Files\Coriqo Shield\capture-ca`,
which only administrators can change), and that certificate carries X.509 **name constraints**: it can only vouch for the AI services
Shield reads (`openai.com`, `anthropic.com`, `claude.ai`, …) and never for an IP address. It also works only for TLS server certificates, both in the
certificate itself and on its Root-store entry, so it can't sign code or email.
A copy of its key cannot be used to intercept banking, mail or any other site. CI checks
this against Windows' own certificate chain engine on every build. Uninstalling removes
the certificate from the Root store.

Some security teams want to list the certificate in advance. Its subject is
`CN=Coriqo Shield (this computer, AI hosts only), O=Coriqo Shield`, and it is different
on every computer. If your TLS-inspection or EDR product flags new root certificates,
allow that subject.

macOS does not use the capture proxy yet, so there's no certificate to trust there.
