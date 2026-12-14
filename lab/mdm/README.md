# Shield MDM test lab

A way to test Shield's MDM rollout on one Mac before any customer tenant: the same
profiles, registry values and installers Jamf, Kandji, Intune or Group Policy would push,
against the local Coriqo (`docker compose` in the coriqo repo, `http://localhost:5173`).

| Level | Tests | Needs |
|---|---|---|
| **1. No MDM** | `byoai-shield enrol` reading the managed preference an MDM leaves; the device appearing in Coriqo | This Mac, sudo, an enrolment token |
| **2a. macOS, real MDM** | Profiles installed by MDM (enrolment, login items, extension force-install), the `.pkg` pushed by `InstallEnterpriseApplication`, enrol at login | UTM, a macOS VM, Docker, an APNs push certificate |
| **2b. Windows, Group Policy** | The ADMX template, the Intune platform script, the silent `.msi` with `ENROL_TOKEN` | UTM, a Windows 11 ARM VM |
| **3. Real tenants** | Jamf Pro / Kandji / Intune trials against the same VMs | Trial accounts, signed installers |

Level 3 is not scripted here: point a trial tenant at the same VMs once the installers
are signed (Intune for Mac refuses an unsigned `.pkg`).

Everything the lab writes goes to `lab/mdm/out/` and `lab/mdm/state/`, both git-ignored.
Profiles in `out/profiles/` contain the enrolment token: keep them in the lab.

## Before you start: an enrolment token

From the local Coriqo console (`http://localhost:5173`), workspace `acme_bank`: Agents →
Devices → Enrol (or the client's Enrol tab), create a token or a reusable client key, and
save **only the token** in a file:

```bash
pbpaste > ~/coriqo-lab-token.txt && chmod 600 ~/coriqo-lab-token.txt
```

One token per test run unless it is a reusable key. To re-test the same computer, revoke
it in Coriqo first (Settings → Agent runtime devices), or `enrol` answers 409.

## Level 1: the managed preference on this Mac (5 minutes)

```bash
python lab/mdm/lab.py level1 --token-file ~/coriqo-lab-token.txt
```

It stages the plist an MDM would write and prints the two commands to run: `sudo install`
into `/Library/Managed Preferences/com.coriqo.shield.plist`, then `byoai-shield enrol` as
you. Expect `enrolled` and the computer on the workspace's Devices page. Remove the
preference afterwards (the script prints the `sudo rm`): while it exists, Shield counts
this Mac as IT-managed and refuses Disconnect.

## Level 2a: macOS VM + NanoMDM

### One-time setup

1. **Lab certificates.** `python lab/mdm/lab.py init` writes a lab CA, a TLS certificate
   for `192.168.64.1` (this Mac as UTM's Shared Network shows it to VMs), a device
   identity and an API key. Nothing is added to this Mac's keychain.
2. **APNs push certificate.** Apple MDM only works with one: the Mac checks in when Apple
   pushes to it. Free route: [mdmcert.download](https://mdmcert.download) signs the
   request, then you upload it at [identity.apple.com](https://identity.apple.com) with an
   Apple Account (any account works; use a lab one). It ends with a `.pem` and its key.
   Then, with the stack running (step 3):

   ```bash
   python lab/mdm/lab.py pushcert push.pem push.key   # saves the topic for the profile
   ```

3. **Start NanoMDM and Caddy** (pulls `ghcr.io/micromdm/nanomdm:0.9.0` and `caddy:2.8`):

   ```bash
   cd lab/mdm && docker compose --env-file out/nanomdm.env up -d
   curl --cacert out/ca.pem https://127.0.0.1:8443/health   # local Coriqo, through the lab's TLS
   ```

4. **A macOS VM.** UTM → Create → Virtualize → macOS → let UTM download the latest
   restore image (about 15 GB), Shared Network. Finish Setup Assistant with a local
   account. Take a snapshot now: re-testing is "revert, enrol again".

### Each run

```bash
python lab/mdm/lab.py profiles --token-file ~/coriqo-lab-token.txt
```

writes, in `out/profiles/`:

| File | Pushed by | Tests |
|---|---|---|
| `00-lab-ca.mobileconfig` | you, once (part of `01`) | the VM trusts `https://192.168.64.1:8443` |
| `01-mdm-enrol.mobileconfig` | you, in the VM | MDM enrolment (CA + identity + MDM payload) |
| `10-coriqo-shield-enrolment.mobileconfig` | NanoMDM | Shield's shipped enrolment profile, token and lab `ServerUrl` filled in |
| `10-coriqo-shield-login-items.mobileconfig` | NanoMDM | managed login items (only honoured from an MDM) |
| `10-coriqo-shield-browser-extension.mobileconfig` | NanoMDM | Chrome/Edge force-install (needs the store id or a self-hosted `.crx`) |

1. Copy `01-mdm-enrol.mobileconfig` into the VM (drag onto the UTM window), double-click,
   then System Settings → General → Device Management → Install. `lab.py devices` lists
   its UDID once it checks in.
2. Push Shield's profiles as Jamf would:

   ```bash
   UDID=$(python lab/mdm/lab.py devices | head -1)
   for f in out/profiles/10-*.mobileconfig; do python lab/mdm/lab.py push $UDID $f; done
   python lab/mdm/lab.py query $UDID ProfileList
   ```

3. Push the installer. Copy the standalone `.pkg` (the `shield-standalone` workflow's
   artifact) to `lab/mdm/state/www/CoriqoShield.pkg`, then
   `python lab/mdm/lab.py push-pkg $UDID`. macOS installs only a **signed** distribution
   package this way, so an unsigned build failing here is the signing gap showing, not a
   lab fault. Until signing exists, install it in the VM by hand
   (`sudo installer -pkg … -target /`) and carry on.
4. Sign out and in on the VM. The `com.coriqo.shield.enrol` login agent runs `enrol`
   with the pushed token; the VM appears on the workspace's Devices page.

NanoMDM's own log (`docker compose logs -f nanomdm`) shows every check-in, command and
result; `query $UDID InstalledApplicationList` and `SecurityInfo` are useful too.

## Level 2b: Windows 11 VM

UTM → Create → Virtualize → Windows → Windows 11 ARM (UTM's gallery links the ISO), Shared
Network. Copy into one folder in the VM: `lab/mdm/windows/lab-windows.ps1`,
`packaging/mdm/windows/{Coriqo.admx,en-US/Coriqo.adml,intune-set-enrolment.ps1}`,
`lab/mdm/out/ca.pem` renamed `lab-ca.pem`, `token.txt`, and the `.msi` if testing it.
Snapshot first, then in an elevated 64-bit PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\lab-windows.ps1 -Mode Admx     # or Script, or Msi
.\lab-windows.ps1 -Mode Check    # after signing out and in
.\lab-windows.ps1 -Mode Clean    # or revert the snapshot
```

`-Mode Msi` also prints the installer's Authenticode status: `NotSigned` is the
SmartScreen warning every user would see today. For the console path, open `gpedit.msc`
after `-Mode Admx`: Computer Configuration → Administrative Templates → Coriqo.

The Windows lab needs the Caddy half of the stack (`docker compose up -d caddy` is
enough) so `https://192.168.64.1:8443` reaches the local Coriqo.

## What a pass looks like, and what it does not prove

- Pass: the VM is on the workspace's Devices page with the right tenant, Shield's
  status page shows *Connected*, and a chat sent in the VM's browser lands in Coriqo
  after the next sync.
- Not proved here: Apple's Automated Device Enrolment (ABM/ASM, needs real hardware
  bought through Apple), Intune's own Mac agent, Jamf's policies and smart groups,
  notarisation, and the Chrome Web Store listing. Those are Level 3 and the GA list.
