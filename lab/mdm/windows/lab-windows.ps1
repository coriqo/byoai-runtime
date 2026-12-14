# Coriqo Shield MDM lab, Windows: the Group Policy / Intune-ADMX path in a Windows 11 VM.
# Run in an elevated 64-bit PowerShell inside the VM, from a folder holding:
#   lab-ca.pem          lab/mdm/out/ca.pem from the Mac (so the VM trusts the lab's https)
#   token.txt           only the enrolment token
#   CoriqoShield-*.msi  optional: the installer to test silently
#   Coriqo.admx, en-US\Coriqo.adml   from packaging/mdm/windows
#
#   .\lab-windows.ps1 -Mode Admx      # policy through the ADMX template, as GPO/Intune would write it
#   .\lab-windows.ps1 -Mode Script    # the Intune platform script path
#   .\lab-windows.ps1 -Mode Msi       # msiexec /qn ENROL_TOKEN=..., one step
#   .\lab-windows.ps1 -Mode Check     # what Shield will read, and whether it enrolled
#   .\lab-windows.ps1 -Mode Clean     # remove the policy values and the lab CA
param(
  [ValidateSet('Admx', 'Script', 'Msi', 'Check', 'Clean')] [string]$Mode = 'Check',
  [string]$ServerUrl = 'https://192.168.64.1:8443'
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$key  = 'HKLM:\SOFTWARE\Policies\Coriqo\Shield'

function Read-Token {
  $t = (Get-Content -Raw (Join-Path $here 'token.txt')).Trim()
  if (-not $t) { throw 'token.txt is empty' }
  return $t
}

function Trust-LabCa {
  $ca = Join-Path $here 'lab-ca.pem'
  if (-not (Test-Path $ca)) { throw 'lab-ca.pem missing: copy lab/mdm/out/ca.pem from the Mac' }
  Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
  Write-Output 'Lab CA trusted for this VM (LocalMachine\Root).'
}

switch ($Mode) {
  'Admx' {
    Trust-LabCa
    # Install the template where gpedit and Intune's ADMX import find it.
    $defs = "$env:WINDIR\PolicyDefinitions"
    Copy-Item (Join-Path $here 'Coriqo.admx') $defs -Force
    New-Item -ItemType Directory -Force "$defs\en-US" | Out-Null
    Copy-Item (Join-Path $here 'en-US\Coriqo.adml') "$defs\en-US" -Force
    # A GPO applies a policy by writing these values; doing the same here tests what Shield reads.
    # To test the console path instead: gpedit.msc > Computer Configuration > Administrative
    # Templates > Coriqo > Shield, set both, then `gpupdate /force`.
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty $key EnrolToken (Read-Token)
    Set-ItemProperty $key ServerUrl $ServerUrl
    gpupdate /force | Out-Null
    Write-Output 'Template installed and policy set. Sign out and in: Shield enrols at logon.'
  }
  'Script' {
    Trust-LabCa
    $s = Get-Content -Raw (Join-Path $here 'intune-set-enrolment.ps1')
    $s = $s.Replace("'REPLACE_WITH_ENROL_TOKEN'", "'" + (Read-Token) + "'").Replace("'https://app.coriqo.io'", "'$ServerUrl'")
    Invoke-Expression $s
  }
  'Msi' {
    Trust-LabCa
    $msi = Get-ChildItem $here -Filter 'CoriqoShield-*.msi' | Select-Object -First 1
    if (-not $msi) { throw 'no CoriqoShield-*.msi next to this script' }
    $log = Join-Path $here 'msi.log'
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @(
      '/i', "`"$($msi.FullName)`"", '/qn', '/l*v', "`"$log`"",
      "ENROL_TOKEN=$(Read-Token)", "SERVER_URL=$ServerUrl")
    Write-Output "msiexec exit $($p.ExitCode) (0 = installed; log: $log)"
    $sig = Get-AuthenticodeSignature $msi.FullName
    Write-Output "Installer signature: $($sig.Status)  (NotSigned = the signing gap; SmartScreen will warn users)"
  }
  'Check' {
    if (Test-Path $key) {
      $v = Get-ItemProperty $key
      Write-Output ("Policy: EnrolToken " + ($(if ($v.EnrolToken) { 'set' } else { 'missing' })) + ", ServerUrl " + $v.ServerUrl)
    } else { Write-Output 'Policy: not set' }
    $state = Join-Path $env:USERPROFILE '.byoai\shield\keys\enrollment.json'
    if (Test-Path $state) {
      $e = Get-Content -Raw $state | ConvertFrom-Json
      Write-Output "Enrolled: tenant $($e.tenant_slug), server $($e.coriqo_base_url)"
    } else { Write-Output 'Enrolled: no (run `byoai-shield enrol` as this user, or sign out and in)' }
    try { (Invoke-WebRequest "$ServerUrl/health" -UseBasicParsing -TimeoutSec 10).StatusCode | ForEach-Object { "Coriqo via lab: HTTP $_" } }
    catch { "Coriqo via lab: not reachable ($($_.Exception.Message))" }
  }
  'Clean' {
    if (Test-Path $key) { Remove-Item $key -Recurse -Force }
    Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like '*Coriqo Shield lab CA*' | Remove-Item
    Write-Output 'Policy values and lab CA removed.'
  }
}
