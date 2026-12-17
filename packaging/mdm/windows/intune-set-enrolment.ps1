# Coriqo Shield enrolment for Intune (Devices > Scripts and remediations > Platform scripts).
# Run this script using the logged on credentials: No. Run in 64-bit PowerShell: Yes.
# Put your workspace's token below. It writes the values `byoai-shield enrol` reads at logon;
# the .msi's ENROL_TOKEN property or the Coriqo.admx policy do the same.
$Token     = 'REPLACE_WITH_ENROL_TOKEN'
$ServerUrl = 'https://app.coriqo.io'
# $true: people must connect Shield to Coriqo (no Skip). Works with or without a token; to use it
# without one, set $Token to ''.
$RequireAccount = $false

$key = 'HKLM:\SOFTWARE\Policies\Coriqo\Shield'
New-Item -Path $key -Force | Out-Null
# Users must be able to read the key (HKLM\SOFTWARE\Policies is readable by default):
# `byoai-shield enrol` runs at logon as the signed-in user. Only administrators can change it.
if ($Token) { Set-ItemProperty -Path $key -Name EnrolToken -Value $Token }
Set-ItemProperty -Path $key -Name ServerUrl  -Value $ServerUrl
Set-ItemProperty -Path $key -Name RequireAccount -Value ([int]$RequireAccount) -Type DWord
Write-Output 'Coriqo Shield enrolment values set.'
