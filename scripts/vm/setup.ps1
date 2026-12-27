# Runs once inside the virtual machine, before its first real start. With -AsNew it
# leaves test signing off, as it is on a new computer.
param([switch]$AsNew)
$ErrorActionPreference = 'Stop'

Move-Item C:\lab\OpenSSH-Win64 "$env:ProgramFiles\OpenSSH"
& "$env:ProgramFiles\OpenSSH\install-sshd.ps1"
sc.exe config sshd start= auto
New-Item -ItemType Directory -Force "$env:ProgramData\ssh" | Out-Null
$keys = "$env:ProgramData\ssh\administrators_authorized_keys"
Copy-Item C:\lab\key.pub $keys
icacls.exe $keys /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F'

# Lets the test in while Windows runs in Safe Mode, where most services do not.
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\sshd' -Force -Value Service | Out-Null

# Only the machine that runs this one can reach it.
foreach ($profile in 'DomainProfile', 'PublicProfile', 'StandardProfile') {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$profile"
    Set-ItemProperty $key EnableFirewall 0 -Type DWord
}
$updates = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
New-Item $updates -Force | Out-Null
Set-ItemProperty $updates NoAutoUpdate 1 -Type DWord

if (-not $AsNew) { bcdedit.exe /set testsigning on }
bcdedit.exe /set '{default}' recoveryenabled no
if (Test-Path C:\lab\test.cer) {
    foreach ($name in 'Root', 'TrustedPublisher') {
        Import-Certificate C:\lab\test.cer -CertStoreLocation "Cert:\LocalMachine\$name" | Out-Null
    }
}
'done'
