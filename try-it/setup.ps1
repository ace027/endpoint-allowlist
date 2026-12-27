# Puts the server, its database, the driver and the agent on ONE throwaway virtual
# machine. Remove.cmd takes everything off again.
param([switch]$Yes)
. "$PSScriptRoot\common.ps1"

function Stop-Here([string]$Why) {
    Write-Host "`n$Why" -ForegroundColor Yellow
    exit 1
}

if (-not (Test-Administrator)) { Stop-Here 'Right-click Setup.cmd and choose "Run as administrator".' }
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { Stop-Here 'The driver needs Windows on a 64-bit Intel or AMD processor. Windows on ARM will not work.' }
$machine = Get-CimInstance Win32_ComputerSystem
if ("$($machine.Manufacturer) $($machine.Model)" -notmatch 'Virtual|VMware|KVM|QEMU|Xen|Parallels|innotek|Bochs|Proxmox') {
    Stop-Here "This does not look like a virtual machine ($($machine.Manufacturer) $($machine.Model)). The kit changes what the computer trusts and can stop programs, so it does not install here."
}
if (Test-Path $home_) { Stop-Here "$home_ is already there. Run Remove.cmd first." }

# First, because Windows can ask for BitLocker's recovery key after any of the later
# changes. Microsoft does not document these numbers: 1 is on, 3 and 4 are on the way there
# and back, 5 is paused and 6 is locked.
$locked = (New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection')
if ($locked -in 1, 3, 4, 5, 6) {
    Stop-Here 'Drive C: is encrypted with BitLocker or device encryption, or is still being decrypted. Turn that off in Settings, wait until it is done, and run Setup.cmd again. Do this BEFORE you turn off Secure Boot, or Windows can ask for a recovery key.'
}
$control = 'HKLM:\SYSTEM\CurrentControlSet\Control'
if ((Get-ItemProperty "$control\SecureBoot\State" -ErrorAction SilentlyContinue).UEFISecureBootEnabled) {
    Stop-Here "Secure Boot is on, and Windows then refuses this test driver.`nShut the VM down, turn Secure Boot off in its settings, start it and run Setup.cmd again."
}
if ((Get-ItemProperty "$control\CI\Policy" -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState -in 1, 2) {
    Stop-Here 'Smart App Control is on, or is watching and can switch itself on later. It would refuse these files. Turn it off in Windows Security, under App & browser control, and run Setup.cmd again.'
}
$guard = Get-CimInstance Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
if ($guard.SecurityServicesRunning -contains 2) {
    Stop-Here 'Memory integrity is on, and this driver was never tried with it. Turn it off in Windows Security, under Device security and Core isolation, restart, and run Setup.cmd again.'
}

if (-not $Yes) {
    Write-Host @'
This turns this virtual machine into a test computer:

  - Windows will trust a test certificate and load a test driver.
  - The driver can later stop programs from starting, if you switch that on.

Only go on if you can throw this machine away, and if you have a SNAPSHOT of it.
'@
    if ((Read-Host 'Type YES to go on') -cne 'YES') { Stop-Here 'Nothing was changed.' }
}

if ((Get-ItemProperty $control).SystemStartOptions -notmatch 'TESTSIGNING') {
    Invoke-Program bcdedit.exe /set testsigning on
    Stop-Here 'Test signing is on now. RESTART the virtual machine, and run Setup.cmd once more.'
}

Write-Host "`n1/6 Copying files to $home_"
New-Item -ItemType Directory $home_, $private, "$home_\db" | Out-Null
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
# SYSTEM, administrators and whoever runs this; other users may only start things.
Invoke-Program icacls.exe $home_ /q /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${me}:(OI)(CI)F" '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Invoke-Program icacls.exe $private /q /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${me}:(OI)(CI)F" | Out-Null
Invoke-Program icacls.exe "$home_\db" /q /grant '*S-1-5-20:(OI)(CI)F' | Out-Null
Copy-Item "$PSScriptRoot\*" $home_ -Recurse
Get-ChildItem $home_ -Recurse -File | Unblock-File
foreach ($name in 'Root', 'TrustedPublisher') {
    # Windows 11 once said "Access is denied" here, 20 seconds after it had started, and
    # not in the runs before and after. Why is not known.
    Wait-For "Windows to take the test certificate" 60 {
        try { Import-Certificate "$home_\test.cer" -CertStoreLocation "Cert:\LocalMachine\$name" | Out-Null; $true }
        catch { Write-Host "  $($_.Exception.Message) Trying again."; Start-Sleep 5; $false }
    }
}

Write-Host '2/6 Starting the database'
$password = [Guid]::NewGuid().ToString('N')
[IO.File]::WriteAllText("$private\database-password.txt", $password)
$bin = "$home_\pgsql\bin"
Invoke-Program "$bin\initdb.exe" -D "$home_\db" -U postgres -E UTF8 --locale=C --auth=scram-sha-256 "--pwfile=$private\database-password.txt" | Out-Null
Add-Content "$home_\db\postgresql.conf" "listen_addresses = '127.0.0.1'`nport = 54321"
Invoke-Program "$bin\pg_ctl.exe" register -N $database -D "$home_\db" -U 'NT AUTHORITY\NetworkService' -S auto
Start-Service $database
$url = "postgres://postgres:$password@127.0.0.1:54321/postgres"
Wait-For 'the database' 60 { & "$bin\pg_isready.exe" -q -h 127.0.0.1 -p 54321; $LASTEXITCODE -eq 0 }

Write-Host '3/6 Starting the server'
$server = "$home_\allowlist-server.exe"
$key = "$private\policy-signing.key"
Invoke-Program $server init-key --key $key | Out-Null
$token = (Invoke-Program $server set-admin --key $key --database $url --name me | Select-Object -Last 1).Trim()
[IO.File]::WriteAllText("$private\sign-in-token.txt", $token)
$action = New-ScheduledTaskAction -Execute $server -WorkingDirectory $home_ `
    -Argument "serve --key $key --database $url --listen 127.0.0.1:8080 --poll 5"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 20 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask $task -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings `
    -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest | Out-Null
Start-ScheduledTask $task
Wait-For 'the server' 60 { try { Connect-Server $token; $true } catch { $false } }

Write-Host '4/6 Creating a client, a lab group and its first rules'
$client = (Send-Server 'clients' @{ name = 'My test client' }).id
$group = (Send-Server 'groups' @{ client = $client; name = 'Test VM'; lab = $true }).id
Send-Server "groups/$group/rules" @{ rules = @(Read-Server 'rules/windows') } | Out-Null
# The kit itself, without the examples, so that it still works when blocking is on.
$own = @(Get-ChildItem $home_ -Recurse -File -Include *.exe, *.dll, *.ps1, *.cmd |
    Where-Object { $_.FullName -notlike "$home_\demo\*" } |
    ForEach-Object { @{ action = 'allow'; kind = 'hash'; sha256 = (Get-FileHash $_.FullName).Hash.ToLower(); note = "Test kit: $($_.Name)" } })
Send-Server "groups/$group/rules" @{ rules = $own } | Out-Null
$enroll = (Send-Server "groups/$group/tokens" @{ uses = 1; hours = 1 }).token

Write-Host '5/6 Installing the driver and the agent'
Invoke-Program "$home_\allowlist-agent.exe" install --lab --server $address --token $enroll

Write-Host '6/6 Waiting for the driver'
Wait-For 'the driver' 90 { @(Read-Server 'devices' | Where-Object { $_.driver -eq 'watching' }).Count -eq 1 }

Write-Host @"

It works. The computer is in learning mode and blocks nothing yet.

  Admin screen:   $address
  Sign-in token:  $token

The token is also in $private\sign-in-token.txt
"@ -ForegroundColor Green
if (-not $Yes) { Start-Process $address }
