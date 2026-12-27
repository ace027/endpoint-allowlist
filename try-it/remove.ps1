# Takes off everything that setup.ps1 added.
param([switch]$Yes, [string]$Code)
. "$PSScriptRoot\common.ps1"
if (-not (Test-Administrator)) {
    Write-Host 'Right-click Remove.cmd and choose "Run as administrator".' -ForegroundColor Yellow
    exit 1
}
if (-not $Yes -and (Read-Host "Remove the test kit and everything in ${home_}? Type YES") -cne 'YES') { exit 1 }

# Started from a copy, because a program cannot delete itself.
$copy = Join-Path ([IO.Path]::GetTempPath()) 'allowlist-agent-remove.exe'
Copy-Item "$PSScriptRoot\allowlist-agent.exe" $copy -Force
if ($Code) { Invoke-Program $copy uninstall --code $Code } else { Invoke-Program $copy uninstall }
Remove-Item -LiteralPath $copy -Force

if (Get-ScheduledTask $task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask $task
    Unregister-ScheduledTask $task -Confirm:$false
}
if (Get-Service $database -ErrorAction SilentlyContinue) {
    Stop-Service $database -Force
    Invoke-Program sc.exe delete $database | Out-Null
}
$certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$PSScriptRoot\test.cer"
foreach ($name in 'Root', 'TrustedPublisher') {
    $path = "Cert:\LocalMachine\$name\$($certificate.Thumbprint)"
    if (Test-Path $path) { Remove-Item $path }
}
if (Test-Path $home_) {
    Wait-For 'the last files' 30 {
        Remove-Item -LiteralPath $home_ -Recurse -Force -ErrorAction SilentlyContinue
        -not (Test-Path $home_)
    }
}
Write-Host "`nRemoved. Windows is still in test mode. To end that, run" -ForegroundColor Green
Write-Host '  bcdedit.exe /set testsigning off'
Write-Host 'and restart.'
