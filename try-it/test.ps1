# Goes through the kit the way its instructions do. Only for GitHub's throwaway
# machines: it makes Windows block programs. With -Stage it does one part, so that the
# machine can restart in between.
param(
    [Parameter(Mandatory)][string]$Kit,
    [ValidateSet('All', 'Install', 'Try', 'Restarted', 'Remove')][string]$Stage = 'All'
)
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'only for a throwaway machine' }
. "$Kit\common.ps1"

function Assert([bool]$True_, [string]$What) {
    if (-not $True_) { throw "WRONG: $What" }
    Write-Host "  as expected: $What"
}
function Test-Hello([string]$File) {
    # Starts it as a double click would, and says whether it ran.
    try {
        $shown = & "$home_\demo\$File" quick | Out-String
        $shown -match 'allowed to run'
    } catch { Write-Host "  $($_.Exception.Message)"; $false }
}
function Get-Driver { (Read-Server 'devices').driver }

if ($Stage -in 'All', 'Install') {
    # A new Windows 11 can lack this store.
    $store = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\TrustedPublisher'
    if (Test-Path $store) { Remove-Item $store -Recurse }
    & "$Kit\Setup.cmd" -Yes
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    if ($Stage -eq 'Install') { exit 0 }
}

if ($Stage -eq 'Restarted') {
    Write-Host 'Everything comes back by itself'
    $token = Get-Content "$private\sign-in-token.txt"
    Wait-For 'the server' 180 { try { Connect-Server $token; $true } catch { $false } }
    $mode = (Read-Server 'groups').mode
    $wanted = if ($mode -eq 'enforce') { 'blocking' } else { 'watching' }
    Wait-For "the driver to be $wanted" 120 { (Get-Driver) -eq $wanted }
    Start-Sleep 10
    Assert (Test-Hello 'hello.exe') 'the program runs'
    Assert ((Test-Hello 'hello.cmd') -eq ($mode -ne 'enforce')) "the script is judged by the mode, $mode"
    exit 0
}

if ($Stage -ne 'Remove') {
Connect-Server (Get-Content "$private\sign-in-token.txt")
$group = (Read-Server 'groups').id

Write-Host 'Learning'
Assert (Test-Hello 'hello.exe') 'the program runs'
Assert (Test-Hello 'hello.cmd') 'the script runs'
# What this script uses later.
sc.exe query allowlist | Out-Null
& "$home_\allowlist-agent.exe" status
Wait-For 'both to be reported' 60 {
    $seen = @((Read-Server "groups/$group/unapproved").files)
    @($seen | Where-Object { $_.path -like '*\demo\hello.*' }).Count -eq 2
}
Start-Sleep 45
$rules = @((Read-Server "groups/$group/unapproved").files | Where-Object { -not $_.denied -and $_.path -notlike '*\demo\*' } |
    ForEach-Object { @{ action = 'allow'; kind = 'hash'; sha256 = $_.sha256; note = $_.path } })
Write-Host "  approving $($rules.Count) files"
for ($at = 0; $at -lt $rules.Count; $at += 500) {
    Send-Server "groups/$group/rules" @{ rules = @($rules[$at..[Math]::Min($at + 499, $rules.Count - 1)]) } | Out-Null
}

Write-Host 'A start of the computer where the database is slow'
Stop-ScheduledTask $task
# Not Stop-Process: it fails when the server ends by itself just then.
cmd.exe /c 'taskkill.exe /f /im allowlist-server.exe > nul 2>&1'
Wait-For 'the server to stop' 30 { -not (Get-Process allowlist-server -ErrorAction SilentlyContinue) }
Stop-Service $database -Force
Start-ScheduledTask $task
Start-Sleep 30
Start-Service $database
Wait-For 'the server to come back' 60 { try { Read-Server 'groups' | Out-Null; $true } catch { $false } }

Write-Host 'Blocking'
Send-Server "groups/$group/mode" @{ mode = 'enforce' } | Out-Null
Wait-For 'the driver to block' 60 { (Get-Driver) -eq 'blocking' }
Assert (-not (Test-Hello 'hello.exe')) 'the program is refused'
Assert (-not (Test-Hello 'hello.cmd')) 'the script is refused'

Write-Host 'A request'
Invoke-Program "$home_\allowlist-agent.exe" request "$home_\demo\hello.exe" --reason 'I want to try it'
Wait-For 'the request' 60 { @(Read-Server 'requests').Count -eq 1 }
$request = Read-Server 'requests'
Send-Server "requests/$($request.device_id)/$($request.id)/decide" @{ approve = 'hash' } | Out-Null
Wait-For 'the approval' 60 { Test-Hello 'hello.exe' }
Assert (-not (Test-Hello 'hello.cmd')) 'the script is still refused'

Write-Host 'The emergency stop'
Invoke-Program sc.exe stop allowlist-agent | Out-Null
Wait-For 'blocking to end' 30 { Test-Hello 'hello.cmd' }
Invoke-Program sc.exe start allowlist-agent | Out-Null
Wait-For 'blocking to return' 60 { -not (Test-Hello 'hello.cmd') }

}
if ($Stage -eq 'Try') { exit 0 }

Write-Host 'Removing it while it blocks'
$removing = cmd.exe /c "`"$home_\Remove.cmd`" -Yes 2>&1" | Out-String
$code = $LASTEXITCODE
Write-Host $removing
Assert ($code -eq 0 -and $removing -notmatch 'cannot find') "Remove.cmd ended with code $code"
Assert (-not (Test-Path $home_)) 'the folder is gone'
Assert (-not (Test-Path "$env:ProgramFiles\EndpointAllowlist")) 'the agent is gone'
foreach ($name in 'allowlist', 'allowlist-agent', $database) {
    Assert (-not (Get-Service $name -ErrorAction SilentlyContinue)) "the service $name is gone"
}
Assert (-not (Get-ScheduledTask $task -ErrorAction SilentlyContinue)) 'the server is gone'
Assert (@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -eq 'CN=Allowlist test').Count -eq 0) 'the certificate is gone'
