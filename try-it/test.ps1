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
        $shown = cmd.exe /c "`"$home_\Remove.cmd`" -Yes 2>&1" | Out-String
$code = $LASTEXITCODE
Write-Host $shown
Assert ($code -eq 0 -and $shown -notmatch 'cannot find') "Remove.cmd ended with code $code"
Assert (-not (Test-Path $home_)) 'the folder is gone'
Assert (-not (Test-Path "$env:ProgramFiles\EndpointAllowlist")) 'the agent is gone'
foreach ($name in 'allowlist', 'allowlist-agent', $database) {
    Assert (-not (Get-Service $name -ErrorAction SilentlyContinue)) "the service $name is gone"
}
Assert (-not (Get-ScheduledTask $task -ErrorAction SilentlyContinue)) 'the server is gone'
Assert (@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -eq 'CN=Allowlist test').Count -eq 0) 'the certificate is gone'
