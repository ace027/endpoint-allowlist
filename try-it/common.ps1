# Shared by the scripts here.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$home_ = 'C:\AllowlistTry'
$private = "$home_\private"
$address = 'http://127.0.0.1:8080'
$database = 'AllowlistTryDatabase'
$task = 'AllowlistTryServer'

function Test-Administrator {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Starts a program and stops the script if that goes wrong. It has no named
# parameters, or PowerShell would take the program's own ones for them.
function Invoke-Program {
    $program = $args[0]
    $rest = @($args | Select-Object -Skip 1)
    & $program @rest
    if ($LASTEXITCODE) { throw "$program ended with $LASTEXITCODE" }
}

function Connect-Server([string]$Token) {
    $script:session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    Send-Server 'login' @{ token = $Token } | Out-Null
}

function Send-Server([string]$Path, $Body) {
    $json = ConvertTo-Json $Body -Depth 6 -Compress
    Invoke-RestMethod "$address/admin/api/$Path" -Method Post -WebSession $session -UseBasicParsing `
        -Headers @{ 'x-allowlist-admin' = '1' } -ContentType 'application/json' `
        -Body ([Text.Encoding]::UTF8.GetBytes($json))
}

function Read-Server([string]$Path) {
    # Older versions hand over a list as one thing.
    Invoke-RestMethod "$address/admin/api/$Path" -WebSession $session -UseBasicParsing | ForEach-Object { $_ }
}

function Wait-For([string]$What, [int]$Seconds, [scriptblock]$Done) {
    $until = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Done)) {
        if ((Get-Date) -gt $until) { throw "gave up waiting: $What" }
        Start-Sleep -Milliseconds 500
    }
}
