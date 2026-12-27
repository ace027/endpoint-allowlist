param([string]$Round)
$ErrorActionPreference = 'Continue'
$cer = 'C:\lab\test.cer'
$print = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cer).Thumbprint
function Try-It($what, [scriptblock]$do) {
    try { & $do | Out-Null; "$Round  $what  OK" } catch { "$Round  $what  $($_.Exception.GetBaseException().Message)" }
}
$up = [int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds
$bad = $false
foreach ($name in 'Root', 'TrustedPublisher') {
    $said = Try-It "Import-Certificate $name, up $up s" { Import-Certificate $cer -CertStoreLocation "Cert:\LocalMachine\$name" -ErrorAction Stop }
    $said; if ($said -notmatch 'OK$') { $bad = $true }
}
if ($bad) {
    foreach ($name in 'Root', 'TrustedPublisher') {
        Try-It ".NET store $name" { $s = New-Object Security.Cryptography.X509Certificates.X509Store $name, 'LocalMachine'; $s.Open('ReadWrite'); $s.Add((New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cer)); $s.Close() }
        "certutil $name"; certutil.exe -f -addstore $name $cer | Select-Object -Last 4
        $key = "HKLM:\SOFTWARE\Microsoft\SystemCertificates\$name"
        Try-It "plain key under $name" { New-Item "$key\Certificates\HUNT" -Force -ErrorAction Stop; Remove-Item "$key\Certificates\HUNT" -ErrorAction Stop }
        foreach ($k in $key, "$key\Certificates") { "$k : $((Get-Acl $k -ErrorAction SilentlyContinue).Sddl)" }
    }
    whoami.exe /groups /priv | Select-String 'Label|Administrators|SeRestore|SeTakeOwn|SeBackup'
    fltmc.exe
    Get-Service CryptSvc, TrustedInstaller, WinDefend, wuauserv, AppIDSvc | Format-Table -AutoSize Name, Status | Out-String
    Get-MpThreatDetection -ErrorAction SilentlyContinue | Format-List Resources, ActionSuccess, ProcessName | Out-String
    $since = (Get-Date).AddMinutes(-5)
    foreach ($log in 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-CodeIntegrity/Operational', 'Microsoft-Windows-CAPI2/Operational', 'Application') {
        "== $log"; Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -MaxEvents 12 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.TimeCreated) $($_.Id) $(($_.Message -replace '\s+', ' ')[0..300] -join '')" }
    }
}
foreach ($name in 'Root', 'TrustedPublisher') { Remove-Item "Cert:\LocalMachine\$name\$print" -ErrorAction SilentlyContinue }
exit [int]$bad
