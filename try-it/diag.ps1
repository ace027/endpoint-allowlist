$ErrorActionPreference = 'Continue'
$cer = 'C:\lab\kit\test.cer'
"language mode $($ExecutionContext.SessionState.LanguageMode), up $([Environment]::TickCount64) $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)"
whoami.exe /groups | Select-String 'Label|Administrators'
whoami.exe /priv | Select-Object -First 30
function Try-It($what, $do) { try { & $do | Out-Null; "$what : worked" } catch { "$what : $($_.Exception.Message) $($_.Exception.HResult.ToString('x'))" } }
foreach ($round in 1..4) {
    "--- round $round $(Get-Date -Format o)"
    Try-It 'read' { [IO.File]::ReadAllBytes($cer) }
    foreach ($store in 'TrustedPublisher', 'Root') {
        Try-It "Import-Certificate $store" { Import-Certificate $cer -CertStoreLocation "Cert:\LocalMachine\$store" -ErrorAction Stop }
        Try-It "X509Store $store" { $s = [Security.Cryptography.X509Certificates.X509Store]::new($store, 'LocalMachine'); $s.Open('ReadWrite'); $s.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)); $s.Close() }
        certutil.exe -f -addstore $store $cer | Select-Object -Last 2
    }
    Start-Sleep 20
}
foreach ($key in 'SystemCertificates\ROOT', 'SystemCertificates\ROOT\Certificates', 'SystemCertificates\TrustedPublisher', 'EnterpriseCertificates\Root') {
    "$key"; (Get-Acl "HKLM:\SOFTWARE\Microsoft\$key").Sddl }
Get-MpComputerStatus | Format-List IsTamperProtected, RealTimeProtectionEnabled, BehaviorMonitorEnabled, AMRunningMode
Get-MpThreatDetection | Format-List | Out-String | Select-Object -First 1
Get-WinEvent 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 15 | Format-List TimeCreated, Id, Message | Out-String -Width 180
Get-WinEvent 'Microsoft-Windows-CAPI2/Operational', 'Application' -MaxEvents 15 -ErrorAction SilentlyContinue | Format-List TimeCreated, ProviderName, Id, Message | Out-String -Width 180
Get-WinEvent 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 8 | Format-List TimeCreated, Id, Message | Out-String -Width 180
