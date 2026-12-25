# Signs the driver with a certificate made on the spot and loads it.
#
# Only for a throwaway Windows computer in test-signing mode. It adds a
# certificate to the trusted roots, which a real computer must never have.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -and $env:ALLOWLIST_THROWAWAY_COMPUTER -ne 'yes') {
    throw 'This changes what the computer trusts. Run it only on a throwaway one.'
}
$root = Split-Path $PSScriptRoot
$built = "$root\driver\target\x86_64-pc-windows-msvc\release\allowlist.dll"
$installed = "$env:SystemRoot\System32\drivers\allowlist.sys"

$certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Allowlist test' -CertStoreLocation Cert:\LocalMachine\My
foreach ($name in 'Root', 'TrustedPublisher') {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, 'LocalMachine')
    $store.Open('ReadWrite'); $store.Add($certificate); $store.Close()
}
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10*\x64\signtool.exe" | Select-Object -Last 1
Copy-Item $built $installed
& $signtool sign /q /fd SHA256 /sm /sha1 $certificate.Thumbprint $installed
if ($LASTEXITCODE) { throw 'signing failed' }

# Demand start, so a restart always brings back a computer without the driver.
sc.exe create allowlist type= filesys start= demand binPath= system32\drivers\allowlist.sys group= 'FSFilter Activity Monitor' depend= FltMgr
# Windows 11 24H2 and Server 2025 read the second place, older ones the first.
$service = 'HKLM:\SYSTEM\CurrentControlSet\Services\allowlist'
foreach ($instances in "$service\Instances", "$service\Parameters\Instances") {
    New-Item "$instances\Default" -Force | Out-Null
    Set-ItemProperty $instances DefaultInstance Default
    Set-ItemProperty "$instances\Default" Altitude '385210.4711'
    Set-ItemProperty "$instances\Default" Flags 0 -Type DWord
}
fltmc.exe load allowlist
if ($LASTEXITCODE) {
    Get-WinEvent -LogName Microsoft-Windows-CodeIntegrity/Operational -MaxEvents 5 | Format-List
    throw 'the driver did not load'
}
fltmc.exe instances -f allowlist
