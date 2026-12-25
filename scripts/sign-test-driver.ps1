# Signs the built driver with a certificate made on the spot. FOLDER gets
# allowlist.sys and test.cer, which a test computer has to trust.
param([Parameter(Mandatory)][string]$Folder)
$ErrorActionPreference = 'Stop'
$built = "$(Split-Path $PSScriptRoot)\driver\target\x86_64-pc-windows-msvc\release\allowlist.dll"
New-Item -ItemType Directory -Force $Folder | Out-Null

$certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Allowlist test' -CertStoreLocation Cert:\CurrentUser\My
Export-Certificate -Cert $certificate -FilePath "$Folder\test.cer" | Out-Null
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10*\x64\signtool.exe" | Select-Object -Last 1
Copy-Item $built "$Folder\allowlist.sys"
& $signtool sign /q /fd SHA256 /sha1 $certificate.Thumbprint "$Folder\allowlist.sys"
if ($LASTEXITCODE) { throw 'signing failed' }
