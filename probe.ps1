$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\seen -Force | Out-Null
function Show($Path) {
    $v = (Get-Item -LiteralPath $Path -Force).VersionInfo
    $s = Get-AuthenticodeSignature -LiteralPath $Path
    "{0} | original={1} | internal={2} | version={3} | about={4} | product={5} | {6} | {7} < {8}" -f (Split-Path $Path -Leaf), $v.OriginalFilename, $v.InternalName, $v.FileVersion, $v.FileDescription, $v.ProductName, $s.Status, $s.SignerCertificate.Subject, $s.SignerCertificate.Issuer
}
'--- installed'
Get-ChildItem C:\Windows\System32\MpSigStub.exe, 'C:\ProgramData\Microsoft\Windows Defender\Platform\*\*.exe', 'C:\Program Files\Windows Defender\*.exe', 'C:\ProgramData\Microsoft\Windows Defender\Definition Updates\*\*.dll' -Force -ErrorAction SilentlyContinue | ForEach-Object { Show $_.FullName }
'--- whole definitions'
foreach ($url in 'https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64', 'https://go.microsoft.com/fwlink/?LinkID=870379&arch=x64') {
    $to = "C:\seen\get$([Math]::Abs($url.GetHashCode())).exe"
    try { Invoke-WebRequest $url -OutFile $to -UseBasicParsing; $url; Show $to } catch { "$url failed: $_" }
    $out = "$to.d"; & 7z x $to "-o$out" -y | Out-Null
    Get-ChildItem $out -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { Show $_.FullName }
}
'--- Windows Update'
Get-Service wuauserv, WinDefend | Format-Table Name, Status, StartType | Out-String
# Copies whatever appears, before it is deleted again.
$watch = Start-Job {
    while ($true) {
        Get-ChildItem C:\Windows\SoftwareDistribution\Download, C:\Windows\Temp, C:\Windows\System32\MpSigStub.exe -Recurse -File -Include *.exe, *.dll -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $to = "C:\seen\$($_.Length)-$($_.Name)"
            if (-not (Test-Path $to)) { Copy-Item -LiteralPath $_.FullName $to -ErrorAction SilentlyContinue }
        }
        Start-Sleep -Milliseconds 100
    }
}
Set-Service wuauserv -StartupType Manual
$session = New-Object -ComObject Microsoft.Update.Session
$all = $session.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software'").Updates
$wanted = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $all) { "found $($u.Title)"; if ($u.Title -match 'Defender|Malicious Software') { $u.AcceptEula(); [void]$wanted.Add($u) } }
if ($wanted.Count) {
    $d = $session.CreateUpdateDownloader(); $d.Updates = $wanted; "downloaded $($d.Download().ResultCode)"
    $i = $session.CreateUpdateInstaller(); $i.Updates = $wanted; $r = $i.Install()
    for ($n = 0; $n -lt $wanted.Count; $n++) { '{0}: {1} {2:X8}' -f $wanted.Item($n).Title, $r.GetUpdateResult($n).ResultCode, $r.GetUpdateResult($n).HResult }
}
& 'C:\Program Files\Windows Defender\MpCmdRun.exe' -SignatureUpdate
Start-Sleep 5
Stop-Job $watch; Receive-Job $watch
'--- seen'
Get-ChildItem C:\seen -File | ForEach-Object { Show $_.FullName }
exit 0
