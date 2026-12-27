# Looks for Windows' own updates, and with -Install also installs them. Runs as the system
# in the virtual machine, because Windows does not let anybody do this over SSH.
param([switch]$Install)
$ErrorActionPreference = 'Stop'
$log = if ($Install) { 'C:\lab\installed.txt' } else { 'C:\lab\found.txt' }
function Say($Text) { Add-Content $log "$(Get-Date -Format T) $Text" -Encoding ascii }

try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $all = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates
    $wanted = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($update in $all) {
        Say "found $($update.Title)"
        if ($update.Title -match 'Cumulative Update') {
            $update.AcceptEula()
            [void]$wanted.Add($update)
        }
    }
    if ($Install) {
        if (-not $wanted.Count) { throw 'nothing to install' }
        $download = $session.CreateUpdateDownloader()
        $download.Updates = $wanted
        Say "downloaded, result $($download.Download().ResultCode)"
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $wanted
        $result = $installer.Install()
        for ($at = 0; $at -lt $wanted.Count; $at++) {
            $one = $result.GetUpdateResult($at)
            Say ('installed {0}, result {1}, error {2:X8}' -f $wanted.Item($at).Title, $one.ResultCode, $one.HResult)
        }
    }
    Say 'done'
} catch {
    Say "failed: $_"
}
