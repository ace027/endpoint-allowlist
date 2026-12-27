#!/usr/bin/env bash
# Goes through the kit on the Windows 11 that scripts/vm/make-11.sh installed, with the
# restarts in between. Usage: test-11.sh FOLDER KIT
set -euo pipefail
folder=$1 kit=$2
options=(-i "$folder/key" -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=6)
windows() { timeout "${patience:-900}" ssh -p 2222 "${options[@]}" Administrator@127.0.0.1 "$@"; }
stage() {
    echo "--- $1"
    windows "set GITHUB_ACTIONS=true&& powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\test.ps1 -Kit C:\\lab\\kit -Stage $1"
}
# Counts the seconds until SSH answers with what a command prints.
wait_for() {
    local what=$1 limit=$2 command=$3
    SECONDS=0
    until patience=20 windows "$command" > /dev/null 2>&1; do
        if ((SECONDS > limit)); then echo "gave up waiting: $what"; return 1; fi
        sleep 5
    done
    echo "$what: ${SECONDS} s"
}
restart() {
    windows 'shutdown.exe /r /t 0 /f' || true
    SECONDS=0
    while patience=10 windows 'exit 0' > /dev/null 2>&1; do
        if ((SECONDS > 180)); then echo 'Windows does not go down'; return 1; fi
        sleep 1
    done
    wait_for 'Windows is back' 900 'exit 0'
}

# Before the desktop appears, Windows brings itself up to date and may restart.
wait_for 'Windows 11 is installed and shows its desktop' 4500 'tasklist.exe /fi "username eq LAB\Administrator" /fi "imagename eq explorer.exe" | find.exe "explorer.exe"'
windows 'ver & type C:\lab\setup.log & reg.exe query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v DisplayVersion & reg.exe query HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy /v VerifiedAndReputablePolicyState & manage-bde.exe -status C: & bcdedit.exe'
timeout 600 scp -P 2222 "${options[@]}" -r "$kit" Administrator@127.0.0.1:C:/lab/kit
timeout 60 scp -P 2222 "${options[@]}" "$(dirname "$0")/test.ps1" Administrator@127.0.0.1:C:/lab/

echo 'A new Windows 11 has Smart App Control waiting, and setup says so'
if shown=$(stage Install); then echo "$shown"; echo 'setup did not stop'; exit 1; fi
echo "$shown"
grep -q 'Smart App Control' <<< "$shown"
# What the switch in Windows Security does.
windows 'reg.exe add HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy /v VerifiedAndReputablePolicyState /t REG_DWORD /d 0 /f'
restart
windows 'reg.exe query HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy /v VerifiedAndReputablePolicyState'

echo 'Setup asks for a restart first'
if shown=$(stage Install); then echo "$shown"; echo 'setup did not stop'; exit 1; fi
echo "$shown"
grep -q 'RESTART the virtual machine' <<< "$shown"
restart
if ! stage Install; then
    timeout 60 scp -P 2222 "${options[@]}" "$(dirname "$0")/diag.ps1" Administrator@127.0.0.1:C:/lab/
    windows 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\lab\diag.ps1'
    exit 1
fi
restart
stage Restarted
stage Try
restart
stage Restarted
stage Remove
restart
echo 'All of it worked on Windows 11'
