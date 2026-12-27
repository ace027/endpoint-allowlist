#!/usr/bin/env bash
# Goes through the kit on the Windows 11 that scripts/vm/make-11.sh installed, with the
# restarts in between. Usage: test-11.sh FOLDER KIT
set -euo pipefail
folder=$1 kit=$2
source "$(dirname "$0")/../scripts/vm/ssh.sh"
stage() {
    echo "--- $1"
    windows "set GITHUB_ACTIONS=true&& powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\test.ps1 -Kit C:\\lab\\kit -Stage $1"
}

wait_for_windows_11
windows 'ver & type C:\lab\setup.log & reg.exe query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v DisplayVersion & reg.exe query HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy /v VerifiedAndReputablePolicyState & manage-bde.exe -status C: & bcdedit.exe'
send "$kit" C:/lab/kit
send "$(dirname "$0")/test.ps1" C:/lab/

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
stage Install
restart
stage Restarted
stage Try
restart
stage Restarted
stage Remove
restart
echo 'All of it worked on Windows 11'
