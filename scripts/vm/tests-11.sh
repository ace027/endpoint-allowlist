#!/usr/bin/env bash
# Runs tests on the Windows 11 that make-11.sh installed, at its desktop, as somebody
# would who sits there. Usage: tests-11.sh FOLDER FILES
#
# FILES holds the test programs, what they need, and a PostgreSQL in "pgsql".
set -euo pipefail
folder=$1 files=$2
source "$(dirname "$0")/ssh.sh"

wait_for_windows_11
windows 'ver & reg.exe query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v DisplayVersion'
send "$files" C:/lab/files
send "$(dirname "$0")/tests-11.ps1" C:/lab/
powershell='powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\lab\tests-11.ps1'
windows "$powershell -Prepare"
restart
wait_for_windows_11
windows 'schtasks.exe /create /tn tests /sc once /st 00:00 /ru LAB\Administrator /it /rl highest /tr "'"$powershell"'" && schtasks.exe /run /tn tests'
# Everything takes many times longer than on a real computer.
wait_for 'The tests ended' 2700 'type C:\lab\ended.txt' || true
windows 'type C:\lab\tests.log & type C:\lab\files\postgres.log' || true
windows 'find.exe "all passed" C:\lab\ended.txt'
