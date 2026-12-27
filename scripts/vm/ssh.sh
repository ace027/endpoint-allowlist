# Talks to the Windows in the virtual machine. To be sourced, with $folder set to what
# the machine was made in.
options=(-i "$folder/key" -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=6)
windows() { timeout "${patience:-900}" ssh -p 2222 "${options[@]}" Administrator@127.0.0.1 "$@"; }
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

# Before the desktop appears, Windows 11 brings itself up to date and may restart.
wait_for_windows_11() {
    wait_for 'Windows 11 is installed and shows its desktop' 4500 'tasklist.exe /fi "username eq LAB\Administrator" /fi "imagename eq explorer.exe" | find.exe "explorer.exe"'
}
send() { timeout 600 scp -P 2222 "${options[@]}" -r "$1" "Administrator@127.0.0.1:$2"; }
