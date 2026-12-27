#!/usr/bin/env bash
# Installs Windows 11 from Microsoft's evaluation copy in a throwaway virtual machine,
# the way a person would, with the firmware and the security chip that it asks for.
# Usage: make-11.sh FOLDER
#
# FOLDER gets the disk, the SSH key and the monitor socket. The machine answers as
# Administrator on 127.0.0.1:2222 once Windows is installed. Secure Boot is there but
# off, and test signing is off, as on a new machine whose owner prepared it.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
folder=$1
image='https://go.microsoft.com/fwlink/?LinkId=2382600&clcid=0x409&culture=en-us&country=us'
ssh_zip=https://github.com/PowerShell/Win32-OpenSSH/releases/download/v9.8.3.0p2-Preview/OpenSSH-Win64.zip
ssh_hash=0ca131f3a78f404dc819a6336606caec0db1663a692ccc3af1e90232706ada54

mkdir -p "$folder"
cd "$folder"
curl -fsSL --retry 3 -o ssh.zip "$ssh_zip"
echo "$ssh_hash  ssh.zip" | sha256sum -c
ssh-keygen -q -t ed25519 -N '' -f key
aria2c -q -x 16 -s 16 -k 16M --file-allocation=none -o windows.iso "$image"
ls -l windows.iso

# A second CD answers Setup's questions and brings the SSH server.
mkdir -p answers/lab
unzip -q ssh.zip -d answers/lab
cp key.pub "$here/setup.ps1" answers/lab/
password="A1-$(openssl rand -hex 16)"
sed "s/@PASSWORD@/$password/" "$here/unattend-11.xml" > answers/autounattend.xml
genisoimage -quiet -J -r -o answers.iso answers

qemu-img create -q -f raw windows.img 64G
cp /usr/share/OVMF/OVMF_VARS_4M.fd firmware
mkdir tpm
swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=tpm/socket --daemon
sudo qemu-system-x86_64 -daemonize -pidfile qemu.pid -display none -vga std \
    -machine q35,accel=kvm,smm=on -smp 4 -m 8192 -rtc base=utc \
    -cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time \
    -global driver=cfi.pflash01,property=secure,value=on \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    -drive if=pflash,format=raw,file=firmware \
    -chardev socket,id=tpm,path=tpm/socket -tpmdev emulator,id=tpm,chardev=tpm -device tpm-crb,tpmdev=tpm \
    -drive file=windows.img,format=raw,if=none,id=disk,cache=unsafe,discard=unmap -device ide-hd,drive=disk,bus=ide.0,bootindex=2 \
    -drive file=windows.iso,media=cdrom,if=none,id=setup,readonly=on -device ide-cd,drive=setup,bus=ide.1,bootindex=1 \
    -drive file=answers.iso,media=cdrom,if=none,id=answers,readonly=on -device ide-cd,drive=answers,bus=ide.2 \
    -nic user,model=e1000e,hostfwd=tcp:127.0.0.1:2222-:22 \
    -device qemu-xhci -device usb-tablet \
    -monitor unix:monitor,server,nowait
sudo chmod 666 monitor
# The CD wants a key pressed at its first start. Nobody presses one later, so Windows
# then starts from the disk. Not Enter, which would press Setup's Cancel button.
for _ in $(seq 15); do
    echo 'sendkey x' | timeout 20 nc -U -q 1 monitor > /dev/null || true
    sleep 1
done
