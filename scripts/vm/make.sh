#!/usr/bin/env bash
# Makes and starts a throwaway Windows virtual machine from Microsoft's
# evaluation image. Usage: make.sh FOLDER [CERTIFICATE]
#
# FOLDER gets the disk, the SSH key and the monitor socket. The machine answers
# as Administrator on 127.0.0.1:2222, and reaches this computer at 10.0.2.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
folder=$1 certificate=${2:-}
image='https://go.microsoft.com/fwlink/p/?linkid=2195166&clcid=0x409&culture=en-us&country=us'
ssh_zip=https://github.com/PowerShell/Win32-OpenSSH/releases/download/v9.8.3.0p2-Preview/OpenSSH-Win64.zip
ssh_hash=0ca131f3a78f404dc819a6336606caec0db1663a692ccc3af1e90232706ada54

mkdir -p "$folder"
cd "$folder"
curl -fsSL --retry 3 -o ssh.zip "$ssh_zip"
echo "$ssh_hash  ssh.zip" | sha256sum -c
unzip -q ssh.zip
ssh-keygen -q -t ed25519 -N '' -f key
# One connection gets only a fraction of the speed.
aria2c -q -x 16 -s 16 -k 16M --file-allocation=none -o windows.vhd "$image"
ls -l windows.vhd
qemu-img convert -O raw windows.vhd windows.img
rm windows.vhd

disk=$(sudo losetup --find --show --partscan windows.img)
sudo udevadm settle
lsblk -o NAME,SIZE,FSTYPE,LABEL "$disk"
for part in "$disk"p*; do
    [ "$(sudo blkid -o value -s TYPE "$part")" = ntfs ] || continue
    sudo mkdir -p /mnt/windows
    sudo mount -t ntfs-3g "$part" /mnt/windows
    if [ -d /mnt/windows/Windows ]; then break; fi
    sudo umount /mnt/windows
done
sudo mkdir -p /mnt/windows/lab /mnt/windows/Windows/Panther
sudo cp -r OpenSSH-Win64 key.pub "$here/setup.ps1" /mnt/windows/lab/
if [ -n "$certificate" ]; then sudo cp "$certificate" /mnt/windows/lab/test.cer; fi
password="A1-$(openssl rand -hex 16)"
sed "s/@PASSWORD@/$password/" "$here/unattend.xml" |
    sudo tee /mnt/windows/Windows/Panther/unattend.xml > /dev/null
sudo umount /mnt/windows
sudo losetup -d "$disk"

# The clock is UTC, and `cache=unsafe` only risks a disk nobody keeps.
sudo qemu-system-x86_64 -daemonize -pidfile qemu.pid -display none -vga std \
    -machine pc,accel=kvm -smp 2 -m 4096 -rtc base=utc \
    -cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time \
    -drive file=windows.img,format=raw,if=ide,cache=unsafe \
    -nic user,model=e1000e,hostfwd=tcp:127.0.0.1:2222-:22 \
    -device qemu-xhci \
    -monitor unix:monitor,server,nowait
sudo chmod 666 monitor
