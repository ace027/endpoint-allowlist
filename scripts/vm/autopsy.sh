#!/usr/bin/env bash
# Switches the virtual machine off and shows what its disk says went wrong.
# Usage: autopsy.sh FOLDER
set -euo pipefail
cd "$1"
echo quit | nc -U -q 1 monitor > /dev/null || true
sleep 2
disk=$(sudo losetup --find --show --partscan --read-only windows.img)
sudo udevadm settle
sudo mount -t ntfs-3g -o ro,force "${disk}p1" /mnt/windows
echo "The agent's log:"
sudo tail -n 150 "/mnt/windows/Program Files/EndpointAllowlist/data/agent.log" || true
echo "Crash dumps:"
sudo ls -l /mnt/windows/Windows/Minidump /mnt/windows/Windows/MEMORY.DMP || true
echo "Windows' own log:"
pip install --quiet --break-system-packages python-evtx
sudo cp /mnt/windows/Windows/System32/winevt/Logs/System.evtx system.evtx
sudo chmod 644 system.evtx
python3 - << 'PYTHON'
import re
from Evtx.Evtx import Evtx
with Evtx("system.evtx") as log:
    for record in list(log.records())[-70:]:
        text = record.xml()
        found = lambda pattern: (re.findall(pattern, text) or [""])[0]
        data = re.findall(r"<Data[^>]*>([^<]*)</Data>", text)
        print(found(r'SystemTime="([^"]*)"')[:19], found(r'Provider Name="([^"]*)"'),
              found(r"<EventID[^>]*>(\d+)"), "|".join(data)[:200])
PYTHON
