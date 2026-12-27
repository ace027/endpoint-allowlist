#!/usr/bin/env bash
# Prints the virtual machine's screen as text that `base64 -d` turns into a PNG.
# Usage: screen.sh FOLDER
set -euo pipefail
cd "$1" # The machine itself runs in another folder.
echo "screendump $PWD/screen.ppm" | timeout 20 nc -U -q 1 monitor > /dev/null || true
sleep 1
sudo chmod 644 screen.ppm
pnmscale -xsize 640 screen.ppm | pnmquant 16 2> /dev/null | pnmtopng 2> /dev/null | base64 -w 200
