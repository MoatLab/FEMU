#!/bin/bash
# Copy necessary scripts for building and running FEMU into build-femu/.
set -euo pipefail

FSD="../femu-scripts"

CPL=(pkgdep.sh femu-compile.sh make-guest-image.sh femu-get-image.sh
     run-guest-ssh.sh femu-profile.py
     run-whitebox.sh run-blackbox.sh run-blackbox-fdp.sh run-nossd.sh
     run-zns.sh run-csd.sh run-kvssd.sh run-cxlssd.sh pin.sh
     femu-placement.py ftk)

echo ""
echo "==> Copying following FEMU scripts to current directory:"
for f in "${CPL[@]}"; do
    if [[ ! -e "$FSD/$f" ]]; then
        echo "Error: $FSD/$f not found (run from build-femu/)" >&2
        exit 1
    fi
    cp -r "$FSD/$f" . && echo "    --> $f"
done
echo "Done!"
echo ""
