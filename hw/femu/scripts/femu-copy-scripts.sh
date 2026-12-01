#!/bin/bash
# Huaicheng <huaicheng@cs.uchicago.edu>
# Copy necessary scripts for running FEMU

FSD="../femu-scripts"

CPL=(pkgdep.sh femu-compile.sh make-guest-image.sh femu-get-image.sh
     run-guest-ssh.sh
     run-whitebox.sh run-blackbox.sh run-blackbox-fdp.sh run-nossd.sh
     run-zns.sh run-csd.sh run-kvssd.sh pin.sh ftk)

echo ""
echo "==> Copying following FEMU script to current directory:"
for f in "${CPL[@]}"
do
	if [[ ! -e $FSD/$f ]]; then
		echo "Make sure you are under build-femu/ directory!"
		exit
	fi
	cp -r $FSD/$f . && echo "    --> $f"
done
echo "Done!"
echo ""
