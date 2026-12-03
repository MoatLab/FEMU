#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Run QEMU's generic fuzzer on a FEMU device. The configs live here, in
# hw/femu, so that FEMU does not change tests/qtest/fuzz. generic-fuzz
# reads the device line from QEMU_FUZZ_ARGS and QEMU_FUZZ_OBJECTS.
#
#   femu-generic-fuzz.sh TARGET FUZZER [libFuzzer arguments]
#   femu-generic-fuzz.sh --list
#   femu-generic-fuzz.sh --args TARGET
#
# Each config sets x-fuzz: no poller or FTL thread starts, so every input
# runs on the fuzzer's thread (hw/femu/docs/guides/testing.md).
set -euo pipefail

M="-machine pc -nodefaults -device femu"
G="secsz=512,secs_per_pg=8,pgs_per_blk=4,blks_per_pl=80,pls_per_lun=1"
Z="secsz=512,zns_num_ch=1,zns_num_lun=1,zns_num_plane=2,zns_num_blk=32"
declare -A ARGS=(
    [nossd]="$M,femu_mode=2,devsz_mb=16,queues=2,x-fuzz=on"
    [bbssd]="$M,femu_mode=1,devsz_mb=1,queues=2,$G,luns_per_ch=1,nchs=1"
    [zns]="$M,femu_mode=3,devsz_mb=32,queues=2,$Z,zns_flash_type=1"
    [cmb]="$M,femu_mode=2,devsz_mb=16,queues=2,cmbsz=0x400000,cmbloc=2"
    [control]="$M,femu_mode=2,devsz_mb=16,queues=2,x-fuzz=on"
)
ARGS[bbssd]+=",x-fuzz=on"
ARGS[zns]+=",x-fuzz=on"
ARGS[cmb]+=",x-fuzz=on"
ARGS[control]+=",x-fuzz-control=on"
ORDER=(nossd bbssd zns cmb control)

usage() {
    echo "usage: $0 TARGET FUZZER [libFuzzer arguments]" >&2
    echo "       $0 --list | --args TARGET" >&2
    echo "targets: ${ORDER[*]}" >&2
    exit 2
}

case ${1:-} in
--list)
    for t in "${ORDER[@]}"; do
        printf '%s\t%s\n' "$t" "${ARGS[$t]}"
    done
    exit 0
    ;;
--args)
    [[ -n ${2:-} && -n ${ARGS[${2}]:-} ]] || usage
    printf '%s\n' "${ARGS[$2]}"
    exit 0
    ;;
esac
(($# >= 2)) || usage
t=$1
fuzzer=$2
shift 2
[[ -n ${ARGS[$t]:-} ]] || { echo "unknown target: $t" >&2; usage; }
export QEMU_FUZZ_ARGS="${ARGS[$t]}"
export QEMU_FUZZ_OBJECTS=femu
# A predefined QEMU config sets this too; without it a read of an address
# the fuzzer filled twice would fetch the newer pattern.
export QEMU_AVOID_DOUBLE_FETCH=1
exec "$fuzzer" --fuzz-target=generic-fuzz "$@"
