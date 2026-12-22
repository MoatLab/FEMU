#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Configure Intel DSA devices for FEMU's hiops_dsa copy offload (dsa-copy.c).
#
# Layout per device: all 4 engines in group 0; 8 dedicated user WQs of size
# 16 (= the device's 128-entry WQ capacity), block_on_fault on, max_batch 32.
# Requires IOMMU scalable mode (check /sys/bus/dsa/devices/dsaX/pasid_enabled
# == 1; kernel >= 6.x enables it by default with intel_iommu=on). Pure sysfs —
# no accel-config needed. Run as root. Re-runnable: disables devices first.
#
#   sudo ./dsa-setup.sh           # configure + enable all DSA devices
#   sudo ./dsa-setup.sh teardown  # disable everything

set -u

DRV=/sys/bus/dsa/drivers
DEVS=$(ls -d /sys/bus/dsa/devices/dsa[0-9]* 2>/dev/null)
RC=0

[ -n "$DEVS" ] || { echo "no DSA devices" >&2; exit 1; }

w() {
    echo "$2" > "$1" 2>/dev/null || { echo "FAILED: $1 <- $2" >&2; RC=1; }
}

teardown_dev() {
    local dev=$1 name=$(basename $1)
    for wq in $dev/wq*; do
        if [ "$(cat $wq/state)" = enabled ]; then
            echo $(basename $wq) > $DRV/user/unbind
        fi
    done
    [ "$(cat $dev/state)" = enabled ] && echo $name > $DRV/idxd/unbind
    return 0
}

[ "${1:-}" = teardown ] && { for d in $DEVS; do teardown_dev $d; done; exit 0; }

for dev in $DEVS; do
    name=$(basename $dev)
    teardown_dev $dev

    for e in $dev/engine*; do
        w $e/group_id 0
    done

    # WQ sizing: a DSA WQ needs >=32 entries for near-max engine throughput
    # (Intel DSA user guide; measured on flex16: size-16 WQs cap lower than
    # size-64). The per-device WQ-size budget is max_work_queues_size (128),
    # so configure NWQ WQs of size (budget/NWQ) with size>=32 rather than 8x16.
    # NWQ=4 -> 4x32 keeps a WQ per engine while hitting the >=32 sweet spot.
    budget=$(cat $dev/max_work_queues_size 2>/dev/null); budget=${budget:-128}
    nwq=${DSA_NWQ:-4}
    wqsz=$((budget / nwq)); [ $wqsz -lt 32 ] && wqsz=32
    i=0
    for wq in $dev/wq*; do
        if [ $i -ge $nwq ]; then break; fi
        w $wq/group_id 0
        w $wq/mode dedicated
        w $wq/size $wqsz
        w $wq/type user
        w $wq/driver_name user
        w $wq/name femu$i
        w $wq/priority 10
        # BOF needs PRS, which this platform's WQ-enable rejects (cmd_status
        # 0x25 ERR_BOF_EN); dsa-copy.c handles bof=0 (faults repaired by CPU)
        w $wq/block_on_fault 0
        w $wq/max_batch_size 32
        w $wq/max_transfer_size 2097152
        i=$((i + 1))
    done

    if ! echo $name > $DRV/idxd/bind; then
        echo "enable $name failed: cmd_status=$(cat $dev/cmd_status)" >&2
        RC=1
        continue
    fi
    for wq in $dev/wq*; do
        if ! echo $(basename $wq) > $DRV/user/bind 2>/dev/null; then
            sts=$(cat $dev/cmd_status)
            echo "bind $(basename $wq) failed: cmd_status=$sts" >&2
            RC=1
        fi
    done
    echo "$name: $(cat $dev/state)"
done

chmod a+rw /dev/dsa/wq* 2>/dev/null
echo "/dev/dsa: $(ls /dev/dsa 2>/dev/null | tr '\n' ' ')"
exit $RC
