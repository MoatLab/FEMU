<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->

# Automated VM boot runbook

This runbook tells an automated agent or operator how to build FEMU, boot a
guest VM with an emulated SSD, run commands inside it over SSH, and shut it
down cleanly without interactive prompts. For coding-agent engineering rules
(seams, invariants, unit tests, and qtests), see [AGENTS.md](../../../../AGENTS.md).

```text
 build FEMU --> guest image --> boot (background) --> wait for SSH
     --> commands in the guest --> poweroff --> wait for QEMU to exit
```

## Host requirements

- x86_64 Linux with KVM (`/dev/kvm` readable and writable).
- Passwordless `sudo` or a cached credential (`sudo -v`), as launchers invoke
  QEMU with `sudo`.
- Free RAM covering the SSD size plus 4 GiB for the guest (~17 GiB for the
  default BBSSD launcher).
- `curl`, `ssh-keygen`, `cloud-localds` (`openssh-client`, `cloud-image-utils`).

## 1. Build

<!-- femu-untested: clones upstream and runs sudo pkgdep -->
```sh
git clone https://github.com/MoatLab/FEMU.git
cd FEMU
mkdir build-femu
cd build-femu
cp ../femu-scripts/femu-copy-scripts.sh .
./femu-copy-scripts.sh
sudo ./pkgdep.sh
./femu-compile.sh
```

Success: `./qemu-system-x86_64 -device help | grep -c '"femu'` prints `3`.

## 2. Guest image

Download the prebuilt image and personalize it with an SSH key:

<!-- femu-untested: network download of guest image -->
```sh
./femu-get-image.sh --user-name "NAME" --email "EMAIL" --org "ORGANIZATION"
```

Ask the user for name, email, and organization (or pass `--anonymous` if they
decline). To build locally instead, run `./make-guest-image.sh`.

Success: `~/images/u20s.qcow2` and SSH key `~/images/femu-guest-key`.

## 3. Boot in the background

<!-- femu-untested: needs KVM, sudo and a guest image -->
```bash
sudo -v
./run-blackbox.sh < /dev/null > vm.log 2>&1 &
echo $! > vm.pid
```

Use a distinct `SSH_PORT` for each concurrent guest and pass the same value to
`run-guest-ssh.sh`.

## 4. Wait for SSH

<!-- femu-untested: needs a running guest -->
```bash
for i in $(seq 1 60); do
    ./run-guest-ssh.sh true 2> /dev/null && break
    sleep 5
done
./run-guest-ssh.sh true
```

## 5. Run commands in the guest

<!-- femu-untested: needs a running guest -->
```bash
./run-guest-ssh.sh sudo nvme list
./run-guest-ssh.sh sudo fio --name=t --filename=/dev/nvme0n1 --direct=1 \
    --ioengine=libaio --rw=randwrite --bs=4k --iodepth=16 --size=1G
```

`/dev/nvme0n1` is the emulated SSD; `/dev/sda` is the guest root disk. See
[quick start](quick-start.md) for reading write amplification and C0h stats.

## 6. Stop

<!-- femu-untested: needs a running guest -->
```bash
./run-guest-ssh.sh sudo poweroff || true
for i in $(seq 1 60); do
    pgrep -f FEMU-BBSSD-VM > /dev/null || break
    sleep 2
done
```

## Operational rules

- Never start two guests on the same `SSH_PORT`.
- Always power off every guest you start so host RAM is released.
- Mode launchers: `run-nossd.sh`, `run-blackbox.sh`, `run-blackbox-fdp.sh`,
  `run-zns.sh`, `run-kvssd.sh`, `run-csd.sh`, `run-cxlssd.sh`.
- Report failures with `git rev-parse HEAD`, the launcher, `vm.log`, and guest
  `dmesg`.
