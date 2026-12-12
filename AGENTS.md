# FEMU for AI agents

This file tells an automated agent how to build FEMU, start a guest with an
emulated SSD, and run commands in it. Each step runs without questions.
People can use the same steps. The full manual is in
[hw/femu/docs/](hw/femu/docs/README.md).

```
 build FEMU --> guest image --> boot (background) --> wait for SSH
     --> commands in the guest --> poweroff --> wait for QEMU to exit
```

## Host needs

- x86_64 Linux with KVM: `/dev/kvm` must be readable and writable.
- `sudo` without a password prompt, or a cached credential (`sudo -v`).
  The launchers start QEMU with `sudo`.
- Free memory: the SSD size plus 4 GiB for the guest. The default BBSSD
  launcher needs about 17 GiB.
- Network access and `curl` for the guest image download.
- Personalization uses `ssh-keygen`, `qemu-img`, `qemu-system-x86_64` and
  a seed image builder. On Ubuntu, install `openssh-client` and
  `cloud-image-utils` for `ssh-keygen` and `cloud-localds`. The FEMU
  build provides both QEMU binaries.

## 1. Build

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

Success: `./qemu-system-x86_64 -device help | grep -c '"femu'` prints 3.

## 2. Guest image

The fastest way downloads the prebuilt image and adds an SSH key:

```sh
./femu-get-image.sh --user-name "NAME" --email "EMAIL" --org "ORGANIZATION"
```

FEMU asks who downloads the image, to learn about its user community.
Ask your user for the name, email and organization. Do not invent them.
If the user declines, pass `--anonymous` in their place. Without either,
the script stops with exit status 2.

To build the image locally instead, run `./make-guest-image.sh`.

Success: exit status 0 and the file `~/images/u20s.qcow2`. The SSH key of
user `femu` is `~/images/femu-guest-key`. If a build fails, read
`~/images/provision.log`.

## 3. Boot in the background

<!-- femu-untested: needs KVM, sudo and a guest image -->
```bash
sudo -v
./run-blackbox.sh < /dev/null > vm.log 2>&1 &
echo $! > vm.pid
```

One guest uses one SSH port. To run two guests, give each its own
`SSH_PORT` and use the same value for `run-guest-ssh.sh`.

## 4. Wait for SSH

<!-- femu-untested: needs a running guest -->
```bash
for i in $(seq 1 60); do
    ./run-guest-ssh.sh true 2> /dev/null && break
    sleep 5
done
./run-guest-ssh.sh true
```

The guest boots in about 30 seconds. If the last command fails, read
`vm.log`: it holds the QEMU messages and the guest console.

## 5. Commands in the guest

<!-- femu-untested: needs a running guest -->
```bash
./run-guest-ssh.sh sudo nvme list
./run-guest-ssh.sh sudo fio --name=t --filename=/dev/nvme0n1 --direct=1 \
    --ioengine=libaio --rw=randwrite --bs=4k --iodepth=16 --size=1G
```

`/dev/nvme0n1` is the emulated SSD. The guest disk is `/dev/sda`. The
[quick start](hw/femu/docs/getting-started/quick-start.md) shows how to
read the write amplification factor.

## 6. Stop

<!-- femu-untested: needs a running guest -->
```bash
./run-guest-ssh.sh sudo poweroff || true
for i in $(seq 1 60); do
    pgrep -f FEMU-BBSSD-VM > /dev/null || break
    sleep 2
done
```

The emulated SSD lives in host memory. Its data is gone after the guest
stops.

## Rules for agents

- Do not start a second guest on a port that is in use.
- Stop each guest that you start. A guest left running holds its memory.
- Each mode has its own launcher:
  - `run-nossd.sh`, `run-zns.sh` and `run-kvssd.sh`;
  - `run-csd.sh` and `run-blackbox-fdp.sh`.
- With another launcher, steps 3 to 6 stay the same. Only the `pgrep` name
  in step 6 changes.
- Report failures with the FEMU commit (`git rev-parse HEAD`), the
  launcher, `vm.log` and the guest `dmesg`.
