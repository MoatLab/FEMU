#!/bin/bash
set -euo pipefail

NRCPUS="$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo)"
FEMU_CONFIGURE_OPTS=""
# QEMU's configure turns -Werror on in a git tree; FEMU leaves it to --werror
WERROR="--disable-werror"
DO_CLEAN=0

for arg in "$@"; do
    case "$arg" in
        --enable-csd-ubpf)
            FEMU_CONFIGURE_OPTS="${FEMU_CONFIGURE_OPTS} --enable-femu-csd-ubpf"
            ;;
        --enable-csd-ubpf=*)
            UBPF_PATH="${arg#*=}"
            FEMU_CONFIGURE_OPTS="${FEMU_CONFIGURE_OPTS} --enable-femu-csd-ubpf -Dfemu_csd_ubpf_path=${UBPF_PATH}"
            ;;
        --werror)
            # off by default: a newer compiler can warn in QEMU code
            WERROR="--enable-werror"
            ;;
        --clean)
            DO_CLEAN=1
            ;;
        *)
            echo "Unknown option: $arg"
            echo "Usage: $0 [--clean]" \
                 "[--enable-csd-ubpf[=/path/to/ubpf-cemu]] [--werror]"
            exit 1
            ;;
    esac
done

if [[ "$DO_CLEAN" -eq 1 ]]; then
    make clean || true
fi

# FEMU emulates an SSD; none of QEMU's network block drivers are used, and their
# headers move under us -- libnfs 6 changed nfs_pread_async and broke the build
# on newer distributions. Leave them out.
if [[ "$DO_CLEAN" -eq 1 || ! -f build.ninja || \
      -n "$FEMU_CONFIGURE_OPTS" || "$WERROR" == "--enable-werror" ]]; then
    ../configure --enable-kvm --target-list=x86_64-softmmu --enable-slirp \
                 --disable-libnfs --disable-libiscsi --disable-curl \
                 ${WERROR} ${FEMU_CONFIGURE_OPTS} || {
        echo "===> FEMU configure failed"
        exit 1
    }
fi

make -j "$NRCPUS" || {
    echo "===> FEMU compilation failed"
    exit 1
}

echo ""
echo "===> FEMU compilation done ..."
echo ""
