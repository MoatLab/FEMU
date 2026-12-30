# Builds the NAND media unit test (tests/unit/test-femu-nand-media.c) without
# QEMU. The media layer (hw/femu/nand/nand-media.c) includes only qemu/osdep.h
# and its own header, so it compiles against the stub in qemu/ here. That keeps
# this path in the millisecond range: no QEMU build, no guest, no hardware. CI
# runs it before installing the build dependencies; `make check-unit` in a
# configured build directory runs the same test through meson.
# Run with `make -C hw/femu/tests check`.
#
# The media source is built at the project's own warning level; only the test
# is held to -Wextra -Werror, so this cannot start failing on unrelated code.
CFLAGS_TEST ?= -O2 -Wall -Wextra -Werror -std=gnu11
CFLAGS_LIB  ?= -O2 -Wall -std=gnu11
ROOT = ../../..
TEST_SRC = unit/test-nand-media.c
# the stub directory first, so qemu/osdep.h resolves here and not in QEMU
INCLUDES = -I. -I$(ROOT) -I.. -I../nand -I../cxlssd
PKG_CONFIG ?= pkg-config
HOST_ARCH := $(shell uname -m)
GLIB_INCLUDES = $(INCLUDES) -Iunit \
                -I$(ROOT)/host/include/$(HOST_ARCH) \
                -I$(ROOT)/host/include/generic \
                -I$(ROOT)/include \
                -Wno-missing-include-dirs \
                $(shell $(PKG_CONFIG) --cflags glib-2.0) \
                -include assert.h -include inttypes.h -include math.h \
                -include glib.h -include qemu/compiler.h \
                '-DARRAY_SIZE(x)=(sizeof(x) / sizeof((x)[0]))' \
                '-DROUND_UP(n, d)=(((n) + (d) - 1) & -(0 ? (n) : (d)))'
GLIB_LIBS = $(shell $(PKG_CONFIG) --libs glib-2.0)
CFLAGS_GLIB_TEST = $(CFLAGS_TEST) -Wno-unused-parameter -Wno-sign-compare \
                   -Wno-missing-field-initializers
# GLib-based tests are skipped only in the first CI pass before GLib install.
HAVE_GLIB := $(shell $(PKG_CONFIG) --exists glib-2.0 && echo 1)
UNIT_TESTS = test-femu-nand-media test-femu-hybrid-oracle test-femu-cxl-spte \
             test-femu-cxl-cca-ring test-femu-kv-model test-femu-onfi-timing \
             test-femu-kv-lsm test-femu-kv-pack test-femu-gc-fw \
             test-femu-fsched test-femu-causal-dag test-femu-dram-bank
ifeq ($(HAVE_GLIB),1)
UNIT_TESTS += test-femu-cxl-cache test-femu-pqueue test-femu-cpl-queue \
              test-femu-ftl-index test-femu-opal test-femu-hpke \
              test-femu-kmip test-femu-tier-math test-femu-rber-math \
              test-femu-precon-math test-femu-nand-profile \
              test-femu-ext-ops test-femu-checkpoint-chunks \
              test-femu-stream \
              test-femu-zns-ftl-math test-femu-ftl-engine \
              test-femu-plugin-abi
endif

test-femu-nand-media: $(TEST_SRC) nand-media.o ../nand/nand-media.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ $(TEST_SRC) nand-media.o

test-femu-gc-fw: unit/test-gc-fw.c nand-media.o ../nand/nand-media.h \
                 ../bbssd/ftl-gc-fw-math.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ unit/test-gc-fw.c nand-media.o

nand-media.o: ../nand/nand-media.c ../nand/nand-media.h
	$(CC) $(CFLAGS_LIB) $(INCLUDES) -c -o $@ ../nand/nand-media.c

onfi.o: ../nand/onfi.c ../nand/onfi.h
	$(CC) $(CFLAGS_LIB) $(INCLUDES) -c -o $@ ../nand/onfi.c

test-femu-onfi-timing: unit/test-onfi-timing.c nand-media.o onfi.o \
                       ../nand/nand-media.h ../nand/onfi.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ unit/test-onfi-timing.c \
	    nand-media.o onfi.o

test-femu-kv-model: unit/test-kv-model.c ../kvssd/kv-model.c ../kvssd/kv-model.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ unit/test-kv-model.c \
	    ../kvssd/kv-model.c -lm

# the test includes kv-lsm.c itself, to make its allocations fail on cue
test-femu-kv-lsm: unit/test-kv-lsm.c ../kvssd/kv-lsm.c ../kvssd/kv-lsm.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ unit/test-kv-lsm.c

# the test includes kv-pack.c itself, to make its allocations fail on cue
test-femu-kv-pack: unit/test-kv-pack.c ../kvssd/kv-pack.c ../kvssd/kv-pack.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ unit/test-kv-pack.c

# the test includes femu-fsched.c and femu-frec.c itself: the parser, the
# matcher and the record ring need no QEMU
test-femu-fsched: unit/test-fsched.c ../femu-fsched.c ../femu-fsched.h \
                  ../femu-frec.c ../femu-frec.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -pthread -o $@ unit/test-fsched.c

test-femu-causal-dag: unit/test-causal-dag.c ../femu-causal.c \
                      ../inc/femu-model.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ unit/test-causal-dag.c \
	    ../femu-causal.c

test-femu-dram-bank: unit/test-dram-bank.c ../inc/femu-dram.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ unit/test-dram-bank.c

test-femu-hybrid-oracle: unit/test-hybrid-oracle.c unit/hybrid-oracle.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ $<

test-femu-cxl-cache: unit/test-cxl-cache.c ../cxlssd/cache.c ../cxlssd/cache.h \
                     ../cxlssd/der.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) $(shell $(PKG_CONFIG) --cflags glib-2.0) \
	    -o $@ unit/test-cxl-cache.c ../cxlssd/cache.c \
	    $(shell $(PKG_CONFIG) --libs glib-2.0)

test-femu-cxl-spte: unit/test-cxl-spte.c ../cxlssd/spte.h ../cxlssd/spt.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -o $@ $<

# The guest library and the device's ring consumer, in one process. The
# library directory comes first: the device has its own cca.h.
test-femu-cxl-cca-ring: unit/test-cxl-cca-ring.c ../cxlssd/cca-ring.c \
                        ../cxlssd/cca-ring.h ../cxlssd/cca-abi.h \
                        ../tools/cca/cca.c ../tools/cca/cca.h
	$(CC) $(CFLAGS_TEST) $(INCLUDES) -I../tools/cca -I../cxlssd -pthread \
	    -o $@ unit/test-cxl-cca-ring.c ../cxlssd/cca-ring.c \
	    ../tools/cca/cca.c

aes.o: $(ROOT)/crypto/aes.c $(ROOT)/include/crypto/aes.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -c -o $@ $(ROOT)/crypto/aes.c

crc32c.o: $(ROOT)/util/crc32c.c $(ROOT)/include/qemu/crc32c.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -include sys/uio.h \
	    -c -o $@ $(ROOT)/util/crc32c.c

test-femu-stream: unit/test-stream.c ../femu-stream.c ../femu-stream.h \
                  crc32c.o
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -include sys/uio.h -o $@ \
	    unit/test-stream.c ../femu-stream.c crc32c.o $(GLIB_LIBS)

test-femu-pqueue: unit/test-pqueue.c ../lib/pqueue.c ../inc/pqueue.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-pqueue.c ../lib/pqueue.c $(GLIB_LIBS)

test-femu-cpl-queue: unit/test-cpl-queue.c ../lib/pqueue.c \
                     ../inc/cpl-queue.h ../inc/pqueue.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-cpl-queue.c ../lib/pqueue.c $(GLIB_LIBS)

test-femu-ftl-index: unit/test-ftl-index.c ../bbssd/ftl-index.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-ftl-index.c $(GLIB_LIBS)

test-femu-tier-math: unit/test-tier-math.c ../bbssd/ftl-tier-math.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-tier-math.c $(GLIB_LIBS)

test-femu-rber-math: unit/test-rber-math.c ../bbssd/ftl-rber-math.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-rber-math.c $(GLIB_LIBS) -lm

test-femu-precon-math: unit/test-precon-math.c ../bbssd/ftl-precon-math.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-precon-math.c $(GLIB_LIBS)

test-femu-nand-profile: unit/test-nand-profile.c ../nand/nand-profile.c \
                        ../nand/nand-profile.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-nand-profile.c ../nand/nand-profile.c $(GLIB_LIBS)

test-femu-checkpoint-chunks: unit/test-checkpoint-chunks.c \
                             ../femu-checkpoint.c ../femu-checkpoint.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE \
	    -o $@ unit/test-checkpoint-chunks.c $(GLIB_LIBS) -lz

test-femu-zns-ftl-math: unit/test-zns-ftl-math.c ../zns/zns-math.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-zns-ftl-math.c $(GLIB_LIBS)

MODEL_ENGINE_SRCS = ../nand/nand-media.c ../nand/onfi.c ../nand/nand.c \
                    ../lib/pqueue.c ../femu-causal.c ../femu-plugin-loader.c \
                    ../bbssd/ftl-engine.c ../zns/zftl-engine.c
CORE_OBJS = core-nand-media.o core-onfi.o core-nand.o core-pqueue.o \
            core-causal.o core-plugin-loader.o core-ftl-engine.o \
            core-zftl-engine.o core-kv-model.o core-kv-lsm.o core-kv-pack.o

core-nand-media.o: ../nand/nand-media.c ../nand/nand-media.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-onfi.o: ../nand/onfi.c ../nand/onfi.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-nand.o: ../nand/nand.c ../nand/nand.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-pqueue.o: ../lib/pqueue.c ../inc/pqueue.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-causal.o: ../femu-causal.c ../inc/femu-model.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-plugin-loader.o: ../femu-plugin-loader.c ../femu-plugin-loader.h \
                      ../inc/femu-plugin.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-ftl-engine.o: ../bbssd/ftl-engine.c ../inc/femu-model.h ../bbssd/ftl.h \
                   ../bbssd/ftl-internal.h ../bbssd/ftl-geometry.h \
                   ../femu-plugin-loader.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-zftl-engine.o: ../zns/zftl-engine.c ../inc/femu-model.h \
                    ../zns/zns-math.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-kv-model.o: ../kvssd/kv-model.c ../kvssd/kv-model.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-kv-lsm.o: ../kvssd/kv-lsm.c ../kvssd/kv-lsm.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

core-kv-pack.o: ../kvssd/kv-pack.c ../kvssd/kv-pack.h
	$(CC) $(CFLAGS_LIB) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE -c -o $@ $<

libfemu-core.a: $(CORE_OBJS)
	$(AR) rcs $@ $(CORE_OBJS)

example-policy-plugin.so: ../tools/femu-plugin-sdk/example-policy-plugin.c \
                          ../inc/femu-plugin.h
	$(CC) -O2 -Wall -Wextra -Werror -std=gnu11 -fPIC -shared \
	    -I../inc -o $@ ../tools/femu-plugin-sdk/example-policy-plugin.c

test-femu-plugin-abi: unit/test-plugin-abi.c libfemu-core.a \
                  example-policy-plugin.so ../inc/femu-plugin.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE \
	    -o $@ unit/test-plugin-abi.c libfemu-core.a $(GLIB_LIBS) -ldl -lm

test-femu-ftl-engine: unit/test-ftl-engine.c libfemu-core.a \
                      ../inc/femu-model.h ../bbssd/ftl.h \
                      ../bbssd/ftl-internal.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE \
	    -o $@ unit/test-ftl-engine.c libfemu-core.a $(GLIB_LIBS) -ldl -lm

femu-model: ../tools/femu-model/femu-model.c libfemu-core.a \
            ../inc/femu-model.h ../bbssd/ftl.h ../bbssd/ftl-internal.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -DFEMU_UNIT_STANDALONE \
	    -o $@ ../tools/femu-model/femu-model.c libfemu-core.a \
	    $(GLIB_LIBS) -ldl -lm

test-femu-ext-ops: unit/test-ext-ops.c ../femu-ext-ops.c ../femu-ext-ops.h \
                   ../bbssd/ftl-ops.c ../bbssd/ftl-ops.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-ext-ops.c ../femu-ext-ops.c ../bbssd/ftl-ops.c \
	    $(GLIB_LIBS)

test-femu-hpke: unit/test-hpke.c ../femu-hpke.c ../femu-hpke.h
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-hpke.c ../femu-hpke.c $(GLIB_LIBS)

test-femu-kmip: unit/test-kmip.c ../femu-kmip.c ../femu-kmip.h aes.o
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-kmip.c ../femu-kmip.c aes.o $(GLIB_LIBS)

test-femu-opal: unit/test-opal.c ../femu-opal.c ../femu-opal.h \
                ../femu-hpke.c ../femu-hpke.h ../femu-kmip.c ../femu-kmip.h \
                aes.o
	$(CC) $(CFLAGS_GLIB_TEST) $(GLIB_INCLUDES) -o $@ \
	    unit/test-opal.c ../femu-opal.c ../femu-hpke.c ../femu-kmip.c \
	    aes.o $(GLIB_LIBS)

ifeq ($(HAVE_GLIB),1)
check-model-cli: femu-model
	python3 check-model-cli.py ./femu-model

check: check-model-cli
endif

check: $(UNIT_TESTS)
	@for t in $(UNIT_TESTS); do ./$$t || exit 1; done
ifneq ($(HAVE_GLIB),1)
	@echo "SKIP test-femu-cxl-cache: glib-2.0 not found"
endif

# Needs a built binary and qos-test; QEMU and QOS_TEST name them, build/ by
# default. The example check runs its planted mistakes first, so a check that
# stopped catching them fails here instead of passing every document.
QEMU ?= $(ROOT)/build/qemu-system-x86_64
QOS_TEST ?= $(ROOT)/build/tests/qtest/qos-test
check-docs:
	python3 ../scripts/gen-property-docs.py --check --qemu $(QEMU)
	python3 ../scripts/gen-mode-table.py --check
	python3 ../scripts/check-doc-links.py
	python3 ../scripts/check-changelog-hashes.py ../docs/CHANGELOG.md
	python3 ../scripts/check-doc-examples.py --self-test --qemu $(QEMU) \
	    --qos-test $(QOS_TEST)
	python3 ../scripts/check-doc-examples.py --qemu $(QEMU) \
	    --qos-test $(QOS_TEST)

# The host tools start QEMU under qtest and plant their own faults, so a
# check that stopped catching them fails here.
check-tools:
	python3 ../scripts/femu-stat.py --self-test --qemu $(QEMU)
	python3 ../scripts/femu-config-check.py --self-test --qemu $(QEMU)

clean:
	rm -f test-femu-nand-media test-femu-hybrid-oracle \
	      test-femu-cxl-cache test-femu-cxl-spte test-femu-cxl-cca-ring \
	      test-femu-kv-model test-femu-onfi-timing test-femu-kv-lsm \
	      test-femu-kv-pack test-femu-gc-fw test-femu-fsched \
	      test-femu-pqueue test-femu-cpl-queue test-femu-ftl-index \
	      test-femu-opal \
	      test-femu-hpke test-femu-kmip test-femu-tier-math \
	      test-femu-rber-math test-femu-precon-math \
	      test-femu-nand-profile test-femu-ext-ops \
	      test-femu-checkpoint-chunks test-femu-stream \
	      test-femu-zns-ftl-math \
	      test-femu-causal-dag test-femu-dram-bank \
	      test-femu-ftl-engine test-femu-plugin-abi example-policy-plugin.so \
	      femu-model libfemu-core.a \
	      $(CORE_OBJS) nand-media.o onfi.o aes.o crc32c.o

.PHONY: check check-model-cli check-docs check-tools clean
