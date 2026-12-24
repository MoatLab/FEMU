# SPDX-License-Identifier: GPL-2.0-or-later
# Full-stack AI-storage benchmark and paper-analog campaign engine for FEMU.
# Build on host or inside guest:
#   make -C hw/femu/tools/femu-ai-bench
# Self-test:
#   make -C hw/femu/tools/femu-ai-bench check

CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -Wall -Wextra -Werror -std=gnu11 -I. -I../cca -I../../cxlssd
LDLIBS += -pthread -lm

OBJS := ai-core.o ai-backends.o ai-engines.o femu-ai-bench.o cca.o

all: femu-ai-bench

cca.o: ../cca/cca.c ../cca/cca.h ../../cxlssd/cca-abi.h
	$(CC) $(CFLAGS) -c -o $@ ../cca/cca.c

ai-core.o: ai-core.c ai-bench.h
	$(CC) $(CFLAGS) -c -o $@ ai-core.c

ai-backends.o: ai-backends.c ai-bench.h ../cca/cca.h
	$(CC) $(CFLAGS) -c -o $@ ai-backends.c

ai-engines.o: ai-engines.c ai-bench.h
	$(CC) $(CFLAGS) -c -o $@ ai-engines.c

femu-ai-bench.o: femu-ai-bench.c ai-bench.h
	$(CC) $(CFLAGS) -c -o $@ femu-ai-bench.c

femu-ai-bench: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDLIBS)

check: femu-ai-bench
	./femu-ai-bench --self-test
	python3 -I ./run_campaigns.py --self-test

clean:
	rm -f femu-ai-bench $(OBJS)

.PHONY: all check clean
