# SPDX-License-Identifier: GPL-2.0-or-later
CC ?= cc
CFLAGS := -O2 -Wall -Wextra -Werror -std=gnu11 -pthread

all: femu-cxl-fabricd

femu-cxl-fabricd: femu-cxl-fabricd.c
	$(CC) $(CFLAGS) -o $@ $<

check: femu-cxl-fabricd
	./femu-cxl-fabricd --self-test
	python3 test-fabric.py

clean:
	rm -f femu-cxl-fabricd

.PHONY: all check clean
