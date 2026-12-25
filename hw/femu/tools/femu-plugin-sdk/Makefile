# SPDX-License-Identifier: GPL-2.0-or-later
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=gnu11 -fPIC -I../../inc

all: example-policy-plugin.so

example-policy-plugin.so: example-policy-plugin.c ../../inc/femu-plugin.h
	$(CC) $(CFLAGS) -shared -o $@ example-policy-plugin.c

check: example-policy-plugin.so
	python3 femu-plugin-init.py --self-test

clean:
	rm -f example-policy-plugin.so

.PHONY: all check clean
