# SPDX-License-Identifier: GPL-2.0-or-later
CC ?= cc
PKG_CONFIG ?= pkg-config
GLIB_CFLAGS := $(shell $(PKG_CONFIG) --cflags glib-2.0)
GLIB_LIBS := $(shell $(PKG_CONFIG) --libs glib-2.0)
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=gnu11 -pthread -I../../inc \
          $(GLIB_CFLAGS)
CORE_LIB = ../../tests/libfemu-core.a

all: femu-hostd femu-nvmf

$(CORE_LIB): FORCE
	$(MAKE) -C ../../tests libfemu-core.a

femu-hostd: femu-hostd.c $(CORE_LIB) ../../inc/femu-model.h nvme-block.h
	$(CC) $(CFLAGS) -o $@ femu-hostd.c $(CORE_LIB) $(GLIB_LIBS) -ldl -lm

femu-nvmf: femu-nvmf.c $(CORE_LIB) ../../inc/femu-model.h nvme-block.h
	$(CC) $(CFLAGS) -o $@ femu-nvmf.c $(CORE_LIB) $(GLIB_LIBS) -ldl -lm

check: femu-hostd femu-nvmf
	./femu-hostd --self-test
	./femu-nvmf --self-test
	python3 -I test-cluster.py

clean:
	rm -f femu-hostd femu-nvmf

FORCE:

.PHONY: all check clean FORCE
