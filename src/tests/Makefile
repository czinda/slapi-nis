# Standalone unit test for src/map.c
#
# Usage:
#   make          – build the test binary
#   make check    – build and run tests
#   make valgrind – build and run under valgrind
#   make clean    – remove build artefacts
#
# No Directory Server or NSPR/NSS installation is required.  All external
# symbols are provided by test_map_stubs.c.

CC      ?= gcc
SRCDIR  := ..

NSPR_CFLAGS := $(shell pkg-config --cflags nspr)
NSPR_LIBS   := $(shell pkg-config --libs   nspr)

# -I. must come first so that our stub slapi-plugin.h shadows the real
# system header.  NSPR headers are then found via NSPR_CFLAGS.
CFLAGS := \
	-g -O0 -Wall -Wextra \
	-I. \
	$(NSPR_CFLAGS) \
	-I$(SRCDIR) \
	-std=c99 \
	-D_GNU_SOURCE \
	-DDEBUG_MAP_LOCK=0

LDFLAGS := $(NSPR_LIBS)

SRCS := \
	test_map.c \
	test_map_stubs.c \
	$(SRCDIR)/map.c

BINARY := test_map

.PHONY: all check valgrind clean

all: $(BINARY)

$(BINARY): $(SRCS) slapi-plugin.h private/prpriv.h $(SRCDIR)/map.h $(SRCDIR)/wrap.h $(SRCDIR)/back-shr.h
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDFLAGS)

check: $(BINARY)
	./$(BINARY)

valgrind: $(BINARY)
	valgrind \
		--leak-check=full \
		--error-exitcode=1 \
		--show-leak-kinds=all \
		./$(BINARY)

clean:
	rm -f $(BINARY)
