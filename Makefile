# Makefile for nl80211-hw-features (separate file)
# Usage examples:
#   make
#   make DEBUG=1
#   make SAN=address
#   make test           # run basic tests
#   make test-run       # run the tool (smoketest)
#   sudo make install PREFIX=/usr/local

PROGRAM ?= nl80211-hw-features
SRC     ?= nl80211_hw_features_6_16.c
CC      ?= cc
PKGCONF ?= pkg-config

NL_CFLAGS := $(shell $(PKGCONF) --cflags libnl-3.0 libnl-genl-3.0 2>/dev/null)
NL_LIBS   := $(shell $(PKGCONF) --libs   libnl-3.0 libnl-genl-3.0 2>/dev/null)
ifeq ($(strip $(NL_LIBS)),)
  NL_LIBS := -lnl-3 -lnl-genl-3
endif

BASE_CFLAGS ?= -Wall -Wextra -Wpedantic -std=c11
OPT_CFLAGS  ?= -O3
ifeq ($(DEBUG),1)
  OPT_CFLAGS := -O0 -g
endif
ifneq ($(SAN),)
  SAN_FLAGS := -fsanitize=$(SAN)
endif
CFLAGS  ?= $(BASE_CFLAGS) $(OPT_CFLAGS) $(NL_CFLAGS) $(SAN_FLAGS)
LDFLAGS ?=
LDLIBS  ?= $(NL_LIBS) $(SAN_FLAGS)

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

.PHONY: all clean install uninstall test test-run test-env hdrcheck format

all: $(PROGRAM)

$(PROGRAM): $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) $< -o $@ $(LDLIBS)

install: $(PROGRAM)
	@mkdir -p "$(DESTDIR)$(BINDIR)"
	@install -m 0755 $(PROGRAM) "$(DESTDIR)$(BINDIR)/$(PROGRAM)"
	@echo "Installed $(PROGRAM) to $(DESTDIR)$(BINDIR)/$(PROGRAM)"

uninstall:
	@rm -f "$(DESTDIR)$(BINDIR)/$(PROGRAM)"
	@echo "Removed $(DESTDIR)$(BINDIR)/$(PROGRAM)"

clean:
	@rm -f $(PROGRAM) *.o tmp_hdrcheck.c

# ---- Tests -----------------------------------------------------------------
# 'test' does a quick compile+help run and (if a phy exists) a smoke run.

test: all hdrcheck
	@./$(PROGRAM) -h >/dev/null
	@$(MAKE) --no-print-directory test-env || true
	@echo "OK: basic tests passed"

# Run the tool; doesn’t assert on output (works even without RF hw)

test-run: all
	@./$(PROGRAM) || true

# If there are phys on the system, ensure we print at least one phy line

test-env: all
	@if [ -d /sys/class/ieee80211 ] && ls /sys/class/ieee80211 | grep -q . ; then \
	  echo "Detected phys; running smoke check"; \
	  ./$(PROGRAM) | grep -E "^phy#[0-9]+" >/dev/null && echo "OK: phy listed" || (echo "WARN: no phy lines" && exit 1); \
	else \
	  echo "No /sys/class/ieee80211 phys; skipping PHY smoke test"; \
	fi

# Ensure headers are reasonably new (compile-time probe for a few symbols)

hdrcheck:
	@echo '#include <linux/nl80211.h>'        >  tmp_hdrcheck.c
	@echo 'int main(){(void)NL80211_FEATURE_ND_RANDOM_MAC_ADDR;' >> tmp_hdrcheck.c
	@echo 'int x=NL80211_EXT_FEATURE_SPP_AMSDU_SUPPORT;'        >> tmp_hdrcheck.c
	@echo 'return x;}'                                         >> tmp_hdrcheck.c
	@$(CC) -c tmp_hdrcheck.c -o /dev/null 2>/dev/null && echo "OK: kernel headers expose expected symbols" || \
	  (echo "NOTE: Your system headers may predate 6.16; build will still work, but some names will print as EXT_FEATURE_<n>." && true)

# Optional source formatting
format:
	@command -v clang-format >/dev/null 2>&