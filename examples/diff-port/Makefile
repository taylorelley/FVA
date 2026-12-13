# Builds both targets for the fva diff example. The oracle here is the
# legacy C build run locally; on a real port it is the AIX binary under
# aixemu (see diff/diff.json and README.md).
CC ?= cc
RUSTC ?= rustc
all: build/legacy-wordstat build/port-wordstat
build/legacy-wordstat: legacy/wordstat.c
	mkdir -p build && $(CC) -O1 -o $@ $<
build/port-wordstat: port/wordstat.rs
	mkdir -p build && $(RUSTC) --edition 2021 -O -o $@ $<
clean:
	rm -rf build diff/results
.PHONY: all clean
