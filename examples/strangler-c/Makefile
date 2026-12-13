# A small C library with two modules. The tokenizer module can be linked
# from the legacy C object or from the Rust shim crate:
#
#   make test                       # IMPL_TOKENIZER=c (default)
#   make test IMPL_TOKENIZER=rust   # cargo builds tokenizer-shim/
#
# The checksum module stays in C in both configurations.
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=c11 -D_POSIX_C_SOURCE=200809L
BUILD ?= build

TOKENIZER_C_OBJS := $(BUILD)/c/tokenizer.o
# Must precede the shim include: in Rust mode the fragment's phony archive
# rule would otherwise become the default goal (see fva-shim.mk).
.DEFAULT_GOAL := all
include tokenizer-shim/fva-shim.mk

OUT := $(BUILD)/$(IMPL_TOKENIZER)

.PHONY: all test clean
all: $(OUT)/test_lib

test: $(OUT)/test_lib
	./$(OUT)/test_lib

$(BUILD)/c/%.o: src/%.c include/%.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Iinclude -c -o $@ $<

$(OUT)/test_lib: tests/test_lib.c $(BUILD)/c/checksum.o $(TOKENIZER_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Iinclude -o $@ $^ $(TOKENIZER_LDLIBS)

clean:
	rm -rf $(BUILD) tokenizer-shim/target
