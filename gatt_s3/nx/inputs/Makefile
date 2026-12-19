# SPDX-License-Identifier: AGPL-3.0-only
CC ?= cc
CLANG ?= clang
BC := components/simplego_bitchat
BUILD ?= build
CPPFLAGS += -I$(BC)/private -Itests
WARN := -std=c11 -Wall -Wextra -Wpedantic -Werror
CFLAGS ?= -O2 -g
SODIUM := $(shell pkg-config --libs libsodium 2>/dev/null)
ifeq ($(SODIUM),)
CPPFLAGS += -DBC_HOST_SODIUM_ABI
SODIUM := -l:libsodium.so.23
else
CPPFLAGS += $(shell pkg-config --cflags libsodium)
endif
LDLIBS += -lz $(SODIUM)
SRC := $(sort $(wildcard $(BC)/src/*.c))
HEADERS := $(wildcard $(BC)/private/*.h $(BC)/include/*.h tests/*.h)
TESTS := $(patsubst tests/%.c,$(BUILD)/%,$(sort $(wildcard tests/test_*.c)))
SERVICE := $(wildcard $(BC)/service/*.c $(BC)/service/*.inc)
TESTS += $(BUILD)/test_service
CPPFLAGS += -I$(BC)/include
.PHONY: all test sanitize clean fuzz fuzz-run smoke sizes
all: test
test: $(TESTS)
	@set -e; for t in $(TESTS); do $$t; done
$(BUILD):
	mkdir -p $@
$(BUILD)/test_%: tests/test_%.c $(SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(WARN) $(CFLAGS) $< $(SRC) $(LDLIBS) -o $@
sanitize:
	$(MAKE) BUILD=build/san CFLAGS="-O1 -g -no-pie -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all" test smoke noise-smoke
$(BUILD)/smoke: fuzz/parser.c fuzz/smoke.c $(SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(WARN) $(CFLAGS) fuzz/parser.c fuzz/smoke.c $(SRC) $(LDLIBS) -o $@
smoke: $(BUILD)/smoke
	$<
fuzz: | $(BUILD)
	$(CLANG) $(CPPFLAGS) $(WARN) -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all fuzz/parser.c $(SRC) $(LDLIBS) -o $(BUILD)/fuzz-parser
fuzz-run: fuzz
	mkdir -p $(BUILD)/corpus
	python3 tools/corpus.py $(BUILD)/corpus
	$(BUILD)/fuzz-parser -max_len=16385 -runs=100000 -print_pcs=0 -print_final_stats=1 $(BUILD)/corpus
sizes: | $(BUILD)
	$(CC) $(CPPFLAGS) $(WARN) $(CFLAGS) tools/sizes.c -o $(BUILD)/sizes
	$(BUILD)/sizes
	@set -e; for f in $(SRC) $(filter %.c,$(SERVICE)); do $(CC) -pthread $(CPPFLAGS) $(WARN) $(CFLAGS) -fstack-usage -c $$f -o $(BUILD)/$$(basename $$f .c).o; done
	@sort -nrk2 $(BUILD)/*.su | head -5
clean:
	rm -rf build

.PHONY: vectors noise-smoke fuzz-noise fuzz-noise-run
$(BUILD)/vectors: tests/vectors.c $(SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -DBC_NOISE_TEST $(WARN) $(CFLAGS) $< $(SRC) $(LDLIBS) -o $@
# Feed the pinned upstream JSON over stdin. No test scalars in the tree.
vectors: $(BUILD)/vectors
	@python3 tools/vector_inputs.py | $(BUILD)/vectors
$(BUILD)/noise-smoke: fuzz/handshake.c fuzz/noise_smoke.c $(SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) -DBC_NOISE_TEST $(WARN) $(CFLAGS) fuzz/handshake.c fuzz/noise_smoke.c $(SRC) $(LDLIBS) -o $@
noise-smoke: $(BUILD)/noise-smoke
	$<
fuzz-noise: | $(BUILD)
	$(CLANG) $(CPPFLAGS) -DBC_NOISE_TEST $(WARN) -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all fuzz/handshake.c $(SRC) $(LDLIBS) -o $(BUILD)/fuzz-handshake
fuzz-noise-run: fuzz-noise
	mkdir -p $(BUILD)/noise-corpus
	$(BUILD)/fuzz-handshake -max_len=2049 -runs=100000 -print_pcs=0 -print_final_stats=1 $(BUILD)/noise-corpus

.PHONY: android-interop
$(BUILD)/java-peer: tests/java/peer.c $(SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(WARN) $(CFLAGS) $< $(SRC) $(LDLIBS) -o $@
android-interop: $(BUILD)/java-peer
	@python3 tools/android_interop.py "$(ANDROID_TREE)" "$(BUILD)/java-peer"

$(BUILD)/test_service: $(wildcard tests/service/*.c) $(SRC) $(SERVICE) $(HEADERS) $(wildcard tests/service/*.h $(BC)/include/*.h) | $(BUILD)
	$(CC) $(CPPFLAGS) $(WARN) $(CFLAGS) $(filter %.c,$^) $(LDLIBS) -pthread -o $@
.PHONY: service adapter console
service: $(BUILD)/test_service
	$<
adapter:
	python3 -B tests/adapter/run.py
console:
	python3 -B examples/bitchat_demo/tests/check.py

.PHONY: aux aux-san
aux: adapter console
	python3 -B tests/extra/run.py
aux-san:
	python3 -B tests/adapter/run.py --sanitize
	python3 -B examples/bitchat_demo/tests/check.py --sanitize
	python3 -B tests/extra/run.py --sanitize
