CC      ?= cc
CXX     ?= c++
CFLAGS  ?= -O2 -g -std=c99 -Wall -Wextra
SAN      = -fsanitize=address,undefined -fno-omit-frame-pointer
ROUNDS  ?= 500
BUILD    = build
# (only to compare with it)
OPENSSL ?= -I/usr/local/include -L/usr/local/lib -lcrypto

DEPS     = pocketcrypto.h tests/shim.h tests/vectors.h | $(BUILD)
# plain C; with no 128-bit integers, either; & the instructions this CPU may not have, played by plain C
PLAIN    = -DPK_PORTABLE
NARROW   = -DPK_PORTABLE -DPK_NO_INT128
SHA_NI   = -DPK_SHIM=1 -Wno-unused-function
ARM      = -DPK_SHIM=2 -Wno-unused-function

.PHONY: all tables test shim compare bench bench-openssl clean

all: test

# the generated tables in the header (constants, multiples of Ed25519's base point): generated again
tables:
	python3 tools/gen_tables.py

$(BUILD):
	mkdir -p $(BUILD)
$(BUILD)/api: tests/api.c $(DEPS)
	$(CC) $(CFLAGS) $(SAN) $< -o $@
$(BUILD)/api-plain: tests/api.c $(DEPS)
	$(CC) $(CFLAGS) $(SAN) $(PLAIN) $< -o $@
$(BUILD)/api-narrow: tests/api.c $(DEPS)
	$(CC) $(CFLAGS) $(SAN) $(NARROW) $< -o $@
$(BUILD)/api-sha-ni: tests/api.c $(DEPS)
	$(CC) $(CFLAGS) $(SAN) $(SHA_NI) $< -o $@
$(BUILD)/api-arm: tests/api.c $(DEPS)
	$(CC) $(CFLAGS) $(SAN) $(ARM) $< -o $@
$(BUILD)/cxx: tests/api.c $(DEPS)
	$(CXX) -O1 -x c++ -std=c++11 -Wall $< -o $@
$(BUILD)/compare: tests/compare.c $(DEPS)
	$(CC) $(CFLAGS) $(SAN) $< $(OPENSSL) -o $@
$(BUILD)/compare-plain: tests/compare.c $(DEPS)
	$(CC) $(CFLAGS) $(SAN) $(PLAIN) $< $(OPENSSL) -o $@
$(BUILD)/compare-narrow: tests/compare.c $(DEPS)
	$(CC) $(CFLAGS) $(SAN) $(NARROW) $< $(OPENSSL) -o $@
$(BUILD)/bench: tests/bench.c $(DEPS)
	$(CC) -O3 -std=c99 $< -o $@
$(BUILD)/bench-openssl: tests/bench.c $(DEPS)
	$(CC) -O3 -std=c99 -DWITH_OPENSSL $< $(OPENSSL) -o $@

test: $(BUILD)/api $(BUILD)/api-plain $(BUILD)/api-narrow $(BUILD)/cxx
	$(BUILD)/api
	$(BUILD)/api-plain
	$(BUILD)/api-narrow
	$(BUILD)/cxx

# the code for SHA-NI & ARM, on any x86-64 (GCC or Clang)
shim: $(BUILD)/api-sha-ni $(BUILD)/api-arm
	$(BUILD)/api-sha-ni
	$(BUILD)/api-arm

# against OpenSSL 3.2 or later - 3.5, for ML-KEM & ML-DSA (it has to be installed): random everything
compare: $(BUILD)/compare $(BUILD)/compare-plain $(BUILD)/compare-narrow
	$(BUILD)/compare $(ROUNDS) 1
	$(BUILD)/compare-plain $(ROUNDS) 2
	$(BUILD)/compare-narrow $(ROUNDS) 3

bench: $(BUILD)/bench
	$(BUILD)/bench
bench-openssl: $(BUILD)/bench-openssl
	$(BUILD)/bench-openssl

clean:
	rm -rf $(BUILD)
