CC      ?= gcc
CFLAGS  ?= -O3 -march=native -Wall -Wextra
LDLIBS  = -lcrypto -lpthread

# mldsa-native (https://github.com/pq-code-package/mldsa-native)
MLDSA_REPO = https://github.com/pq-code-package/mldsa-native
MLDSA_DIR  = third_party/mldsa-native/mldsa
MLDSA_DEFS = -DMLD_CONFIG_PARAMETER_SET=44 \
             -DMLD_CONFIG_NAMESPACE_PREFIX=mldsa \
             -DMLD_CONFIG_USE_NATIVE_BACKEND_ARITH \
             -DMLD_CONFIG_USE_NATIVE_BACKEND_FIPS202 \
             -DMLD_CONFIG_CORE_API_ONLY
MLDSA_OBJS = build/mldsa_native.o build/mldsa_native_asm.o

vanity: vanity.c $(MLDSA_OBJS)
	$(CC) $(CFLAGS) -I$(MLDSA_DIR) $(MLDSA_DEFS) -o $@ $^ $(LDLIBS)

build/mldsa_native.o: $(MLDSA_DIR)/mldsa_native.c | build
	$(CC) -O3 -march=native $(MLDSA_DEFS) -I$(MLDSA_DIR) -c $< -o $@

# ".note.GNU-stack" のアセンブラ警告が出るが無害 (生成物のスタックは非実行 RW を確認済み)
build/mldsa_native_asm.o:$(MLDSA_DIR)/mldsa_native_asm.S | build
	$(CC) -O3 -march=native -Wa,--noexecstack $(MLDSA_DEFS) -I$(MLDSA_DIR) -c $< -o $@

$(MLDSA_DIR)/mldsa_native.c $(MLDSA_DIR)/mldsa_native_asm.S:
	git clone --depth 1 $(MLDSA_REPO) third_party/mldsa-native

build:
	mkdir -p build

clean:
	rm -rf vanity build

.PHONY: clean
