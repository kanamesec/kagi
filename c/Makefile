OPENSSL_PREFIX ?= /opt/homebrew/opt/openssl@3
CC ?= clang
CFLAGS ?= -O2 -Wall -Wextra
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib -Wl,-rpath,$(OPENSSL_PREFIX)/lib
LDLIBS += -lcrypto

all: rasen_bench combiner_vector

rasen_bench: rasen_bench.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(LDFLAGS) $(LDLIBS) -o $@

combiner_vector: combiner_vector.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(LDFLAGS) $(LDLIBS) -o $@

clean:
	rm -f rasen_bench combiner_vector

.PHONY: all clean
