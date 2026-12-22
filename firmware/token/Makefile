# Host simulation build of the token firmware (needs liboqs installed, as in
# the project Docker image). A board build compiles src/ with the board's HAL.
CC ?= cc
CFLAGS ?= -std=c99 -O2 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L
SRC = src/codec.c src/json.c src/proto.c src/token.c src/main.c hal/host_liboqs.c

build/qk-token-host: $(SRC) $(wildcard src/*.h include/*.h)
	mkdir -p build
	$(CC) $(CFLAGS) -Iinclude -Isrc -o $@ $(SRC) -loqs -lcrypto

clean:
	rm -rf build

.PHONY: clean
