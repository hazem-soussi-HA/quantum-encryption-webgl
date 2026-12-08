CC      = clang
CFLAGS  ?= -O2 -Wall -Wextra
EXPORTS := dc_version dc_chacha20 dc_xchacha20 dc_hchacha20 dc_poly1305 \
           dc_aead_seal dc_aead_open dc_sha3_256 \
           dc_aes256_encrypt_block dc_aes256_decrypt_block \
           dc_lattice_toy dc_fhe_toy dc_ratchet_step dc_bb84_qkd

all: crypto.wasm test_crypto

crypto.wasm: src/crypto.c
	$(CC) --target=wasm32 -O2 -nostdlib -Wl,--no-entry \
	  $(foreach e,$(EXPORTS),-Wl,--export=$(e)) \
	  -Wl,--export-memory -Wl,--initial-memory=1048576 -o $@ $<

test_crypto: test/test_crypto.c src/crypto.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f crypto.wasm test_crypto
