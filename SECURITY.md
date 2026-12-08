# Security policy

## Scope and honesty

This repository is an **educational simulation**. The BB84 card classically
simulates quantum measurement statistics in C — there are no photons, no
quantum hardware, and no production key material. ML-KEM/FHE cards run at
toy parameters. **Do not use this code to protect real data or keys.**
For production post-quantum cryptography use a vetted library (liboqs,
libsodium, OpenSSL) and obtain a professional audit.

Everything runs locally in the browser: no data is collected, sent, or stored.

## Reporting a vulnerability

Please report suspected real vulnerabilities (e.g. in the vector-verified
ChaCha20-Poly1305 / SHA3-256 / AES-256 implementations, or a website issue)
**privately** via GitHub's "Report a vulnerability" advisory feature on this
repository — do not open a public issue with exploit details.

Never send seed phrases, private keys, passwords, or tokens to anyone,
including maintainers. No legitimate grant, sponsor, or audit process will
ever ask for them.

## Verifying the code you run

`crypto.wasm` is built from `src/crypto.c` alone — rebuild it yourself and
compare behavior (the in-page C source viewer shows the exact source):

```sh
make test_crypto && ./test_crypto   # native test vectors → RESULT: ALL PASS
make crypto.wasm                    # clang --target=wasm32 -nostdlib
```
