/*
 * deep-encryption-webgl :: crypto.c  --  QUANTUM ENCRYPTION
 * ---------------------------------------------------------------------------
 * Two pillars, kept honestly distinct:
 *   (1) QUANTUM encryption proper -- QKD: secrets whose security comes from
 *       physics (no-cloning / measurement disturbance).  dc_bb84_qkd below
 *       simulates the BB84 prepare-and-measure protocol (Bennett & Brassard,
 *       1984): Alice sends photons in a random Z/X basis, Bob measures in a
 *       random basis, they sift matching-basis clicks, estimate the QBER,
 *       abort if it passes ~11%, and privacy-amplify the sifted key (SHA3).
 *       An intercept-resend Eve is simulated too: she forces ~25% QBER.
 *       NOTE: this is a classical *simulation* of the quantum statistics --
 *       there are no photons in a browser.  The protocol logic is real.
 *   (2) POST-QUANTUM cryptography (PQC): classical algorithms (ML-KEM-style
 *       lattices, hash signatures, ...) designed to resist quantum computers
 *       (Shor/Grover).  PQC is not QKD -- see README.
 *
 * Real, self-contained C implementations of modern encryption cores,
 * written with NO libc dependency (own byte copies only) so the identical
 * source compiles natively (gcc/clang) and to wasm32 for the browser:
 *
 *   clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry \
 *       -Wl,--export=dc_version ... -o crypto.wasm src/crypto.c
 *
 * Implemented for real (test-vector verified in test/test_crypto.c):
 *   - ChaCha20 stream cipher            (IETF RFC 8439)
 *   - HChaCha20 + XChaCha20             (draft-irtf-cfrg-xchacha)
 *   - Poly1305 one-time authenticator   (RFC 8439, 26-bit limbs)
 *   - ChaCha20-Poly1305 AEAD            (RFC 8439 construction)
 *   - Keccak-f[1600] sponge -> SHA3-256 (FIPS 202)
 *   - AES-256 block cipher              (FIPS 197; S-box generated in GF(2^8))
 *
 * Labelled SCHEMATIC TOYS / SIMULATIONS (correct protocol / ring / lattice
 * algebra at tiny parameters, NOT interoperable / NOT production-secure):
 *   - dc_bb84_qkd    : BB84 QKD simulation (n<=256 photons, optional
 *                      intercept-resend Eve); clean channel QBER=0%, Eve
 *                      ~25% -> abort.  Classical simulation, no photons.
 *   - dc_lattice_toy : ML-KEM-style module-LWE flow (FIPS 203 shape,
 *                      n=32,k=2,q=3329 instead of n=256,k=3,q=3329)
 *   - dc_fhe_toy     : BFV-style RLWE flow (n=16) evaluating
 *                      Enc(a) + 3*Enc(b)  before decrypting
 *   - dc_ratchet_step: key chain  k' = SHA3-256(k || ctr)  in the style of
 *                      Signal/Noise double-ratchet key evolution
 *
 * Exported API uses raw pointers so the same code runs under
 * WebAssembly linear memory and native pointers alike.
 */

#include <stdint.h>
#include <stddef.h>

#if defined(__wasm32__)
/* freestanding wasm has no libc: provide the few routines clang emits */
void *memset(void *dst, int v, size_t n) {
    uint8_t *d = (uint8_t *)dst; size_t i;
    for (i = 0; i < n; i++) d[i] = (uint8_t)v;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src; size_t i;
    for (i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src; size_t i;
    if (d < s) { for (i = 0; i < n; i++) d[i] = s[i]; }
    else { for (i = n; i > 0; i--) d[i-1] = s[i-1]; }
    return dst;
}
#endif

/* ---------------------------------------------------------------- utilities */
static uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void store32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;        p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint64_t load64(const uint8_t *p) {
    uint64_t v = 0; int i;
    for (i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}
static void store64(uint8_t *p, uint64_t v) {
    int i; for (i = 0; i < 8; i++) { p[i] = (uint8_t)v; v >>= 8; }
}
static void mem_clear(volatile uint8_t *p, uint32_t n) {
    uint32_t i; for (i = 0; i < n; i++) p[i] = 0;
}
static uint32_t rotl32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }
static uint64_t rotl64(uint64_t v, int n) { return (v << n) | (v >> (64 - n)); }

uint32_t dc_version(void) { return 0x00020000u; } /* 2.0: + BB84 QKD */

/* ================================================================ ChaCha20 */
#define QR(a,b,c,d) do { \
    a += b; d ^= a; d = rotl32(d,16); \
    c += d; b ^= c; b = rotl32(b,12); \
    a += b; d ^= a; d = rotl32(d, 8); \
    c += d; b ^= c; b = rotl32(b, 7); } while (0)

static void chacha20_block(const uint8_t *key32, const uint8_t *nonce12,
                           uint32_t counter, uint8_t *out64) {
    uint32_t st[16], w[16]; int i, r;
    st[0]=0x61707865u; st[1]=0x3320646eu; st[2]=0x79622d32u; st[3]=0x6b206574u;
    for (i = 0; i < 8; i++) st[4+i] = load32(key32 + 4*i);
    st[12] = counter;
    for (i = 0; i < 3; i++) st[13+i] = load32(nonce12 + 4*i);
    for (i = 0; i < 16; i++) w[i] = st[i];
    for (r = 0; r < 10; r++) {
        QR(w[0],w[4],w[8], w[12]); QR(w[1],w[5],w[9], w[13]);
        QR(w[2],w[6],w[10],w[14]); QR(w[3],w[7],w[11],w[15]);
        QR(w[0],w[5],w[10],w[15]); QR(w[1],w[6],w[11],w[12]);
        QR(w[2],w[7],w[8], w[13]); QR(w[3],w[4],w[9], w[14]);
    }
    for (i = 0; i < 16; i++) store32(out64 + 4*i, w[i] + st[i]);
}

void dc_chacha20(uint8_t *data, uint32_t len, const uint8_t *key32,
                 const uint8_t *nonce12, uint32_t counter) {
    uint8_t block[64]; uint32_t i = 0;
    while (i < len) {
        uint32_t chunk = len - i; uint32_t j;
        if (chunk > 64) chunk = 64;
        chacha20_block(key32, nonce12, counter++, block);
        for (j = 0; j < chunk; j++) data[i+j] ^= block[j];
        i += chunk;
    }
    mem_clear(block, 64);
}

/* HChaCha20: derive a subkey from key + first 16 nonce bytes */
void dc_hchacha20(const uint8_t *key32, const uint8_t *nonce16, uint8_t *out32) {
    uint32_t st[16]; int i, r;
    st[0]=0x61707865u; st[1]=0x3320646eu; st[2]=0x79622d32u; st[3]=0x6b206574u;
    for (i = 0; i < 8; i++) st[4+i] = load32(key32 + 4*i);
    for (i = 0; i < 4; i++) st[12+i] = load32(nonce16 + 4*i);
    for (r = 0; r < 10; r++) {
        QR(st[0],st[4],st[8], st[12]); QR(st[1],st[5],st[9], st[13]);
        QR(st[2],st[6],st[10],st[14]); QR(st[3],st[7],st[11],st[15]);
        QR(st[0],st[5],st[10],st[15]); QR(st[1],st[6],st[11],st[12]);
        QR(st[2],st[7],st[8], st[13]); QR(st[3],st[4],st[9], st[14]);
    }
    store32(out32+0,  st[0]); store32(out32+4,  st[4]);
    store32(out32+8,  st[8]); store32(out32+12, st[12]);
    store32(out32+16, st[13]); store32(out32+20, st[9]);
    store32(out32+24, st[14]); store32(out32+28, st[15]);
}

void dc_xchacha20(uint8_t *data, uint32_t len, const uint8_t *key32,
                  const uint8_t *nonce24, uint32_t counter) {
    uint8_t subkey[32]; uint8_t nonce12[12];
    uint32_t i;
    dc_hchacha20(key32, nonce24, subkey);
    nonce12[0]=nonce12[1]=nonce12[2]=nonce12[3]=0;
    for (i = 0; i < 8; i++) nonce12[4+i] = nonce24[16+i];
    dc_chacha20(data, len, subkey, nonce12, counter);
    mem_clear(subkey, 32);
}

/* ================================================================ Poly1305 */
/* 26-bit limbs (radix 2^26), after the public-domain poly1305-donna design. */
typedef struct {
    uint32_t r[5], h[5], pad[4];
    uint8_t buf[16]; uint32_t buflen;   /* partial block across update() calls */
} poly1305_ctx;

static void poly1305_init(poly1305_ctx *c, const uint8_t *key32) {
    uint32_t t0 = load32(key32),   t1 = load32(key32+4),  t2 = load32(key32+8);
    uint32_t t3 = load32(key32+12), t4 = load32(key32+16);
    int i;
    c->r[0] =  t0 & 0x3ffffffu;
    c->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03u;
    c->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ffu;
    c->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fffu;
    c->r[4] = ((t3 >> 8)  | (t4 << 24)) & 0x00fffffu;
    for (i = 0; i < 5; i++) c->h[i] = 0;
    for (i = 0; i < 4; i++) c->pad[i] = load32(key32 + 16 + 4*i);
    for (i = 0; i < 16; i++) c->buf[i] = 0;
    c->buflen = 0;
}

/* processes only block-aligned input (plus a final partial block from final) */
static void poly1305_blocks(poly1305_ctx *c, const uint8_t *msg, uint32_t len) {
    /* s_i = 5 * r_i for i>=1 folds the mod-(2^130-5) wrap into the multiply */
    uint32_t s1 = c->r[1]*5u, s2 = c->r[2]*5u, s3 = c->r[3]*5u, s4 = c->r[4]*5u;
    while (len > 0) {
        uint32_t blen = len > 16 ? 16 : len;
        uint8_t  blk[16];
        uint32_t w0,w1,w2,w3;
        uint64_t d0,d1,d2,d3,d4, cc;   /* products exceed 32 bits */
        uint32_t i;
        for (i = 0; i < 16; i++) blk[i] = 0;
        for (i = 0; i < blen; i++) blk[i] = msg[i];
        if (blen < 16) blk[blen] = 1;   /* appended 0x01 byte (partial block) */
        w0 = load32(blk); w1 = load32(blk+4); w2 = load32(blk+8); w3 = load32(blk+12);
        c->h[0] +=  w0 & 0x3ffffffu;
        c->h[1] += ((w0 >> 26) | (w1 << 6)) & 0x3ffffffu;
        c->h[2] += ((w1 >> 20) | (w2 << 12)) & 0x3ffffffu;
        c->h[3] += ((w2 >> 14) | (w3 << 18)) & 0x3ffffffu;
        c->h[4] +=  (w3 >> 8);
        if (blen == 16) c->h[4] += (1u << 24);      /* '1' bit at position 130 */
        d0 = (uint64_t)c->h[0]*c->r[0] + (uint64_t)c->h[1]*s4 + (uint64_t)c->h[2]*s3 + (uint64_t)c->h[3]*s2 + (uint64_t)c->h[4]*s1;
        d1 = (uint64_t)c->h[0]*c->r[1] + (uint64_t)c->h[1]*c->r[0] + (uint64_t)c->h[2]*s4 + (uint64_t)c->h[3]*s3 + (uint64_t)c->h[4]*s2;
        d2 = (uint64_t)c->h[0]*c->r[2] + (uint64_t)c->h[1]*c->r[1] + (uint64_t)c->h[2]*c->r[0] + (uint64_t)c->h[3]*s4 + (uint64_t)c->h[4]*s3;
        d3 = (uint64_t)c->h[0]*c->r[3] + (uint64_t)c->h[1]*c->r[2] + (uint64_t)c->h[2]*c->r[1] + (uint64_t)c->h[3]*c->r[0] + (uint64_t)c->h[4]*s4;
        d4 = (uint64_t)c->h[0]*c->r[4] + (uint64_t)c->h[1]*c->r[3] + (uint64_t)c->h[2]*c->r[2] + (uint64_t)c->h[3]*c->r[1] + (uint64_t)c->h[4]*c->r[0];
        cc = d0 >> 26; c->h[0] = (uint32_t)(d0 & 0x3ffffffu); d1 += cc;
        cc = d1 >> 26; c->h[1] = (uint32_t)(d1 & 0x3ffffffu); d2 += cc;
        cc = d2 >> 26; c->h[2] = (uint32_t)(d2 & 0x3ffffffu); d3 += cc;
        cc = d3 >> 26; c->h[3] = (uint32_t)(d3 & 0x3ffffffu); d4 += cc;
        cc = d4 >> 26; c->h[4] = (uint32_t)(d4 & 0x3ffffffu);
        c->h[0] += (uint32_t)(cc * 5u); cc = c->h[0] >> 26; c->h[0] &= 0x3ffffffu; c->h[1] += (uint32_t)cc;
        msg += blen; len -= blen;
    }
}

/* streaming update: buffers a trailing partial block between calls */
static void poly1305_update(poly1305_ctx *c, const uint8_t *msg, uint32_t len) {
    uint32_t i, take;
    while (len > 0) {
        if (c->buflen == 0) {
            uint32_t full = len & ~15u;
            if (full) { poly1305_blocks(c, msg, full); msg += full; len -= full; }
            if (len == 0) break;
            for (i = 0; i < len; i++) c->buf[i] = msg[i];
            c->buflen = len; len = 0;
        } else {
            take = 16 - c->buflen; if (take > len) take = len;
            for (i = 0; i < take; i++) c->buf[c->buflen + i] = msg[i];
            c->buflen += take; msg += take; len -= take;
            if (c->buflen == 16) { poly1305_blocks(c, c->buf, 16); c->buflen = 0; }
        }
    }
}

static void poly1305_final(const poly1305_ctx *cc0, uint8_t *tag16) {
    /* const-cast copy: finalization normalizes its own copy */
    poly1305_ctx c; uint32_t g[5], f[4]; uint32_t i; uint64_t v;
    for (i = 0; i < 5; i++) { c.r[i]=cc0->r[i]; c.h[i]=cc0->h[i]; }
    for (i = 0; i < 4; i++) c.pad[i]=cc0->pad[i];
    for (i = 0; i < 16; i++) c.buf[i]=cc0->buf[i];
    c.buflen = cc0->buflen;
    if (c.buflen) poly1305_blocks(&c, c.buf, c.buflen);
    /* full carry in */
    {
        uint32_t x;
        x = c.h[1] >> 26; c.h[1] &= 0x3ffffffu; c.h[2] += x;
        x = c.h[2] >> 26; c.h[2] &= 0x3ffffffu; c.h[3] += x;
        x = c.h[3] >> 26; c.h[3] &= 0x3ffffffu; c.h[4] += x;
        x = c.h[4] >> 26; c.h[4] &= 0x3ffffffu; c.h[0] += x*5u;
        x = c.h[0] >> 26; c.h[0] &= 0x3ffffffu; c.h[1] += x;
    }
    /* g = h + 5 - 2^130  (i.e. h - p); negative iff h < p */
    g[0] = c.h[0] + 5u; { uint32_t x = g[0] >> 26; g[0] &= 0x3ffffffu; g[1] = c.h[1] + x;
        x = g[1] >> 26; g[1] &= 0x3ffffffu; g[2] = c.h[2] + x;
        x = g[2] >> 26; g[2] &= 0x3ffffffu; g[3] = c.h[3] + x;
        x = g[3] >> 26; g[3] &= 0x3ffffffu; g[4] = c.h[4] + x - (1u << 26); }
    { uint32_t mask = (g[4] >> 31) - 1u; /* 0xffffffff if h>=p else 0 */
      for (i = 0; i < 5; i++) c.h[i] = (c.h[i] & ~mask) | (g[i] & mask); }
    f[0] =  c.h[0]        | (c.h[1] << 26);
    f[1] = (c.h[1] >>  6) | (c.h[2] << 20);
    f[2] = (c.h[2] >> 12) | (c.h[3] << 14);
    f[3] = (c.h[3] >> 18) | (c.h[4] <<  8);
    v = (uint64_t)f[0] + c.pad[0]; store32(tag16,   (uint32_t)v); v >>= 32;
    v += (uint64_t)f[1] + c.pad[1]; store32(tag16+4, (uint32_t)v); v >>= 32;
    v += (uint64_t)f[2] + c.pad[2]; store32(tag16+8, (uint32_t)v); v >>= 32;
    v += (uint64_t)f[3] + c.pad[3]; store32(tag16+12,(uint32_t)v);
}

void dc_poly1305(const uint8_t *msg, uint32_t len, const uint8_t *key32, uint8_t *out16) {
    poly1305_ctx c; poly1305_init(&c, key32);
    poly1305_update(&c, msg, len); poly1305_final(&c, out16);
}

/* ---- ChaCha20-Poly1305 AEAD (RFC 8439 §2.8) ---- */
static void poly1305_update_padded(poly1305_ctx *c, const uint8_t *m, uint32_t len) {
    uint8_t z[16]; uint32_t i;
    poly1305_update(c, m, len);
    if (len & 15) { for (i = 0; i < 16; i++) z[i] = 0;
        poly1305_update(c, z, 16 - (len & 15)); }
}

/* Real AEAD pair (encrypt-then-MAC over the ciphertext, RFC 8439 order) */
uint32_t dc_aead_seal(uint8_t *data, uint32_t len, const uint8_t *key32,
                      const uint8_t *nonce12, const uint8_t *aad, uint32_t aad_len,
                      uint8_t *tag16) {
    uint8_t polykey[32], zeros[64], lens[16]; poly1305_ctx c; uint32_t i;
    for (i = 0; i < 64; i++) zeros[i] = 0;
    chacha20_block(key32, nonce12, 0, zeros); /* zeros now holds ChaCha block0 */
    for (i = 0; i < 32; i++) polykey[i] = zeros[i];
    mem_clear(zeros, 32);
    dc_chacha20(data, len, key32, nonce12, 1);
    poly1305_init(&c, polykey);
    if (aad_len) poly1305_update_padded(&c, aad, aad_len);
    if (len)     poly1305_update_padded(&c, data, len);
    store64(lens, (uint64_t)aad_len); store64(lens+8, (uint64_t)len);
    poly1305_update(&c, lens, 16);
    poly1305_final(&c, tag16);
    mem_clear(polykey, 32);
    return 1;
}

uint32_t dc_aead_open(uint8_t *data, uint32_t len, const uint8_t *key32,
                      const uint8_t *nonce12, const uint8_t *aad, uint32_t aad_len,
                      const uint8_t *tag16) {
    uint8_t polykey[32], zeros[64], lens[16], expect[16];
    poly1305_ctx c; uint32_t i, diff = 0;
    for (i = 0; i < 64; i++) zeros[i] = 0;
    chacha20_block(key32, nonce12, 0, zeros);
    for (i = 0; i < 32; i++) polykey[i] = zeros[i];
    mem_clear(zeros, 32);
    poly1305_init(&c, polykey);
    if (aad_len) poly1305_update_padded(&c, aad, aad_len);
    if (len)     poly1305_update_padded(&c, data, len);
    store64(lens, (uint64_t)aad_len); store64(lens+8, (uint64_t)len);
    poly1305_update(&c, lens, 16);
    poly1305_final(&c, expect);
    mem_clear(polykey, 32);
    for (i = 0; i < 16; i++) diff |= (uint32_t)(expect[i] ^ tag16[i]);
    if (diff) { mem_clear(expect, 16); return 0; } /* tag mismatch: do not decrypt */
    dc_chacha20(data, len, key32, nonce12, 1);
    mem_clear(expect, 16);
    return 1;
}

/* ============================================================ Keccak / SHA3 */
static const uint64_t KECCAK_RC[24] = {
 0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,
 0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
 0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
 0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
 0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,
 0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL
};
static const int KECCAK_ROT[25] = { /* index x+5y */
  0, 1,62,28,27, 36,44, 6,55,20,  3,10,43,25,39,
 41,45,15,21, 8, 18, 2,61,56,14
};

static void keccak_f1600(uint64_t A[25]) {
    int round, x, y;
    for (round = 0; round < 24; round++) {
        uint64_t C[5], D[5], B[25];
        for (x = 0; x < 5; x++) C[x] = A[x]^A[x+5]^A[x+10]^A[x+15]^A[x+20];
        for (x = 0; x < 5; x++) D[x] = C[(x+4)%5] ^ rotl64(C[(x+1)%5], 1);
        for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) A[x+5*y] ^= D[x];
        for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) {
            int i = x + 5*y; int j = y + 5*((2*x + 3*y) % 5);
            B[j] = KECCAK_ROT[i] ? rotl64(A[i], KECCAK_ROT[i]) : A[i];
        }
        for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) {
            int i = x + 5*y;
            A[i] = B[i] ^ ((~B[((x+1)%5) + 5*y]) & B[((x+2)%5) + 5*y]);
        }
        A[0] ^= KECCAK_RC[round];
    }
}

/* SHA3-256: rate 136 bytes, suffix 0x06, pad10*1 */
void dc_sha3_256(const uint8_t *in, uint32_t len, uint8_t *out32) {
    uint64_t A[25]; uint32_t i, off = 0;
    for (i = 0; i < 25; i++) A[i] = 0;
    while (len - off >= 136) {
        for (i = 0; i < 136; i+=8) A[i/8] ^= load64(in + off + i);
        keccak_f1600(A); off += 136;
    }
    {
        uint8_t blk[136]; uint32_t rem = len - off;
        for (i = 0; i < 136; i++) blk[i] = 0;
        for (i = 0; i < rem; i++) blk[i] = in[off+i];
        blk[rem] ^= 0x06; blk[135] ^= 0x80;
        for (i = 0; i < 136; i+=8) A[i/8] ^= load64(blk + i);
        keccak_f1600(A);
        mem_clear(blk, 136);
    }
    for (i = 0; i < 4; i++) store64(out32 + 8*i, A[i]);
    for (i = 0; i < 25; i++) A[i] = 0;
}

/* ================================================================ AES-256 */
/* S-box generated from the GF(2^8) inverse + affine transform (no tables). */
static uint8_t aes_sbox[256], aes_isbox[256];
static int aes_ready = 0;

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b) { if (b & 1) r ^= a;
        a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0)); b >>= 1; }
    return r;
}
static uint8_t gf_pow(uint8_t a, uint32_t e) {
    uint8_t r = 1; while (e) { if (e & 1) r = gf_mul(r, a); a = gf_mul(a, a); e >>= 1; }
    return r;
}
static uint8_t rotl8(uint8_t v, int n) { return (uint8_t)((v << n) | (v >> (8-n))); }

static void aes_init_tables(void) {
    uint32_t i; if (aes_ready) return;
    for (i = 0; i < 256; i++) {
        uint8_t inv = i ? gf_pow((uint8_t)i, 254) : 0;
        uint8_t s = (uint8_t)(inv ^ rotl8(inv,1) ^ rotl8(inv,2) ^
                              rotl8(inv,3) ^ rotl8(inv,4) ^ 0x63u);
        aes_sbox[i] = s; aes_isbox[s] = (uint8_t)i;
    }
    aes_ready = 1;
}

static void aes256_key_expand(const uint8_t *key32, uint8_t *rk) { /* 240 bytes */
    uint8_t rcon = 1; uint32_t i;
    aes_init_tables();
    for (i = 0; i < 32; i++) rk[i] = key32[i];
    for (i = 8; i < 60; i++) {
        uint8_t t[4]; uint32_t j;
        for (j = 0; j < 4; j++) t[j] = rk[(i-1)*4 + j];
        if (i % 8 == 0) {
            uint8_t u = t[0]; t[0]=t[1]; t[1]=t[2]; t[2]=t[3]; t[3]=u;
            for (j = 0; j < 4; j++) t[j] = aes_sbox[t[j]];
            t[0] ^= rcon; rcon = gf_mul(rcon, 2);
        } else if (i % 8 == 4) {
            for (j = 0; j < 4; j++) t[j] = aes_sbox[t[j]];
        }
        for (j = 0; j < 4; j++) rk[i*4+j] = rk[(i-8)*4+j] ^ t[j];
    }
}

void dc_aes256_encrypt_block(const uint8_t *in16, const uint8_t *key32, uint8_t *out16) {
    uint8_t rk[240], s[16]; uint32_t round, i, r, c;
    aes256_key_expand(key32, rk);
    for (i = 0; i < 16; i++) s[i] = in16[i];
    for (round = 0; round <= 14; round++) {
        if (round > 0) {
            uint8_t t[16];
            for (i = 0; i < 16; i++) s[i] = aes_sbox[s[i]];
            for (r = 0; r < 4; r++) for (c = 0; c < 4; c++)
                t[r+4*c] = s[r+4*((c+r)&3)];              /* ShiftRows */
            for (i = 0; i < 16; i++) s[i] = t[i];
            if (round < 14) for (c = 0; c < 4; c++) {     /* MixColumns */
                uint8_t *p = s + 4*c, a0=p[0],a1=p[1],a2=p[2],a3=p[3];
                p[0] = gf_mul(a0,2)^gf_mul(a1,3)^a2^a3;
                p[1] = a0^gf_mul(a1,2)^gf_mul(a2,3)^a3;
                p[2] = a0^a1^gf_mul(a2,2)^gf_mul(a3,3);
                p[3] = gf_mul(a0,3)^a1^a2^gf_mul(a3,2);
            }
        }
        for (i = 0; i < 16; i++) s[i] ^= rk[round*16 + i]; /* AddRoundKey */
    }
    for (i = 0; i < 16; i++) out16[i] = s[i];
    mem_clear(rk, 240); mem_clear(s, 16);
}

void dc_aes256_decrypt_block(const uint8_t *in16, const uint8_t *key32, uint8_t *out16) {
    uint8_t rk[240], s[16]; int round; uint32_t i, r, c;
    aes256_key_expand(key32, rk);
    for (i = 0; i < 16; i++) s[i] = in16[i] ^ rk[14*16 + i];
    for (round = 13; round >= 0; round--) {
        uint8_t t[16];
        for (r = 0; r < 4; r++) for (c = 0; c < 4; c++)
            t[r+4*c] = s[r+4*((c+4-r)&3)];                /* InvShiftRows */
        for (i = 0; i < 16; i++) s[i] = aes_isbox[t[i]];   /* InvSubBytes */
        for (i = 0; i < 16; i++) s[i] ^= rk[round*16 + i];
        if (round > 0) for (c = 0; c < 4; c++) {          /* InvMixColumns */
            uint8_t *p = s + 4*c, a0=p[0],a1=p[1],a2=p[2],a3=p[3];
            p[0] = gf_mul(a0,14)^gf_mul(a1,11)^gf_mul(a2,13)^gf_mul(a3,9);
            p[1] = gf_mul(a0,9)^gf_mul(a1,14)^gf_mul(a2,11)^gf_mul(a3,13);
            p[2] = gf_mul(a0,13)^gf_mul(a1,9)^gf_mul(a2,14)^gf_mul(a3,11);
            p[3] = gf_mul(a0,11)^gf_mul(a1,13)^gf_mul(a2,9)^gf_mul(a3,14);
        }
    }
    for (i = 0; i < 16; i++) out16[i] = s[i];
    mem_clear(rk, 240); mem_clear(s, 16);
}

/* ------------------------------------------- shared toy-lattice machinery */
/* PRG stream: SHA3-256(seed || counter32LE) blocks concatenated. */
static uint8_t toy_stream[8192];
static void toy_expand(const uint8_t *seed32, uint32_t need) {
    uint8_t in[36], dig[32]; uint32_t ctr = 0, off = 0, i;
    if (need > sizeof(toy_stream)) need = sizeof(toy_stream);
    for (i = 0; i < 32; i++) in[i] = seed32[i];
    in[34] = in[35] = 0;
    while (off < need) {
        store32(in+32, ctr++);
        dc_sha3_256(in, 36, dig);
        for (i = 0; i < 32 && off < need; i++) toy_stream[off++] = dig[i];
    }
    mem_clear(dig, 32);
}
static int32_t mod_norm(int64_t v, int32_t q) {
    int64_t r = v % q; if (r < 0) r += q; return (int32_t)r;
}
/* negacyclic convolution mod (x^n + 1), coefficients kept in [0,q) */
static void poly_mul(const int32_t *a, const int32_t *b, int32_t *out, int n, int32_t q) {
    int64_t acc[32]; int i, j;
    for (i = 0; i < n; i++) acc[i] = 0;
    for (i = 0; i < n; i++) for (j = 0; j < n; j++) {
        int k = i + j;
        if (k < n) acc[k] += (int64_t)a[i] * b[j];
        else       acc[k-n] -= (int64_t)a[i] * b[j];
    }
    for (i = 0; i < n; i++) out[i] = mod_norm(acc[i], q);
}
static void poly_add(const int32_t *a, const int32_t *b, int32_t *o, int n, int32_t q) {
    int i; for (i = 0; i < n; i++) o[i] = mod_norm((int64_t)a[i]+b[i], q);
}
static void poly_sub(const int32_t *a, const int32_t *b, int32_t *o, int n, int32_t q) {
    int i; for (i = 0; i < n; i++) o[i] = mod_norm((int64_t)a[i]-b[i], q);
}
static int32_t centered(int32_t v, int32_t q) { return v > q/2 ? v - q : v; }

/* ================================================= ML-KEM-style toy (n=32) */
/* Out layout: [0]=match [1]=decoded msg[0] [2..5]=msg copy,
 * [8..] uint16LE: u0(32) u1(32) v(32) err_centered(32)   (raw mod q)     */
uint32_t dc_lattice_toy(const uint8_t *seed32, const uint8_t *msg32, uint8_t *out) {
    enum { N = 32, K = 2, Q = 3329 };
    static int32_t A[2][2][32], s[2][32], e[2][32], e1[2][32], e2[2][32];
    static int32_t ev[32], t[2][32], u[2][32], v[32], dec[32], err[32], tmp[32], m[32];
    uint32_t idx = 0; int i, j, k2, match = 1;
    uint8_t decbytes[4];
    toy_expand(seed32, 4096);
    for (i = 0; i < K; i++) for (j = 0; j < K; j++) for (k2 = 0; k2 < N; k2++) {
        uint32_t lo = toy_stream[idx++]; uint32_t hi = toy_stream[idx++];
        A[i][j][k2] = (int32_t)((lo | (hi << 8)) % Q);
    }
    for (i = 0; i < K; i++) for (k2 = 0; k2 < N; k2++) {
        s[i][k2]  = (int32_t)(toy_stream[idx++] % 5) - 2;
        e[i][k2]  = (int32_t)(toy_stream[idx++] % 5) - 2;
        e1[i][k2] = (int32_t)(toy_stream[idx++] % 5) - 2;
        e2[i][k2] = (int32_t)(toy_stream[idx++] % 5) - 2;
    }
    for (k2 = 0; k2 < N; k2++) ev[k2] = (int32_t)(toy_stream[idx++] % 5) - 2;
    /* keygen: t = A*s + e    (polynomial matrix-vector, negacyclic) */
    for (i = 0; i < K; i++) {
        for (k2 = 0; k2 < N; k2++) t[i][k2] = 0;
        for (j = 0; j < K; j++) { poly_mul(A[i][j], s[j], tmp, N, Q);
                                  poly_add(t[i], tmp, t[i], N, Q); }
        /* re-center small polys into [0,Q) before adding */
        for (k2 = 0; k2 < N; k2++) t[i][k2] = mod_norm(t[i][k2] + e[i][k2], Q);
    }
    for (k2 = 0; k2 < N; k2++) {
        int bit = (msg32[k2 >> 3] >> (k2 & 7)) & 1;
        m[k2] = bit ? Q/2 : 0;
    }
    /* encapsulate (Kyber shape): ONE ephemeral vector e1 for both halves,
       u = A^T e1 + e2 ; v = t^T e1 + ev + m*q/2   (m enters v only) */
    for (i = 0; i < K; i++) {
        for (k2 = 0; k2 < N; k2++) u[i][k2] = 0;
        for (j = 0; j < K; j++) { poly_mul(A[j][i], e1[j], tmp, N, Q);
                                  poly_add(u[i], tmp, u[i], N, Q); }
        for (k2 = 0; k2 < N; k2++) u[i][k2] = mod_norm(u[i][k2] + e2[i][k2], Q);
    }
    for (k2 = 0; k2 < N; k2++) v[k2] = 0;
    for (i = 0; i < K; i++) { poly_mul(t[i], e1[i], tmp, N, Q); poly_add(v, tmp, v, N, Q); }
    for (k2 = 0; k2 < N; k2++) v[k2] = mod_norm(v[k2] + ev[k2] + m[k2], Q);
    /* decapsulate (verifier side): dec = v - s^T u ; err = dec - m */
    for (k2 = 0; k2 < N; k2++) dec[k2] = v[k2];
    for (i = 0; i < K; i++) { poly_mul(s[i], u[i], tmp, N, Q); poly_sub(dec, tmp, dec, N, Q); }
    decbytes[0]=decbytes[1]=decbytes[2]=decbytes[3]=0;
    for (k2 = 0; k2 < N; k2++) {
        int bit;
        err[k2] = centered(mod_norm(dec[k2] - m[k2], Q), Q);
        /* decode on the unsigned representative: bit 1 lives near Q/2 */
        bit = (dec[k2] > Q/4 && dec[k2] < 3*(Q/4)) ? 1 : 0;
        decbytes[k2 >> 3] |= (uint8_t)(bit << (k2 & 7));
    }
    for (i = 0; i < 4; i++) if (decbytes[i] != msg32[i]) match = 0;
    out[0] = (uint8_t)match; out[1] = decbytes[0];
    for (i = 0; i < 4; i++) out[2+i] = msg32[i];
    for (i = 6; i < 8; i++) out[i] = 0;
    {
        uint32_t o = 8; int p;
        for (p = 0; p < 2; p++) for (k2 = 0; k2 < N; k2++) {
            uint16_t w = (uint16_t)u[p][k2]; out[o++]=(uint8_t)w; out[o++]=(uint8_t)(w>>8); }
        for (k2 = 0; k2 < N; k2++) { uint16_t w=(uint16_t)v[k2]; out[o++]=(uint8_t)w; out[o++]=(uint8_t)(w>>8); }
        for (k2 = 0; k2 < N; k2++) { uint16_t w=(uint16_t)(int16_t)err[k2]; out[o++]=(uint8_t)w; out[o++]=(uint8_t)(w>>8); }
    }
    return (uint32_t)match;
}

/* ================================================== BFV-style FHE toy (n=16) */
/* q = 524287, t = 256, delta = q/t.  Evaluates Enc(a) + 3*Enc(b) on the
 * ciphertexts, then decrypts only the evaluated ciphertext to verify.
 * Out: [0]=match [1]=decoded [2]=a [3]=b [4]=expected,
 * [8..] uint32LE: c0_result(16) c1_result(16)                              */
static int32_t fhe_decrypt(const int32_t *c0, const int32_t *c1,
                           const int32_t *s, int32_t *decoded16) {
    enum { N = 16, Q = 524287, T = 256 };
    int32_t tmp[16], d[16]; int i;
    poly_mul(c1, s, tmp, N, Q); poly_add(c0, tmp, d, N, Q);
    for (i = 0; i < N; i++) {
        int32_t ce = centered(d[i], Q);
        int32_t val = (ce + (Q/T)/2) / (Q/T); /* rounding division */
        if (val < 0) val += T;
        decoded16[i] = val % T;
    }
    return decoded16[0];
}

uint32_t dc_fhe_toy(const uint8_t *seed32, uint32_t a_val, uint32_t b_val, uint8_t *out) {
    enum { N = 16, Q = 524287, T = 256 };
    static int32_t s[16], pk1[16], pk0[16];
    static int32_t ea0[16], ea1[16], eb0[16], eb1[16], r0[16], r1[16];
    static int32_t tmp[16], mpoly[16], dec[16];
    uint32_t idx = 0; int i; uint32_t decoded, expected;
    /* small sample: byte%5-2 ; ternary: byte%3-1 (centered into [0,Q)) */
    toy_expand(seed32, 4096);
    for (i = 0; i < N; i++) s[i] = mod_norm((int32_t)(toy_stream[idx++] % 3) - 1, Q);
    for (i = 0; i < N; i++) { /* pk1 = a (uniform), pk0 = -a*s + e */
        uint32_t w = toy_stream[idx] | (toy_stream[idx+1]<<8) |
                     ((uint32_t)(toy_stream[idx+2] & 7) << 16);
        idx += 3; pk1[i] = (int32_t)(w % Q);
    }
    poly_mul(pk1, s, tmp, N, Q);
    for (i = 0; i < N; i++) {
        int32_t e = (int32_t)(toy_stream[idx++] % 5) - 2;
        pk0[i] = mod_norm(e - tmp[i], Q);
    }
    /* encrypt a plaintext constant into mpoly, evaluate, decrypt */
    {
        int which;
        int32_t *C0[2], *C1[2]; uint32_t vals[2];
        C0[0]=ea0; C1[0]=ea1; C0[1]=eb0; C1[1]=eb1; vals[0]=a_val % T; vals[1]=b_val % T;
        for (which = 0; which < 2; which++) {
            int32_t u[16], e1p[16], e2p[16];
            for (i = 0; i < N; i++) {
                u[i]  = mod_norm((int32_t)(toy_stream[idx++] % 5) - 2, Q);
                e1p[i]= mod_norm((int32_t)(toy_stream[idx++] % 5) - 2, Q);
                e2p[i]= mod_norm((int32_t)(toy_stream[idx++] % 5) - 2, Q);
                mpoly[i] = 0;
            }
            mpoly[0] = (int32_t)((Q/T) * vals[which]);
            poly_mul(pk1, u, tmp, N, Q);              /* c1 = pk1*u + e1 */
            for (i = 0; i < N; i++) C1[which][i] = mod_norm(tmp[i] + e1p[i], Q);
            poly_mul(pk0, u, tmp, N, Q);              /* c0 = pk0*u + e2 + delta*m */
            for (i = 0; i < N; i++) C0[which][i] = mod_norm(tmp[i] + e2p[i] + mpoly[i], Q);
        }
        /* homomorphic: result = Enc(a) + 3*Enc(b)  (no key used here) */
        for (i = 0; i < N; i++) {
            r1[i] = mod_norm(ea1[i] + 3*eb1[i], Q);
            r0[i] = mod_norm(ea0[i] + 3*eb0[i], Q);
        }
    }
    decoded = (uint32_t)fhe_decrypt(r0, r1, s, dec);
    expected = (a_val + 3*b_val) % T;
    out[0] = (uint8_t)(decoded == expected);
    out[1] = (uint8_t)decoded; out[2] = (uint8_t)(a_val % T);
    out[3] = (uint8_t)(b_val % T); out[4] = (uint8_t)expected;
    out[5]=out[6]=out[7]=0;
    {
        uint32_t o = 8;
        for (i = 0; i < N; i++) { store32(out+o, (uint32_t)r0[i]); o += 4; }
        for (i = 0; i < N; i++) { store32(out+o, (uint32_t)r1[i]); o += 4; }
    }
    return decoded == expected ? 1u : 0u;
}

/* ================================================== BB84 QKD simulation */
/* Bennett & Brassard (1984) prepare-and-measure quantum key distribution.
 *
 * Photon bit encoded in a random basis: 0 = Z rectilinear (H/V),
 * 1 = X diagonal (+45/-45).  Measuring in the preparation basis is
 * deterministic; measuring in the conjugate basis gives a coin flip
 * (cos^2(45deg) = 1/2).  That disturbance is the whole security mechanism:
 * an intercept-resend Eve (attack=1) measures in a random basis and resends
 * her outcome, which corrupts ~25% of the sifted key -> detectable QBER.
 *
 * seed32 drives every "random" choice via toy_expand (SHA3 counter stream),
 * so a run is fully reproducible.  The SAME number of random draws is
 * consumed per photon with or without Eve, so clean/Eve runs with one seed
 * share Alice's bits/bases and Bob's bases (a fair A/B comparison).
 * n_photons is clamped to 256.  Source buffer is not modified.
 *
 * out layout (caller provides >= 32 + 5*n + 64 bytes):
 *   header: [0]=accept (QBER <= 11%) [1]=attack
 *           store32@[4]=n [8]=sifted_len [12]=sifted_errors
 *           [16]=QBER in basis points (errors*10000/sifted)
 *           [20]=sifted keys match (1/0)            [24..31]=0
 *   then n bytes each: alice_bits, alice_basis, bob_basis, bob_bits,
 *                      sifted_mask (1 = bases matched)
 *   then 32B alice_final_key, 32B bob_final_key:
 *        SHA3-256 of the packed sifted bits (privacy amplification stand-in)
 * Returns accept (1/0). */
uint32_t dc_bb84_qkd(const uint8_t *seed32, uint32_t n_photons, uint32_t attack,
                     uint8_t *out) {
    static uint8_t alice_bit[256], alice_bas[256], bob_bas[256];
    static uint8_t bob_bit[256], sift_mask[256], eve_bas[256], eve_bit[256];
    uint8_t packed_a[32], packed_b[32];
    uint32_t i, idx = 0, sifted = 0, errors = 0, qber_bps = 0;
    uint32_t n = n_photons > 256 ? 256 : n_photons;
    uint32_t o;
    for (i = 0; i < 32; i++) packed_a[i] = packed_b[i] = 0;
    toy_expand(seed32, 4096);
    for (i = 0; i < n; i++) {
        /* fixed draw order/count per photon: a_bit, a_bas, b_bas, e_bas,
           e_meas_rand, b_meas_rand  (even when a draw is unused) */
        uint8_t ab = (uint8_t)(toy_stream[idx++] & 1u);
        uint8_t abas = (uint8_t)(toy_stream[idx++] & 1u);
        uint8_t bbas = (uint8_t)(toy_stream[idx++] & 1u);
        uint8_t ebas = (uint8_t)(toy_stream[idx++] & 1u);
        uint8_t r_eve = (uint8_t)(toy_stream[idx++] & 1u);
        uint8_t r_bob = (uint8_t)(toy_stream[idx++] & 1u);
        uint8_t sent_bit = ab, sent_bas = abas, recv_bit;
        alice_bit[i] = ab; alice_bas[i] = abas; bob_bas[i] = bbas;
        if (attack) { /* intercept-resend: Eve measures, resends her state */
            eve_bas[i] = ebas;
            eve_bit[i] = (ebas == abas) ? ab : r_eve;
            sent_bit = eve_bit[i]; sent_bas = ebas;
        }
        recv_bit = (bbas == sent_bas) ? sent_bit : r_bob;
        bob_bit[i] = recv_bit;
        sift_mask[i] = (uint8_t)(abas == bbas);
        if (sift_mask[i]) {
            /* pack sifted bits MSB-first for the final-key hash */
            packed_a[sifted >> 3] |= (uint8_t)(ab << (7 - (sifted & 7)));
            packed_b[sifted >> 3] |= (uint8_t)(recv_bit << (7 - (sifted & 7)));
            sifted++;
            if (recv_bit != ab) errors++;
        }
    }
    if (sifted) qber_bps = (errors * 10000u) / sifted;
    {
        uint32_t accept = (sifted > 0 && qber_bps <= 1100u) ? 1u : 0u;
        uint32_t match = (errors == 0) ? 1u : 0u;
        for (i = 0; i < 32; i++) out[i] = 0;
        out[0] = (uint8_t)accept; out[1] = (uint8_t)attack;
        store32(out + 4, n); store32(out + 8, sifted);
        store32(out + 12, errors); store32(out + 16, qber_bps);
        store32(out + 20, match);
        o = 32;
        for (i = 0; i < n; i++) out[o++] = alice_bit[i];
        for (i = 0; i < n; i++) out[o++] = alice_bas[i];
        for (i = 0; i < n; i++) out[o++] = bob_bas[i];
        for (i = 0; i < n; i++) out[o++] = bob_bit[i];
        for (i = 0; i < n; i++) out[o++] = sift_mask[i];
        dc_sha3_256(packed_a, (sifted + 7) / 8, out + o); o += 32;
        dc_sha3_256(packed_b, (sifted + 7) / 8, out + o); o += 32;
        mem_clear(packed_a, 32); mem_clear(packed_b, 32);
        return accept;
    }
}

/* Ratchet step: k' = SHA3-256(k || counter32LE) */
void dc_ratchet_step(const uint8_t *key32, uint32_t counter, uint8_t *out32) {
    uint8_t buf[36]; uint32_t i;
    for (i = 0; i < 32; i++) buf[i] = key32[i];
    store32(buf+32, counter);
    dc_sha3_256(buf, 36, out32);
    mem_clear(buf, 36);
}
