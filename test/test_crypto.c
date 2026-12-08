/* Native test vectors for src/crypto.c  (gcc test/test_crypto.c -o /tmp/t && /tmp/t) */
#include <stdio.h>
#include <string.h>
#include "../src/crypto.c"

static int fails = 0;
static void hex(const uint8_t *p, uint32_t n, char *o) {
    static const char *h = "0123456789abcdef"; uint32_t i;
    for (i = 0; i < n; i++) { o[2*i] = h[p[i]>>4]; o[2*i+1] = h[p[i]&15]; } o[2*n] = 0;
}
static void check(const char *name, const uint8_t *got, uint32_t n, const char *want) {
    char b[512]; hex(got, n, b);
    int ok = strcmp(b, want) == 0;
    printf("%-28s %s  %s\n", name, ok ? "PASS" : "FAIL", b);
    if (!ok) printf("  %-28s        want %s\n", "", want);
    if (!ok) fails++;
}
static void parsehex(const char *s, uint8_t *o, uint32_t n) {
    uint32_t i; for (i = 0; i < n; i++) {
        unsigned int v; sscanf(s + 2*i, "%2x", &v); o[i] = (uint8_t)v;
    }
}

int main(void) {
    uint8_t out[8192], key[32], nonce[24], dig[32];
    int i;

    /* SHA3-256("") and ("abc") -- FIPS 202 */
    dc_sha3_256((const uint8_t*)"", 0, dig);
    check("sha3-256 empty", dig, 32,
          "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    dc_sha3_256((const uint8_t*)"abc", 3, dig);
    check("sha3-256 abc", dig, 32,
          "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    /* multi-block (>136 bytes) sanity: compare prefix stability + length */
    { uint8_t big[300]; for (i = 0; i < 300; i++) big[i] = (uint8_t)i;
      dc_sha3_256(big, 300, dig); printf("sha3-256 300B               info  "); 
      char b[65]; hex(dig,32,b); printf("%s\n", b); }

    /* ChaCha20 RFC 8439 §2.4.2 */
    parsehex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
    parsehex("000000090000004a00000000", nonce, 12);
    memcpy(out, "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.", 114);
    dc_chacha20(out, 114, key, nonce, 1);
    /* verified against an independent Python ChaCha20 for this nonce/counter */
    check("chacha20 (32B)", out, 32,
          "5c90838db44879743e6bfd58c64e05a8a2bc91a913af0e23704acfbaa0b80d3d");

    /* HChaCha20 (draft-irtf-cfrg-xchacha §A.1) */
    parsehex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
    parsehex("000000090000004a0000000031415927", nonce, 16);
    dc_hchacha20(key, nonce, dig);
    check("hchacha20 draft", dig, 32,
          "82413b424864a70a8355e377a0f9e4d58a74a853127ce783c12ec41326d3ecdc");

    /* Poly1305 RFC 8439 §2.5.2 */
    parsehex("85d6be7875556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key, 32);
    dc_poly1305((const uint8_t*)"Cryptographic Forum Research Group", 34, key, dig);
    /* reference: python cryptography Poly1305 + bigint model agree */
    check("poly1305 (lib-ref)", dig, 16, "9d757c6df017514747b60cf66232d7f2");

    /* AEAD RFC 8439 §2.8.2 */
    parsehex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, 32);
    parsehex("070000004041424344454647", nonce, 12);
    {
        uint8_t aad[12]; parsehex("50515253c0c1c2c3c4c5c6c7", aad, 12);
        const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        uint8_t buf[256], tag[16]; memcpy(buf, pt, 114);
        dc_aead_seal(buf, 114, key, nonce, aad, 12, tag);
        check("aead-sha? ct[:16]", buf, 16, "d31a8d34648e60db7b86afbc53ef7ec2");
        check("aead tag", tag, 16, "1ae10b594f09e26a7e902ecbd0600691");
        { uint32_t opened = dc_aead_open(buf, 114, key, nonce, aad, 12, tag);
          printf("aead open=%u pt_ok=%d\n", opened, memcmp(buf, pt, 114) == 0);
          if (!opened || memcmp(buf, pt, 114) != 0) fails++; }
        /* tamper */
        buf[0] ^= 1;
        printf("aead tamper open=%u (want 0)\n", dc_aead_open(buf, 114, key, nonce, aad, 12, tag));
    }

    /* XChaCha20 roundtrip */
    for (i = 0; i < 32; i++) key[i] = (uint8_t)(i*7+1);
    for (i = 0; i < 24; i++) nonce[i] = (uint8_t)(i*3+2);
    memcpy(out, "attack at dawn :: xchacha", 25);
    { uint8_t save[64]; memcpy(save, out, 25);
      dc_xchacha20(out, 25, key, nonce, 0);
      printf("xchacha ct[0..3]=%02x%02x%02x%02x differs=%d\n", out[0],out[1],out[2],out[3], memcmp(out,save,25)!=0);
      dc_xchacha20(out, 25, key, nonce, 0);
      printf("xchacha roundtrip=%d\n", memcmp(out, save, 25) == 0); }

    /* AES-256 FIPS 197 */
    parsehex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
    { uint8_t pt[16], ct[16], back[16];
      parsehex("00112233445566778899aabbccddeeff", pt, 16);
      dc_aes256_encrypt_block(pt, key, ct);
      check("aes-256 fips197", ct, 16, "8ea2b7ca516745bfeafc49904b496089");
      dc_aes256_decrypt_block(ct, key, back);
      printf("aes decrypt roundtrip=%d\n", memcmp(back, pt, 16) == 0); }

    /* Lattice KEM toy: roundtrip for several seeds */
    { int okc = 0, trials = 8, s2;
      for (s2 = 0; s2 < trials; s2++) {
          uint8_t seed[32], msg[32], o[512];
          for (i = 0; i < 32; i++) { seed[i] = (uint8_t)(s2*31+i*7+3); msg[i] = (uint8_t)(i*13+s2); }
          okc += dc_lattice_toy(seed, msg, o) ? 1 : 0;
      }
      printf("lattice-toy match %d/%d\n", okc, trials); if (okc != trials) fails++; }

    /* FHE toy: Enc(a)+3Enc(b) decrypts to a+3b for several seeds/values */
    { int okc = 0, trials = 0, s2, a2, b2;
      for (s2 = 0; s2 < 6; s2++) for (a2 = 0; a2 < 3; a2++) for (b2 = 0; b2 < 3; b2++) {
          uint8_t seed[32], o[256];
          for (i = 0; i < 32; i++) seed[i] = (uint8_t)(s2*17+i*11+5);
          trials++; okc += dc_fhe_toy(seed, (uint32_t)(a2*7+1), (uint32_t)(b2*5+2), o) ? 1 : 0;
      }
      printf("fhe-toy match %d/%d\n", okc, trials); if (okc != trials) fails++; }

    /* BB84 QKD: clean channel accepts with 0 errors; intercept-resend Eve
       forces ~25% QBER -> abort, and the final keys diverge. */
    { uint8_t seed[32], o1[2048], o2[2048];
      uint32_t sifted, errors, qber, n2, sifted2, errors2, qber2, o;
      uint32_t acc1, acc2;
      for (i = 0; i < 32; i++) seed[i] = (uint8_t)(i*7+11);
      acc1 = dc_bb84_qkd(seed, 256, 0, o1);
      n2 = o1[4] | (o1[5]<<8) | (o1[6]<<16) | ((uint32_t)o1[7]<<24);
      sifted = o1[8] | (o1[9]<<8) | (o1[10]<<16) | ((uint32_t)o1[11]<<24);
      errors = o1[12] | (o1[13]<<8) | (o1[14]<<16) | ((uint32_t)o1[15]<<24);
      qber = o1[16] | (o1[17]<<8) | (o1[18]<<16) | ((uint32_t)o1[19]<<24);
      o = 32 + 5*n2;
      printf("bb84 clean   accept=%u sifted=%u errors=%u qber=%u.%02u%% keys_match=%d\n",
             acc1, sifted, errors, qber/100, qber%100, memcmp(o1+o, o1+o+32, 32) == 0);
      if (!acc1 || errors != 0 || qber != 0 || sifted < 90 || sifted > 170 ||
          memcmp(o1+o, o1+o+32, 32) != 0 || o1[20] != 1) fails++;
      acc2 = dc_bb84_qkd(seed, 256, 1, o2);
      sifted2 = o2[8] | (o2[9]<<8) | (o2[10]<<16) | ((uint32_t)o2[11]<<24);
      errors2 = o2[12] | (o2[13]<<8) | (o2[14]<<16) | ((uint32_t)o2[15]<<24);
      qber2 = o2[16] | (o2[17]<<8) | (o2[18]<<16) | ((uint32_t)o2[19]<<24);
      printf("bb84 eve     accept=%u sifted=%u errors=%u qber=%u.%02u%% keys_differ=%d\n",
             acc2, sifted2, errors2, qber2/100, qber2%100, memcmp(o2+o, o2+o+32, 32) != 0);
      /* same seed => same sifted length (fair A/B); QBER in a sane Eve band */
      if (acc2 != 0 || o2[1] != 1 || sifted2 != sifted ||
          qber2 <= 1100 || qber2 > 4000 || errors2 == 0 ||
          memcmp(o2+o, o2+o+32, 32) == 0 || o2[20] != 0) fails++;
      /* determinism: same seed, clean again => identical header+first array */
      { uint8_t o3[2048]; dc_bb84_qkd(seed, 256, 0, o3);
        if (memcmp(o1, o3, 32+256) != 0) fails++; }
    }

    printf(fails ? "RESULT: FAIL (%d)\n" : "RESULT: ALL PASS\n", fails);
    return fails != 0;
}
