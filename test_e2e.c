/*
 * test_e2e.c - repeatable end-to-end tests.
 *
 * Unlike test_encrypt.c / test_decrypt.c (which each use an independent
 * OpenSSL oracle for the other half), this test runs the project's own
 * aes_encrypt() -> aes_decrypt() together and compares the original bytes
 * with the recovered bytes. All inputs come from a fixed-seed generator, so
 * every run is identical.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "aes.h"

#define BLOCK 16
#define MAX_LEN 4096

static int passed = 0;
static int failed = 0;

static void check(int ok, const char *label) {
    if (ok) {
        ++passed;
    } else {
        ++failed;
        printf("[FAIL] %s\n", label);
    }
}

/* Small deterministic generator (LCG) - reproducible, no srand/rand. */
static unsigned long long rng_state = 0x1234567ULL;
static unsigned char next_byte(void) {
    rng_state = rng_state * 6364136223846793005ULL + 1442695040888963407ULL;
    return (unsigned char)(rng_state >> 56);
}
static void fill(unsigned char *p, size_t n) {
    for (size_t i = 0; i < n; i++) p[i] = next_byte();
}

/* Encrypt then decrypt buf[0..len); true if recovered == original. */
static int round_trip(const unsigned char *msg, int len,
                      const unsigned char *key, const unsigned char *iv,
                      int *ct_len_out) {
    static unsigned char ct[MAX_LEN + BLOCK];
    static unsigned char rec[MAX_LEN + 2 * BLOCK + 1];

    int ct_len = aes_encrypt(msg, len, key, iv, ct);
    if (ct_len_out) *ct_len_out = ct_len;
    if (ct_len < 0) return 0;

    int dec_len = aes_decrypt(ct, ct_len, key, iv, rec);
    if (dec_len != len) return 0;
    return len == 0 || memcmp(msg, rec, (size_t)len) == 0;
}

int main(void) {
    unsigned char key[32], iv[16];
    static unsigned char msg[MAX_LEN];
    char label[96];

    /* 1. Every length 0..100 plus larger sizes, random binary content
     *    (includes embedded zero bytes), fresh key/IV each time. */
    int sizes[200];
    int n_sizes = 0;
    for (int i = 0; i <= 100; i++) sizes[n_sizes++] = i;
    sizes[n_sizes++] = 255;  sizes[n_sizes++] = 256;  sizes[n_sizes++] = 257;
    sizes[n_sizes++] = 1000; sizes[n_sizes++] = 1024; sizes[n_sizes++] = 4000;
    sizes[n_sizes++] = MAX_LEN;

    for (int s = 0; s < n_sizes; s++) {
        int len = sizes[s];
        int ct_len = -1;
        fill(key, sizeof key);
        fill(iv, sizeof iv);
        fill(msg, (size_t)len);
        snprintf(label, sizeof label, "round trip, %d random bytes", len);
        check(round_trip(msg, len, key, iv, &ct_len), label);

        /* PKCS#7: output is the next multiple of 16 strictly above len. */
        snprintf(label, sizeof label, "ciphertext length for %d bytes", len);
        check(ct_len == (len / BLOCK + 1) * BLOCK, label);
    }

    /* 2. Text messages, including the one used by main.c's demo. */
    const char *texts[] = {
        "", "A", "AES Testing", "1234567890ABCDEF",
        "The quick brown fox jumps over the lazy dog",
        "   leading and trailing spaces   ",
        "line one\nline two\r\nline three\ttabbed",
        "unicode: caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x94\x92"
    };
    memcpy(key, "12131425358395682048506738402857", 32);
    memcpy(iv,  "0123456789012345", 16);
    for (size_t t = 0; t < sizeof texts / sizeof texts[0]; t++) {
        snprintf(label, sizeof label, "text message #%lu", (unsigned long)t);
        check(round_trip((const unsigned char *)texts[t], (int)strlen(texts[t]),
                         key, iv, NULL), label);
    }

    /* 3. All 256 byte values in one message. */
    for (int i = 0; i < 256; i++) msg[i] = (unsigned char)i;
    check(round_trip(msg, 256, key, iv, NULL), "all 256 byte values");

    /* 4. Determinism and IV sensitivity. */
    {
        unsigned char c1[64], c2[64], c3[64];
        unsigned char iv2[16];
        const unsigned char *m = (const unsigned char *)"same plaintext, same key";
        int len = (int)strlen((const char *)m);
        memcpy(iv2, iv, 16);
        iv2[15] ^= 0x01;

        int n1 = aes_encrypt(m, len, key, iv, c1);
        int n2 = aes_encrypt(m, len, key, iv, c2);
        int n3 = aes_encrypt(m, len, key, iv2, c3);
        check(n1 > 0 && n1 == n2 && memcmp(c1, c2, (size_t)n1) == 0,
              "same key+IV -> identical ciphertext");
        check(n3 == n1 && memcmp(c1, c3, (size_t)n1) != 0,
              "different IV -> different ciphertext");
    }

    /* 5. Failure cases must not recover the original. */
    {
        const unsigned char *m = (const unsigned char *)
            "A message that spans several AES blocks for tampering tests.";
        int len = (int)strlen((const char *)m);
        unsigned char ct[128], out[160], bad_key[32], bad_iv[16], t[128];
        int ct_len = aes_encrypt(m, len, key, iv, ct);
        check(ct_len > 0, "setup: encrypt for failure tests");

        memcpy(bad_key, key, 32);
        bad_key[31] ^= 0x80;
        int r = aes_decrypt(ct, ct_len, bad_key, iv, out);
        check(r < 0 || r != len || memcmp(out, m, (size_t)len) != 0,
              "wrong key does not recover original");

        memcpy(bad_iv, iv, 16);
        bad_iv[0] ^= 0x01;
        r = aes_decrypt(ct, ct_len, key, bad_iv, out);
        check(r < 0 || r != len || memcmp(out, m, (size_t)len) != 0,
              "wrong IV does not recover original");

        memcpy(t, ct, (size_t)ct_len);
        t[5] ^= 0x01;
        r = aes_decrypt(t, ct_len, key, iv, out);
        check(r < 0 || r != len || memcmp(out, m, (size_t)len) != 0,
              "tampered ciphertext does not recover original");

        check(aes_decrypt(ct, ct_len - 1, key, iv, out) == -1,
              "ciphertext length not a multiple of 16 -> -1");
        check(aes_decrypt(ct, 0, key, iv, out) == -1,
              "zero-length ciphertext -> -1");
    }

    /* 6. NULL arguments are rejected by both functions. */
    {
        unsigned char buf[64];
        check(aes_encrypt(NULL, 1, key, iv, buf) == -1, "encrypt: NULL plaintext");
        check(aes_encrypt(buf, 1, NULL, iv, buf + 32) == -1, "encrypt: NULL key");
        check(aes_encrypt(buf, 1, key, NULL, buf + 32) == -1, "encrypt: NULL iv");
        check(aes_encrypt(buf, 1, key, iv, NULL) == -1, "encrypt: NULL output");
        check(aes_encrypt(buf, -1, key, iv, buf + 32) == -1, "encrypt: negative length");
        check(aes_decrypt(NULL, 16, key, iv, buf) == -1, "decrypt: NULL ciphertext");
        check(aes_decrypt(buf, 16, NULL, iv, buf + 32) == -1, "decrypt: NULL key");
        check(aes_decrypt(buf, 16, key, NULL, buf + 32) == -1, "decrypt: NULL iv");
        check(aes_decrypt(buf, 16, key, iv, NULL) == -1, "decrypt: NULL output");
    }

    printf("\nEnd-to-end: %d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
