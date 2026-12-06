#include "aes.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

static int passed = 0;
static int failed = 0;

static void check(int ok, const char *label) {
    printf("[%s] %s\n", ok ? "PASS" : "FAIL", label);
    if (ok) ++passed;
    else ++failed;
}

/* Independent oracle: does not call the teammate's aes_decrypt(). */
static int recover(const unsigned char *ct, int ct_len,
                   const unsigned char *key, const unsigned char *iv,
                   unsigned char *out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, total = 0, result = -1;
    if (!ctx) return -1;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1)
        goto cleanup;
    if (EVP_DecryptUpdate(ctx, out, &len, ct, ct_len) != 1)
        goto cleanup;
    total = len;
    if (EVP_DecryptFinal_ex(ctx, out + total, &len) != 1)
        goto cleanup;
    result = total + len;
cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

static int unhex(const char *hex, unsigned char *out) {
    int count = 0;
    while (*hex) {
        unsigned int value;
        if (sscanf(hex, "%2x", &value) != 1) return -1;
        out[count++] = (unsigned char)value;
        hex += 2;
    }
    return count;
}

static void known_answer(void) {
    /* NIST SP 800-38A, F.2.5 CBC-AES256.Encrypt (four unpadded blocks).
     * Padding is enabled here: compare the first four blocks, then verify
     * the extra padding block through independent decryption.
     */
    unsigned char key[32], iv[16], pt[64], expected[64];
    unsigned char ct[80], out[96];
    int n, recovered;
    unhex("603deb1015ca71be2b73aef0857d7781"
          "1f352c073b6108d72d9810a30914dff4", key);
    unhex("000102030405060708090a0b0c0d0e0f", iv);
    unhex("6bc1bee22e409f96e93d7e117393172a"
          "ae2d8a571e03ac9c9eb76fac45af8e51"
          "30c81c46a35ce411e5fbc1191a0a52ef"
          "f69f2445df4f9b17ad2b417be66c3710", pt);
    unhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
          "9cfc4e967edb808d679f777bc6702c7d"
          "39f23369a9d9bacfa530e26304231461"
          "b2eb05e2c39be9fcda6c19078c6a9d1b", expected);
    n = aes_encrypt(pt, 64, key, iv, ct);
    check(n == 80 && memcmp(ct, expected, 64) == 0,
          "NIST AES-256-CBC: first 64 bytes match; padded length = 80");
    recovered = n > 0 ? recover(ct, n, key, iv, out) : -1;
    check(recovered == 64 && memcmp(pt, out, 64) == 0,
          "NIST message recovered through independent EVP decryption");
}

static void length_cases(void) {
    const int lengths[] = {0, 1, 15, 16, 17, 31, 32, 33, 255, 1024};
    unsigned char key[32] = {0}, iv[16] = {0};
    unsigned char pt[1024], out[1056];
    size_t i;
    for (i = 0; i < sizeof(pt); ++i) pt[i] = (unsigned char)(i % 256);
    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        int size = lengths[i], capacity = size + 16, n, recovered, j;
        int intact = 1;
        unsigned char *ct = malloc((size_t)capacity + 16);
        char label[128];
        if (!ct) {
            check(0, "test fixture allocation");
            continue;
        }
        memset(ct, 0xa5, (size_t)capacity + 16);
        n = aes_encrypt(pt, size, key, iv, ct);
        recovered = n > 0 ? recover(ct, n, key, iv, out) : -1;
        for (j = capacity; j < capacity + 16; ++j)
            if (ct[j] != 0xa5) intact = 0;
        snprintf(label, sizeof(label),
                 "%d-byte input: length, binary round trip, buffer guard", size);
        check(n == (size / 16 + 1) * 16 && recovered == size &&
              memcmp(pt, out, (size_t)size) == 0 && intact, label);
        free(ct);
    }
}

static void invalid_cases(void) {
    unsigned char key[32] = {0}, iv[16] = {0}, pt[1] = {0}, ct[32];
    check(aes_encrypt(NULL, 1, key, iv, ct) == -1, "NULL plaintext rejected");
    check(aes_encrypt(pt, 1, NULL, iv, ct) == -1, "NULL key rejected");
    check(aes_encrypt(pt, 1, key, NULL, ct) == -1, "NULL IV rejected");
    check(aes_encrypt(pt, 1, key, iv, NULL) == -1, "NULL output rejected");
    check(aes_encrypt(pt, -1, key, iv, ct) == -1, "Negative length rejected");
    check(aes_encrypt(pt, INT_MAX, key, iv, ct) == -1,
          "Overflow-risk length rejected before reading input");
}

static void iv_case(void) {
    unsigned char key[32] = {0}, iv_a[16] = {0}, iv_b[16] = {0};
    unsigned char pt[16] = {0}, a[32], b[32];
    int na, nb;
    iv_b[0] = 1;
    na = aes_encrypt(pt, 16, key, iv_a, a);
    nb = aes_encrypt(pt, 16, key, iv_b, b);
    check(na == 32 && nb == 32 && memcmp(a, b, 16) != 0,
          "Changing IV changes the first ciphertext block");
}

int main(void) {
    known_answer();
    length_cases();
    invalid_cases();
    iv_case();
    printf("Summary: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
