#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include "aes.h"

static int passed = 0;
static int failed = 0;

/* Helper using OpenSSL directly so we don't depend on Person 1's code */
static int helper_encrypt(const unsigned char *pt, int pt_len,
                          const unsigned char *key, const unsigned char *iv,
                          unsigned char *ct) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len = 0, ct_len = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1 ||
        EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ct_len = len;

    if (EVP_EncryptFinal_ex(ctx, ct + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ct_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return ct_len;
}

static void run_recovery_test(const char *label, const unsigned char *msg, int msg_len,
                              const unsigned char *key, const unsigned char *iv) {
    unsigned char ct[512] = {0};
    unsigned char recovered[512] = {0};

    int ct_len = helper_encrypt(msg, msg_len, key, iv, ct);
    int dec_len = aes_decrypt(ct, ct_len, key, iv, recovered);

    if (dec_len == msg_len && (msg_len == 0 || memcmp(msg, recovered, msg_len) == 0)) {
        ++passed;
        printf("[PASS] %s (recovered %d bytes)\n", label, dec_len);
    } else {
        ++failed;
        printf("[FAIL] %s (expected %d bytes, got %d)\n", label, msg_len, dec_len);
    }
}

int main(void) {
    unsigned char key[] = "01234567890123456789012345678901";
    unsigned char iv[]  = "0123456789012345";
    unsigned char wrong_key[] = "99999999999999999999999999999999";

    /* 1. Valid recovery cases */
    const unsigned char *empty_msg = (const unsigned char *)"";
    const char *short_msg = "Hi!";
    const char *exact_block = "1234567890123456"; // 16 bytes (1 AES block)
    const char *long_msg =
        "This is a longer test message that spans multiple AES blocks "
        "to verify padding and multi-block decryption in aes_decrypt().";

    run_recovery_test("Empty message (0 bytes)", empty_msg, 0, key, iv);
    run_recovery_test("Short message", (const unsigned char *)short_msg, (int)strlen(short_msg), key, iv);
    run_recovery_test("Exact 16-byte block", (const unsigned char *)exact_block, (int)strlen(exact_block), key, iv);
    run_recovery_test("Long multi-block message", (const unsigned char *)long_msg, (int)strlen(long_msg), key, iv);

    /* 2. Invalid / error cases (should return -1) */
    unsigned char ct[128] = {0};
    unsigned char out[128] = {0};
    int ct_len = helper_encrypt((const unsigned char *)short_msg, (int)strlen(short_msg), key, iv, ct);

    if (aes_decrypt(NULL, ct_len, key, iv, out) == -1 &&
        aes_decrypt(ct, 0, key, iv, out) == -1) {
        ++passed;
        printf("[PASS] NULL pointer and zero-length rejected\n");
    } else {
        ++failed;
        printf("[FAIL] NULL pointer or zero-length check\n");
    }

    if (aes_decrypt(ct, ct_len, wrong_key, iv, out) == -1) {
        ++passed;
        printf("[PASS] Fixed wrong-key fixture failed padding check\n");
    } else {
        ++failed;
        printf("[FAIL] Fixed wrong-key fixture unexpectedly passed padding\n");
    }

    unsigned char tampered[128];
    memcpy(tampered, ct, ct_len);
    tampered[ct_len - 1] ^= 0xFF; // Flip bits in final/padding block
    if (aes_decrypt(tampered, ct_len, key, iv, out) == -1) {
        ++passed;
        printf("[PASS] Fixed tampered fixture failed padding check\n");
    } else {
        ++failed;
        printf("[FAIL] Fixed tampered fixture unexpectedly passed padding\n");
    }

    if (aes_decrypt(ct, ct_len - 1, key, iv, out) == -1) {
        ++passed;
        printf("[PASS] Truncated ciphertext rejected\n");
    } else {
        ++failed;
        printf("[FAIL] Truncated ciphertext should have failed\n");
    }

    /* CBC padding checks are not general authentication of ciphertext. */
    printf("Summary: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}

