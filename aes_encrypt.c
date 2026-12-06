#include "aes.h"
#include <limits.h>
#include <openssl/evp.h>

/* Separate translation unit keeps Task 1 independent of decryption edits. */
int aes_encrypt(const unsigned char *plaintext, int plaintext_length,
                const unsigned char *key, const unsigned char *iv,
                unsigned char *ciphertext) {
    EVP_CIPHER_CTX *ctx;
    int len = 0;
    int ciphertext_length = 0;
    int result = -1;

    /* Reserve one block for padding without overflowing the int return type. */
    if (!plaintext || !key || !iv || !ciphertext ||
        plaintext_length < 0 || plaintext_length > INT_MAX - 16) {
        return -1;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return -1;
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
        goto cleanup;
    }
    if (EVP_EncryptUpdate(ctx, ciphertext, &len,
                          plaintext, plaintext_length) != 1) {
        goto cleanup;
    }
    ciphertext_length = len;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + ciphertext_length, &len) != 1) {
        goto cleanup;
    }
    ciphertext_length += len;
    result = ciphertext_length;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return result;
}
