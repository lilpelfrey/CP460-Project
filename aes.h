#ifndef AES_H
#define AES_H

#include <stddef.h>

/*
 * AES-256-CBC with OpenSSL's default PKCS#7 padding.
 * key points to 32 bytes; iv points to 16 bytes. Use a fresh unpredictable
 * IV for each encryption with the same key. The caller manages key/IV storage.
 * plaintext and ciphertext must be non-NULL and must not overlap.
 * plaintext_length may be zero; supply a non-NULL pointer for empty input.
 * ciphertext must have at least plaintext_length + 16 writable bytes.
 * Returns bytes written, or -1 on invalid input/OpenSSL failure.
 * On failure, ignore all output bytes. This API cannot check buffer capacity
 * or the actual key/IV allocation sizes. CBC does not authenticate data.
 */
int aes_encrypt(const unsigned char *plaintext, int plaintext_length,
                const unsigned char *key, const unsigned char *iv,
                unsigned char *ciphertext);


// decrypts ciphertext using aes 256 cbc
// returns the number of recovered plaintext bytes written
// returns -1 on error
int aes_decrypt(const unsigned char *ciphertext, int ciphertext_length, const unsigned char *key, const unsigned char *iv, unsigned char *plaintext);

#endif

