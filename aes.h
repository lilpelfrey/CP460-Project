## AES DECLARATIONS AND DOCUMENTATION

#ifndef AES_H
#define AES_H

#include <stddef.h>

// encrypts plaintext using aes 256 cbc
// ENTER ENCRYPTION HERE


// decrypts ciphertext using aes 256 cbc
// returns the number of recovered plaintext bytes written
// returns -1 on error
int aes_decrypt(const unsigned char *ciphertext, int ciphertext_length, const unsigned char *key, const unsigned char *iv, unsigned char *plaintext);

#endif
