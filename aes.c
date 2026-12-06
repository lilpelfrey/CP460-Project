#include "aes.h"
#include <openssl/evp.h>

// Encryption is implemented separately in aes_encrypt.c.


// decrytpion
int aes_decrypt (const unsigned char *ciphertext, int ciphertext_length,const unsigned char *key, const unsigned char *iv, unsigned char *plaintext) {
  // null vairables -> error -> return 1
  if (!ciphertext || !key || !iv || !plaintext || ciphertext_length <= 0) {
    return -1;
  }

  // openssl cipher context, tracks decryption state
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new ();
  if (!ctx) {
    return -1;
  }

  // intialize counters
  // len: stores how many bytes a single oopenssl call writes
  // plaintext_length: tracks the total number of decrypted bytes accumulated
  int len = 0;
  int plaintext_length = 0;

  // initialize decryption
  if (EVP_DecryptInit_ex (ctx, EVP_aes_256_cbc (), NULL, key, iv) != 1) {
    EVP_CIPHER_CTX_free (ctx);
    return -1;
  }

  // feeed ciphertext into decryption
  if (EVP_DecryptUpdate (ctx, plaintext, &len, ciphertext, ciphertext_length) != 1) {
    EVP_CIPHER_CTX_free (ctx);
    return -1;
  }

  plaintext_length = len;

  // Finish decryption and check padding.
  if (EVP_DecryptFinal_ex (ctx, plaintext + plaintext_length, &len) != 1) {
    EVP_CIPHER_CTX_free (ctx);
    return -1;
  }

  plaintext_length += len;

  // free EVP_CIPHER_CTX and return number of decrypted bytes
  EVP_CIPHER_CTX_free (ctx);
  return plaintext_length;
  
}

