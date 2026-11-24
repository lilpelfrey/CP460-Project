#include <stdio.h>
#include <string.h>
#include "aes.h"

int main(void) {
  // make a random 32 bit key
  unsigned char key[32] = "12131425358395682048506738402857";
  unsigned char iv[16]  = "0123456789012345";
  const char *message = "AES Testing";
  unsigned char ciphertext[256];
  unsigned char decrypted[256];
  int cipher_len = aes_encrypt((unsigned char *)message, strlen(message), key, iv, ciphertext);

  if (cipher_len < 0) {
    printf("Encryption failed.\n");
    return 1;
  }

  printf("Plaintext:   %s\n", message);
  printf("Ciphertext (hex): ");

  for (int i = 0; i < cipher_len; i++) {
    printf("%02x", ciphertext[i]);
  }

  printf("\n");
  
  int dec_len = aes_decrypt(ciphertext, cipher_len, key, iv, decrypted);

  // empty decryption
  if (dec_len < 0) {
    printf("Decryption failed.\n");
    return 1;
  }

  decrypted[dec_len] = '\0';

  printf("Decrypted:  %s\n", decrypted);
  return 0;
}
