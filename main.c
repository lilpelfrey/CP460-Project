#include <stdio.h>
#include <string.h>
#include "aes.h"

int main(void) {
  unsigned char key[32] = "01234567890123456789012345678901";
  unsigned char iv[16]  = "0123456789012345";
  const char *message = "Hello CP460A! Testing AES encryption.";
  unsigned char ciphertext[256];
  unsigned char decrypted[256];
  int cipher_len = aes_encrypt((unsigned char *)message, strlen(message), key, iv, ciphertext);

  if (cipher_len < 0) {
    printf("Encryption failed.\n");
    return 1;
  }

  printf("Original:   %s\n", message);
  printf("Ciphertext (hex): ");

  for (int i = 0; i < cipher_len; i++) {
    printf("%02x", ciphertext[i]);
  }

  printf("\n");

  int dec_len = aes_decrypt(ciphertext, cipher_len, key, iv, decrypted);

  if (dec_len < 0) {
    printf("Decryption failed.\n");
    return 1;
  }

  decrypted[dec_len] = '\0';

  printf("Decrypted:  %s\n", decrypted);
  return 0;
}
