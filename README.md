# CP460-Project

AES-256-CBC encryption/decryption demonstration using OpenSSL EVP.
Requires a C11 compiler and OpenSSL development headers/libraries.
On Windows, the matching OpenSSL DLLs must be on PATH.

## Build and verify (repository root, PowerShell)

```powershell
gcc -std=c11 -Wall -Wextra -Werror -pedantic aes_encrypt.c test_encrypt.c -o test_encrypt.exe -lcrypto
.\test_encrypt.exe
gcc -std=c11 -Wall -Wextra -Werror -pedantic aes.c test_decrypt.c -o test_decrypt.exe -lcrypto
.\test_decrypt.exe
gcc -std=c11 -Wall -Wextra -Werror -pedantic main.c aes_encrypt.c aes.c -o aes_demo.exe -lcrypto
.\aes_demo.exe
```

Encryption is in aes_encrypt.c; decryption is in aes.c. Both use declarations
in aes.h. Do not duplicate aes_encrypt() in aes.c.

Both functions return output length or -1 on failure. The caller must supply
valid buffers, a 32-byte key and a 16-byte IV. Encryption output needs input
length + 16 bytes. Conservatively allocate ciphertext length + 16 bytes for
EVP decryption output and one more byte if appending a text terminator.
Ignore all output on failure. Ciphertext is binary and has an explicit length.

The demo retains fixed key/IV fixtures for reproducibility. Actual repeated
encryption requires a fresh unpredictable IV. CBC does not authenticate data:
the two fixed invalid fixtures failing padding checks do not prove general
wrong-key or tampering detection.
