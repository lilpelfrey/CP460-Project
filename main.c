/*
 * main.c - command-line driver and demo for the AES-256-CBC project.
 *
 * Ties together aes_encrypt() (aes_encrypt.c) and aes_decrypt() (aes.c):
 * encrypts a message, shows the ciphertext, decrypts it and verifies that
 * the recovered bytes equal the original.
 *
 * Exit codes:  0 = success, 1 = crypto/verification failure, 2 = bad usage.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/rand.h>
#include "aes.h"

#define KEY_LEN      32                    /* AES-256 key, bytes            */
#define IV_LEN       16                    /* CBC IV = one AES block, bytes */
#define BLOCK_LEN    16
#define MAX_MSG_LEN  1024                  /* longest message we accept     */

/* Encryption output <= input + 16 (PKCS#7 padding adds 1..16 bytes). */
#define CT_BUF_LEN   (MAX_MSG_LEN + BLOCK_LEN)
/* Decryption output <= ciphertext length; README asks for +16 slack, and
 * one more byte so we can append a '\0' when printing as text. */
#define PT_BUF_LEN   (CT_BUF_LEN + BLOCK_LEN + 1)

/* Fixed fixtures so the demo is reproducible. Real use needs a fresh,
 * unpredictable IV per message (see --random-iv). */
static const char DEFAULT_KEY[] = "12131425358395682048506738402857";
static const char DEFAULT_IV[]  = "0123456789012345";

/* ------------------------------------------------------------------ */
/* Output helpers                                                      */
/* ------------------------------------------------------------------ */

static void print_hex(const char *label, const unsigned char *data, int len) {
    printf("  %-12s", label);
    for (int i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("  (%d bytes)\n", len);
}

/* Print bytes as text, replacing anything unprintable with '.' so garbled
 * (wrong-key / tampered) output cannot mess up the terminal. */
static void print_safe(const char *label, const unsigned char *data, int len) {
    printf("  %-12s\"", label);
    for (int i = 0; i < len; i++) {
        putchar((data[i] >= 32 && data[i] < 127) ? data[i] : '.');
    }
    printf("\"  (%d bytes)\n", len);
}

static void print_banner(const char *title) {
    printf("\n==== %s ====\n", title);
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "\n"
        "With no options, runs the scripted demo sequence.\n"
        "\n"
        "Options:\n"
        "  -m, --message TEXT   Encrypt and decrypt TEXT (max %d bytes)\n"
        "  -i, --interactive    Prompt for one line of text on stdin\n"
        "  -k, --key KEY        Key: exactly %d characters (default: demo key)\n"
        "  -v, --iv IV          IV: exactly %d characters (default: demo IV)\n"
        "  -r, --random-iv      Generate a fresh random IV (cannot combine with -v)\n"
        "  -h, --help           Show this help\n"
        "\n"
        "Exit status: 0 success, 1 crypto/verification failure, 2 usage error.\n",
        prog, MAX_MSG_LEN, KEY_LEN, IV_LEN);
}

/* ------------------------------------------------------------------ */
/* Core round trip                                                     */
/* ------------------------------------------------------------------ */

/* Encrypt msg, decrypt the result, compare with the original.
 * Returns 0 on success, 1 on any failure. */
static int round_trip(const unsigned char *msg, int msg_len,
                      const unsigned char *key, const unsigned char *iv) {
    unsigned char ciphertext[CT_BUF_LEN];
    unsigned char recovered[PT_BUF_LEN];

    if (msg_len < 0 || msg_len > MAX_MSG_LEN) {
        fprintf(stderr, "Error: message length %d is outside 0..%d bytes.\n",
                msg_len, MAX_MSG_LEN);
        return 1;
    }

    int ct_len = aes_encrypt(msg, msg_len, key, iv, ciphertext);
    if (ct_len < 0) {
        fprintf(stderr, "Error: encryption failed.\n");
        return 1;
    }

    int dec_len = aes_decrypt(ciphertext, ct_len, key, iv, recovered);
    if (dec_len < 0) {
        fprintf(stderr, "Error: decryption failed (bad padding, wrong key/IV, "
                        "or corrupted ciphertext).\n");
        return 1;
    }
    recovered[dec_len] = '\0';

    print_safe("Original:", msg, msg_len);
    print_hex ("IV:", iv, IV_LEN);
    print_hex ("Ciphertext:", ciphertext, ct_len);
    print_safe("Recovered:", recovered, dec_len);

    if (dec_len != msg_len ||
        (msg_len > 0 && memcmp(msg, recovered, (size_t)msg_len) != 0)) {
        printf("  Result:     FAIL - recovered message differs from original\n");
        return 1;
    }
    printf("  Result:     PASS - recovered message matches original\n");
    return 0;
}

/* Negative demo: decrypt a damaged ciphertext and report what happens.
 * CBC has no authentication, so "decrypts to wrong data" is a legitimate
 * outcome. Only an exact match with the original counts as a problem. */
static int expect_not_recovered(const char *what,
                                const unsigned char *ct, int ct_len,
                                const unsigned char *key, const unsigned char *iv,
                                const unsigned char *orig, int orig_len) {
    unsigned char out[PT_BUF_LEN];
    int n = aes_decrypt(ct, ct_len, key, iv, out);

    if (n < 0) {
        printf("  %-22s rejected (padding/format error)  -> OK\n", what);
        return 0;
    }
    if (n == orig_len && memcmp(out, orig, (size_t)n) == 0) {
        printf("  %-22s STILL MATCHES original  -> UNEXPECTED\n", what);
        return 1;
    }
    out[n] = '\0';
    printf("  %-22s decrypted but WRONG (no authentication)\n", what);
    print_safe("", out, n);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Demo sequence                                                       */
/* ------------------------------------------------------------------ */

static int run_demo(const unsigned char *key, const unsigned char *iv) {
    int failures = 0;

    printf("AES-256-CBC demo  (OpenSSL EVP)\n");
    printf("  Key:         \"%.*s\" (%d bytes)\n", KEY_LEN, (const char *)key, KEY_LEN);
    printf("  IV:          \"%.*s\" (%d bytes, fixed for reproducibility)\n",
           IV_LEN, (const char *)iv, IV_LEN);

    print_banner("1. Short message");
    failures += round_trip((const unsigned char *)"AES Testing", 11, key, iv);

    print_banner("2. Empty message (still produces one padding block)");
    failures += round_trip((const unsigned char *)"", 0, key, iv);

    print_banner("3. Exactly one block (16 bytes -> 32 bytes of ciphertext)");
    failures += round_trip((const unsigned char *)"1234567890ABCDEF", 16, key, iv);

    print_banner("4. Multi-block message");
    {
        const char *m = "The quick brown fox jumps over the lazy dog, "
                        "then encrypts the evidence with AES-256.";
        failures += round_trip((const unsigned char *)m, (int)strlen(m), key, iv);
    }

    print_banner("5. Failure cases (should NOT recover the original)");
    {
        const char *m = "Attack at dawn! Bring the lab report and snacks.";
        int m_len = (int)strlen(m);
        unsigned char ct[CT_BUF_LEN];
        int ct_len = aes_encrypt((const unsigned char *)m, m_len, key, iv, ct);

        if (ct_len < 0) {
            fprintf(stderr, "Error: encryption failed.\n");
            return 1;
        }
        printf("  Original:    \"%s\"\n", m);

        unsigned char wrong_key[KEY_LEN];
        memcpy(wrong_key, key, KEY_LEN);
        wrong_key[0] ^= 0x01;
        failures += expect_not_recovered("Wrong key:", ct, ct_len, wrong_key, iv,
                                         (const unsigned char *)m, m_len);

        unsigned char wrong_iv[IV_LEN];
        memcpy(wrong_iv, iv, IV_LEN);
        wrong_iv[0] ^= 0x01;
        failures += expect_not_recovered("Wrong IV:", ct, ct_len, key, wrong_iv,
                                         (const unsigned char *)m, m_len);

        unsigned char tampered[CT_BUF_LEN];
        memcpy(tampered, ct, (size_t)ct_len);
        tampered[ct_len - 1] ^= 0x01;
        failures += expect_not_recovered("Tampered last block:", tampered, ct_len,
                                         key, iv, (const unsigned char *)m, m_len);

        memcpy(tampered, ct, (size_t)ct_len);
        tampered[0] ^= 0x01;
        failures += expect_not_recovered("Tampered first block:", tampered, ct_len,
                                         key, iv, (const unsigned char *)m, m_len);

        failures += expect_not_recovered("Truncated (not x16):", ct, ct_len - 1,
                                         key, iv, (const unsigned char *)m, m_len);
    }

    printf("\n==== Summary ====\n");
    if (failures == 0) {
        printf("  All demo checks passed.\n");
        return 0;
    }
    printf("  %d demo check(s) FAILED.\n", failures);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Input handling                                                      */
/* ------------------------------------------------------------------ */

/* Read one line from stdin into buf (capacity MAX_MSG_LEN + 2).
 * Strips the line ending. Returns the length, or -1 on EOF/too long. */
static int read_line(char *buf, size_t cap) {
    printf("Enter message (max %d characters): ", MAX_MSG_LEN);
    fflush(stdout);

    if (!fgets(buf, (int)cap, stdin)) {
        fprintf(stderr, "Error: no input received.\n");
        return -1;
    }

    size_t len = strlen(buf);
    int had_newline = (len > 0 && buf[len - 1] == '\n');
    if (had_newline) {
        buf[--len] = '\0';
        if (len > 0 && buf[len - 1] == '\r') {
            buf[--len] = '\0';
        }
    }
    if (!had_newline && len > MAX_MSG_LEN) {
        fprintf(stderr, "Error: message is longer than %d characters.\n", MAX_MSG_LEN);
        return -1;
    }
    return (int)len;
}

/* Parse a fixed-length text value (key or IV). Returns 0 on success. */
static int take_fixed(const char *name, const char *value, size_t want,
                      unsigned char *dest) {
    if (strlen(value) != want) {
        fprintf(stderr, "Error: %s must be exactly %lu characters (got %lu).\n",
                name, (unsigned long)want, (unsigned long)strlen(value));
        return -1;
    }
    memcpy(dest, value, want);
    return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv) {
    unsigned char key[KEY_LEN];
    unsigned char iv[IV_LEN];
    const char *message = NULL;
    int interactive = 0;
    int random_iv = 0;
    int iv_given = 0;

    memcpy(key, DEFAULT_KEY, KEY_LEN);
    memcpy(iv, DEFAULT_IV, IV_LEN);

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        int has_value = (i + 1 < argc);

        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (strcmp(a, "-i") == 0 || strcmp(a, "--interactive") == 0) {
            interactive = 1;
        } else if (strcmp(a, "-r") == 0 || strcmp(a, "--random-iv") == 0) {
            random_iv = 1;
        } else if (strcmp(a, "-m") == 0 || strcmp(a, "--message") == 0) {
            if (!has_value) { fprintf(stderr, "Error: %s needs a value.\n", a); return 2; }
            message = argv[++i];
        } else if (strcmp(a, "-k") == 0 || strcmp(a, "--key") == 0) {
            if (!has_value) { fprintf(stderr, "Error: %s needs a value.\n", a); return 2; }
            if (take_fixed("Key", argv[++i], KEY_LEN, key) != 0) return 2;
        } else if (strcmp(a, "-v") == 0 || strcmp(a, "--iv") == 0) {
            if (!has_value) { fprintf(stderr, "Error: %s needs a value.\n", a); return 2; }
            if (take_fixed("IV", argv[++i], IV_LEN, iv) != 0) return 2;
            iv_given = 1;
        } else {
            fprintf(stderr, "Error: unknown option '%s'.\n\n", a);
            usage(argv[0]);
            return 2;
        }
    }

    if (message && interactive) {
        fprintf(stderr, "Error: use either --message or --interactive, not both.\n");
        return 2;
    }
    if (random_iv && iv_given) {
        fprintf(stderr, "Error: --random-iv cannot be combined with --iv.\n");
        return 2;
    }
    if (random_iv && RAND_bytes(iv, IV_LEN) != 1) {
        fprintf(stderr, "Error: could not generate a random IV.\n");
        return 1;
    }

    /* No message and not interactive: scripted demo. */
    if (!message && !interactive) {
        return run_demo(key, iv);
    }

    char line[MAX_MSG_LEN + 2];
    int msg_len;

    if (interactive) {
        msg_len = read_line(line, sizeof line);
        if (msg_len < 0) {
            return 2;
        }
        message = line;
    } else {
        size_t n = strlen(message);
        if (n > MAX_MSG_LEN) {
            fprintf(stderr, "Error: message is %lu bytes; the limit is %d.\n",
                    (unsigned long)n, MAX_MSG_LEN);
            return 2;
        }
        msg_len = (int)n;
    }

    printf("AES-256-CBC round trip\n");
    return round_trip((const unsigned char *)message, msg_len, key, iv);
}
