/* Produce a fresh salt and Argon2id verifier for a public classroom password. */
#include <stdint.h>
#include <stdio.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

static void print_hex(const unsigned char *bytes, size_t length)
{
    for (size_t i = 0; i < length; i++)
        printf("%02x", (unsigned int)bytes[i]);
    putchar('\n');
}

int main(void)
{
    unsigned char password[] = "classroom password";
    unsigned char salt[16], verifier[32];
    /* RFC 9106's second recommended profile. Memory cost is measured in KiB. */
    uint32_t memory = 65536, passes = 3, lanes = 4;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, password, sizeof(password) - 1),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof(salt)),
        OSSL_PARAM_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory),
        OSSL_PARAM_uint32(OSSL_KDF_PARAM_ITER, &passes),
        OSSL_PARAM_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_END
    };

    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    EVP_KDF_CTX *ctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    int ok = ctx && RAND_bytes(salt, sizeof(salt)) == 1
                 && EVP_KDF_derive(ctx, verifier, sizeof(verifier), params) == 1;
    if (ok) {
        print_hex(salt, sizeof(salt));
        print_hex(verifier, sizeof(verifier));
        if (fflush(stdout) == EOF || ferror(stdout)) {
            fputs("Could not write the salt and verifier to stdout.\n", stderr);
            ok = 0;
        }
    } else {
        ERR_print_errors_fp(stderr);
    }
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    OPENSSL_cleanse(verifier, sizeof(verifier));
    return ok ? 0 : 1;
}
