#include "pce.h"
#include <openssl/core_names.h>
#include <openssl/kdf.h>

static bool hkdf_sha256(unsigned char shared[32], unsigned char output[32])
{
    char info[] = "pce-x25519-v1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, shared, 32),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, sizeof(info) - 1),
        OSSL_PARAM_construct_end()
    };
    /* HKDF defaults to extract-and-expand. Both peers omit the salt. */
    EVP_KDF *hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *ctx = hkdf ? EVP_KDF_CTX_new(hkdf) : NULL;
    bool ok = ctx && EVP_KDF_derive(ctx, output, 32, params) == 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(hkdf);
    return ok;
}

bool derive(const char *private_path, const char *peer_path, const char *output)
{
    EVP_PKEY *own = load_key(private_path, "X25519", true);
    EVP_PKEY *peer = load_key(peer_path, "X25519", false);
    EVP_PKEY_CTX *ctx = own ? EVP_PKEY_CTX_new_from_pkey(NULL, own, NULL) : NULL;
    unsigned char shared[32], key[32];
    size_t shared_len = sizeof(shared);
    bool ok = peer && ctx && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_set_peer(ctx, peer) > 0
              && EVP_PKEY_derive(ctx, shared, &shared_len) > 0 && shared_len == sizeof(shared)
              && hkdf_sha256(shared, key) && write_file(output, key, sizeof(key));
    OPENSSL_cleanse(shared, sizeof(shared));
    OPENSSL_cleanse(key, sizeof(key));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(own);
    EVP_PKEY_free(peer);
    return ok;
}

/* FIPS 203 ML-KEM-768 has a 1088-byte ciphertext and a 32-byte shared secret. */
enum { KEM_CIPHERTEXT = 1088, KEM_SECRET = 32 };

bool encapsulate(const char *public_path, const char *ciphertext_path, const char *secret_path)
{
    EVP_PKEY *key = load_key(public_path, "ML-KEM-768", false);
    EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    unsigned char ciphertext[KEM_CIPHERTEXT], secret[KEM_SECRET];
    size_t ciphertext_len = sizeof(ciphertext), secret_len = sizeof(secret);
    bool ok = ctx && EVP_PKEY_encapsulate_init(ctx, NULL) > 0
              && EVP_PKEY_encapsulate(ctx, ciphertext, &ciphertext_len, secret, &secret_len) > 0
              && ciphertext_len == sizeof(ciphertext) && secret_len == sizeof(secret)
              && write_pair(ciphertext_path, ciphertext, ciphertext_len, secret_path, secret, secret_len);
    OPENSSL_cleanse(secret, sizeof(secret));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

bool decapsulate(const char *private_path, const char *ciphertext_path, const char *secret_path)
{
    EVP_PKEY *key = load_key(private_path, "ML-KEM-768", true);
    EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    Bytes ciphertext = {0};
    unsigned char secret[KEM_SECRET];
    size_t secret_len = sizeof(secret);
    bool ok = ctx && read_file(ciphertext_path, &ciphertext) && ciphertext.len == KEM_CIPHERTEXT
              && EVP_PKEY_decapsulate_init(ctx, NULL) > 0
              && EVP_PKEY_decapsulate(ctx, secret, &secret_len, ciphertext.data, ciphertext.len) > 0
              && secret_len == sizeof(secret) && write_file(secret_path, secret, secret_len);
    OPENSSL_cleanse(secret, sizeof(secret));
    clear_bytes(&ciphertext);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}
