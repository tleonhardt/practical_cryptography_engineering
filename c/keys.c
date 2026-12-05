#include "pce.h"
#include <openssl/core_names.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <stdio.h>

EVP_PKEY *load_key(const char *path, const char *algorithm, bool private_key)
{
    BIO *file = BIO_new_file(path, "rb");
    if (!file) return NULL;
    /* The examples write unencrypted PKCS#8. Never prompt for a passphrase. */
    EVP_PKEY *key = private_key ? PEM_read_bio_PrivateKey(file, NULL, NULL, (void *)"")
                                : PEM_read_bio_PUBKEY(file, NULL, NULL, NULL);
    BIO_free(file);
    if (key && !EVP_PKEY_is_a(key, algorithm)) {
        fprintf(stderr, "Expected a %s key in %s\n", algorithm, path);
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

bool generate_key(const char *algorithm, const char *private_path, const char *public_path)
{
    /* PyCA reads the seed-only PKCS#8 variant for ML-DSA and ML-KEM.
       Scope the encoder preference to key generation in this example. */
    OSSL_PARAM formats[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_ML_DSA_OUTPUT_FORMATS, "seed-only", 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_ML_KEM_OUTPUT_FORMATS, "seed-only", 0),
        OSSL_PARAM_END
    };
    OSSL_LIB_CTX *library = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *provider = library ? OSSL_PROVIDER_load_ex(library, "default", formats) : NULL;
    EVP_PKEY_CTX *ctx = provider ? EVP_PKEY_CTX_new_from_name(library, algorithm, NULL) : NULL;
    EVP_PKEY *key = NULL;
    BIO *private_pem = BIO_new(BIO_s_mem());
    BIO *public_pem = BIO_new(BIO_s_mem());
    bool ok = false;
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_generate(ctx, &key) <= 0) goto done;
    if (!private_pem || !public_pem
        || !PEM_write_bio_PKCS8PrivateKey(private_pem, key, NULL, NULL, 0, NULL, NULL)
        || !PEM_write_bio_PUBKEY(public_pem, key)) goto done;
    char *private_data, *public_data;
    long private_len = BIO_get_mem_data(private_pem, &private_data);
    long public_len = BIO_get_mem_data(public_pem, &public_data);
    if (private_len > 0 && public_len > 0) {
        ok = write_pair(private_path, private_data, (size_t)private_len,
                        public_path, public_data, (size_t)public_len);
    }
done:
    BIO_free(private_pem);
    BIO_free(public_pem);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(library);
    return ok;
}
