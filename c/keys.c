#include "pce.h"
#include <openssl/core_names.h>
#include <openssl/pem.h>
#include <stdio.h>

static int decline_passphrase(char *buffer, int size, int writing, void *userdata)
{
    (void)buffer;
    (void)size;
    (void)writing;
    (void)userdata;
    return -1;
}

EVP_PKEY *load_key(const char *path, const char *algorithm, bool private_key)
{
    BIO *file = BIO_new_file(path, "rb");
    if (!file) return NULL;
    /* Both file formats in the walkthroughs are unencrypted. */
    EVP_PKEY *key = private_key ? PEM_read_bio_PrivateKey(file, NULL, decline_passphrase, NULL)
                                : PEM_read_bio_PUBKEY(file, NULL, decline_passphrase, NULL);
    BIO_free(file);
    if (key && !EVP_PKEY_is_a(key, algorithm)) {
        fprintf(stderr, "Expected a %s key in %s\n", algorithm, path);
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

static bool write_private_pem(BIO *out, EVP_PKEY *key)
{
    int nid, seed_len;
    const char *param;
    if (EVP_PKEY_is_a(key, "ML-DSA-65")) {
        nid = NID_ML_DSA_65;
        seed_len = 32;
        param = OSSL_PKEY_PARAM_ML_DSA_SEED;
    } else if (EVP_PKEY_is_a(key, "ML-KEM-768")) {
        nid = NID_ML_KEM_768;
        seed_len = 64;
        param = OSSL_PKEY_PARAM_ML_KEM_SEED;
    } else {
        return PEM_write_bio_PKCS8PrivateKey(out, key, NULL, NULL, 0, NULL, NULL) == 1;
    }

    /* OpenSSL 3.5 has no per-encoder output format option. Wrap the seed
       supplied by the configured provider as [0] IMPLICIT OCTET STRING,
       the PKCS#8 choice supported by PyCA (RFC 9881 and RFC 9935). */
    int der_len = ASN1_object_size(0, seed_len, 0);
    unsigned char *der = OPENSSL_malloc(der_len);
    unsigned char *seed = der;
    size_t written;
    PKCS8_PRIV_KEY_INFO *info = PKCS8_PRIV_KEY_INFO_new();
    bool ok = false;
    if (!info || !der) goto done;
    ASN1_put_object(&seed, 0, seed_len, 0, V_ASN1_CONTEXT_SPECIFIC);
    if (!EVP_PKEY_get_octet_string_param(key, param, seed, seed_len, &written)
        || written != (size_t)seed_len) goto done;
    if (!PKCS8_pkey_set0(info, OBJ_nid2obj(nid), 0, V_ASN1_UNDEF, NULL, der, der_len)) goto done;
    der = NULL; /* The PKCS#8 object now owns the encoded seed. */
    ok = PEM_write_bio_PKCS8_PRIV_KEY_INFO(out, info) == 1;
done:
    OPENSSL_clear_free(der, der_len);
    PKCS8_PRIV_KEY_INFO_free(info);
    return ok;
}

bool generate_key(const char *algorithm, const char *private_path, const char *public_path)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
    EVP_PKEY *key = NULL;
    BIO *private_pem = BIO_new(BIO_s_mem());
    BIO *public_pem = BIO_new(BIO_s_mem());
    bool ok = false;
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_generate(ctx, &key) <= 0) goto done;
    if (!private_pem || !public_pem
        || !write_private_pem(private_pem, key)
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
    return ok;
}
