#include "pce.h"

bool signature(bool sign, const char *algorithm, const char *key_path,
               const char *message_path, const char *signature_path)
{
    EVP_PKEY *key = load_key(key_path, algorithm, sign);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    Bytes message = {0}, sig = {0};
    bool ok = false;
    if (!key || !ctx || !read_file(message_path, &message)) goto done;

    /* Both algorithms take the original message and select their own hash. */
    if (sign) {
        if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) != 1
            || EVP_DigestSign(ctx, NULL, &sig.len, message.data, message.len) != 1) goto done;
        sig.data = OPENSSL_malloc(sig.len);
        ok = sig.data && EVP_DigestSign(ctx, sig.data, &sig.len, message.data, message.len) == 1
             && write_file(signature_path, sig.data, sig.len);
    } else {
        ok = read_file(signature_path, &sig)
             && EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) == 1
             && EVP_DigestVerify(ctx, sig.data, sig.len, message.data, message.len) == 1;
    }
done:
    clear_bytes(&sig);
    clear_bytes(&message);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}
