#include "pce.h"
#include <limits.h>
#include <openssl/asn1.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

enum { KEY = 32, NONCE = 12, TAG = 16 };

bool symmetric_key(const char *path)
{
    unsigned char key[KEY];
    bool ok = RAND_priv_bytes(key, sizeof(key)) == 1 && write_file(path, key, sizeof(key));
    OPENSSL_cleanse(key, sizeof(key));
    return ok;
}

static bool seal(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const Bytes *key,
                 const Bytes *message, const char *aad, const char *output)
{
    /* Envelope = random nonce || ciphertext || tag. Both AEADs preserve length. */
    if (message->len > INT_MAX - NONCE - TAG) return false;
    size_t envelope_len = NONCE + message->len + TAG;
    unsigned char *envelope = OPENSSL_malloc(envelope_len);
    int written, final;
    bool ok = envelope && RAND_bytes(envelope, NONCE) == 1
              && EVP_EncryptInit_ex2(ctx, cipher, key->data, envelope, NULL) == 1
              && EVP_EncryptUpdate(ctx, NULL, &written, (const unsigned char *)aad, (int)strlen(aad)) == 1
              && EVP_EncryptUpdate(ctx, envelope + NONCE, &written, message->data, (int)message->len) == 1
              && EVP_EncryptFinal_ex(ctx, envelope + NONCE + written, &final) == 1
              && (size_t)(written + final) == message->len
              && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG, envelope + envelope_len - TAG) == 1
              && write_file(output, envelope, envelope_len);
    OPENSSL_free(envelope);
    return ok;
}

static bool unseal(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const Bytes *key,
                   const Bytes *envelope, const char *aad, const char *output)
{
    if (envelope->len < NONCE + TAG) return false;
    size_t body_len = envelope->len - NONCE - TAG;
    unsigned char *message = OPENSSL_malloc(body_len + EVP_MAX_BLOCK_LENGTH);
    unsigned char *ciphertext = envelope->data + NONCE;
    unsigned char *tag = ciphertext + body_len;
    int written, final;
    bool ok = message && EVP_DecryptInit_ex2(ctx, cipher, key->data, envelope->data, NULL) == 1
              && EVP_DecryptUpdate(ctx, NULL, &written, (const unsigned char *)aad, (int)strlen(aad)) == 1
              && EVP_DecryptUpdate(ctx, message, &written, ciphertext, (int)body_len) == 1
              && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG, tag) == 1
              && EVP_DecryptFinal_ex(ctx, message + written, &final) == 1
              && (size_t)(written + final) == body_len;
    /* Only the final call authenticates the message and AAD. */
    if (ok) ok = write_file(output, message, body_len);
    OPENSSL_clear_free(message, body_len + EVP_MAX_BLOCK_LENGTH);
    return ok;
}

bool aead(bool encrypt, const EVP_CIPHER *cipher, const char *key_path,
          const char *input_path, const char *output_path, const char *aad)
{
    size_t aad_len = strlen(aad);
    if (aad_len > INT_MAX) return false;
    /* A null output validates the UTF-8 code points without converting or allocating. */
    if (ASN1_mbstring_copy(NULL, (const unsigned char *)aad, (int)aad_len,
                           MBSTRING_UTF8, B_ASN1_UTF8STRING) < 0) {
        fputs("Associated data must be valid UTF-8.\n", stderr);
        return false;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    Bytes key = {0}, input = {0};
    bool ok = ctx && read_file(key_path, &key)
              && key.len == KEY && read_file(input_path, &input);
    if (ok) {
        ok = encrypt ? seal(ctx, cipher, &key, &input, aad, output_path)
                     : unseal(ctx, cipher, &key, &input, aad, output_path);
    }
    clear_bytes(&key);
    clear_bytes(&input);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
