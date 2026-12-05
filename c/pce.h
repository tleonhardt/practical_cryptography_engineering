#ifndef PCE_H
#define PCE_H

#include <stdbool.h>
#include <stddef.h>
#include <openssl/evp.h>

typedef struct {
    unsigned char *data;
    size_t len;
} Bytes;

/* Pass zero for variable-length input, including an empty message. */
bool read_file(const char *path, size_t expected_len, Bytes *bytes);
void clear_bytes(Bytes *bytes);
bool write_file(const char *path, const void *data, size_t len);
bool write_pair(const char *first_path, const void *first, size_t first_len,
                const char *second_path, const void *second, size_t second_len);

EVP_PKEY *load_key(const char *path, const char *algorithm, bool private_key);
bool generate_key(const char *algorithm, const char *private_path, const char *public_path);
bool signature(bool sign, const char *algorithm, const char *key_path,
               const char *message_path, const char *signature_path);
bool derive(const char *private_path, const char *peer_path, const char *output);
bool encapsulate(const char *public_path, const char *ciphertext_path, const char *secret_path);
bool decapsulate(const char *private_path, const char *ciphertext_path, const char *secret_path);
bool symmetric_key(const char *path);
bool aead(bool encrypt, const EVP_CIPHER *cipher, const char *key_path,
          const char *input_path, const char *output_path, const char *aad);

#endif
