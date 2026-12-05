#include "pce.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

static const char *key_algorithm(const char *name)
{
    if (strcmp(name, "ed25519") == 0) return "ED25519";
    if (strcmp(name, "mldsa65") == 0) return "ML-DSA-65";
    if (strcmp(name, "x25519") == 0) return "X25519";
    if (strcmp(name, "mlkem768") == 0) return "ML-KEM-768";
    return NULL;
}

int main(int argc, char **argv)
{
    const char *command = argc > 1 ? argv[1] : "";
    const char *name = argc > 2 ? argv[2] : "";
    const char *algorithm = key_algorithm(name);
    bool ok;

    if (argc == 2 && strcmp(command, "--openssl-version") == 0) {
        puts(OpenSSL_version(OPENSSL_VERSION_STRING));
        return 0;
    }

    if (argc == 3 && strcmp(command, "symkey") == 0) {
        ok = symmetric_key(argv[2]);
    } else if (argc == 5 && strcmp(command, "keygen") == 0 && algorithm) {
        ok = generate_key(algorithm, argv[3], argv[4]);
    } else if (argc == 6 && (strcmp(command, "sign") == 0 || strcmp(command, "verify") == 0)
               && (strcmp(name, "ed25519") == 0 || strcmp(name, "mldsa65") == 0)) {
        ok = signature(strcmp(command, "sign") == 0, algorithm, argv[3], argv[4], argv[5]);
    } else if (argc == 6 && strcmp(command, "derive") == 0 && strcmp(name, "x25519") == 0) {
        ok = derive(argv[3], argv[4], argv[5]);
    } else if (argc == 6 && strcmp(command, "encapsulate") == 0 && strcmp(name, "mlkem768") == 0) {
        ok = encapsulate(argv[3], argv[4], argv[5]);
    } else if (argc == 6 && strcmp(command, "decapsulate") == 0 && strcmp(name, "mlkem768") == 0) {
        ok = decapsulate(argv[3], argv[4], argv[5]);
    } else if (argc == 7 && (strcmp(command, "encrypt") == 0 || strcmp(command, "decrypt") == 0)
               && (strcmp(name, "aes256gcm") == 0 || strcmp(name, "chacha20poly1305") == 0)) {
        const EVP_CIPHER *cipher = strcmp(name, "aes256gcm") == 0
                                 ? EVP_aes_256_gcm() : EVP_chacha20_poly1305();
        ok = aead(strcmp(command, "encrypt") == 0, cipher, argv[3], argv[4], argv[5], argv[6]);
    } else {
        fputs("Usage:\n"
              "  pce --openssl-version\n"
              "  pce keygen ed25519|mldsa65|x25519|mlkem768 PRIVATE PUBLIC\n"
              "  pce sign|verify ed25519|mldsa65 KEY MESSAGE SIGNATURE\n"
              "  pce derive x25519 PRIVATE PEER_PUBLIC OUTPUT\n"
              "  pce encapsulate mlkem768 PUBLIC CIPHERTEXT SECRET\n"
              "  pce decapsulate mlkem768 PRIVATE CIPHERTEXT SECRET\n"
              "  pce symkey KEY\n"
              "  pce encrypt|decrypt aes256gcm|chacha20poly1305 KEY INPUT OUTPUT AAD\n", stderr);
        return 2;
    }
    if (!ok) {
        fprintf(stderr, "%s failed\n", command);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    return 0;
}
