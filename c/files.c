#define _POSIX_C_SOURCE 200809L
#include "pce.h"
#include <limits.h>
#include <stdio.h>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

/* These one-shot examples read regular files small enough for EVP's int lengths. */
bool read_file(const char *path, size_t expected_len, Bytes *bytes)
{
    FILE *file = fopen(path, "rb");
    if (!file) {
        perror(path);
        return false;
    }
    bool ok = false;
    if (fseek(file, 0, SEEK_END) != 0) goto done;
    long size = ftell(file);
    if (size < 0) goto done;
    if (expected_len && (size_t)size != expected_len) {
        fprintf(stderr, "%s must contain exactly %zu bytes\n", path, expected_len);
        fclose(file);
        return false;
    }
    if (size > INT_MAX || fseek(file, 0, SEEK_SET) != 0) goto done;
    bytes->len = (size_t)size;
    bytes->data = OPENSSL_malloc(bytes->len + 1); /* Non-null even for an empty message. */
    ok = bytes->data && fread(bytes->data, 1, bytes->len, file) == bytes->len
         && fgetc(file) == EOF && !ferror(file);
done:
    fclose(file);
    if (!ok) fprintf(stderr, "Cannot read complete input: %s\n", path);
    return ok;
}

void clear_bytes(Bytes *bytes)
{
    OPENSSL_clear_free(bytes->data, bytes->len);
}

static FILE *open_output(const char *path)
{
#ifdef _WIN32
    return fopen(path, "wbx"); /* Exclusive creation with the directory's inherited ACL. */
#else
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) return NULL;
    FILE *file = fdopen(fd, "wb");
    if (!file) {
        close(fd);
        remove(path);
    }
    return file;
#endif
}

bool write_file(const char *path, const void *data, size_t len)
{
    FILE *file = open_output(path);
    if (!file) {
        perror(path);
        return false;
    }
    bool ok = fwrite(data, 1, len, file) == len;
    if (fclose(file) != 0) ok = false;
    if (!ok) {
        perror(path);
        remove(path);
    }
    return ok;
}

bool write_pair(const char *first_path, const void *first, size_t first_len,
                const char *second_path, const void *second, size_t second_len)
{
    if (!write_file(first_path, first, first_len)) return false;
    if (write_file(second_path, second, second_len)) return true;
    remove(first_path);
    return false;
}
