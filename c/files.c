#define _POSIX_C_SOURCE 200809L
#include "pce.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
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
    FILE *file = fopen(path, "wbx"); /* Exclusive creation with the directory's inherited ACL. */
#else
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    FILE *file = fd < 0 ? NULL : fdopen(fd, "wb");
    if (fd >= 0 && !file) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
    }
#endif
    if (!file) perror(path);
    return file;
}

static bool write_and_close(FILE *file, const char *path, const void *data, size_t len)
{
    bool ok = fwrite(data, 1, len, file) == len;
    if (fclose(file) != 0) ok = false;
    if (!ok) perror(path);
    return ok;
}

bool write_file(const char *path, const void *data, size_t len)
{
    FILE *file = open_output(path);
    return file && write_and_close(file, path, data, len);
}

bool write_pair(const char *first_path, const void *first, size_t first_len,
                const char *second_path, const void *second, size_t second_len)
{
    /* Catch an existing second output before creating the first. Exclusive
       creation below still enforces this if the directory changes. */
#ifdef _WIN32
    struct _stat64 status;
    bool second_exists = _stat64(second_path, &status) == 0;
#else
    struct stat status;
    bool second_exists = lstat(second_path, &status) == 0;
#endif
    if (second_exists || strcmp(first_path, second_path) == 0) {
        fprintf(stderr, "Expected two distinct new output paths: %s, %s\n", first_path, second_path);
        return false;
    }
    FILE *first_file = open_output(first_path);
    if (!first_file) return false;
    FILE *second_file = open_output(second_path);
    if (!second_file) {
        fclose(first_file);
        return false;
    }
    /* Only operate on open streams. An output name can be replaced at any time. */
    if (!write_and_close(first_file, first_path, first, first_len)) {
        fclose(second_file);
        return false;
    }
    return write_and_close(second_file, second_path, second, second_len);
}
