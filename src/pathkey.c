#ifndef _WIN32
#define _XOPEN_SOURCE 700
#endif
#include "pathkey.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "credential.h"
#include "platform.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

static void set_err(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;

    if (err == NULL || err_size == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

int cv_has_age_suffix(const char *path)
{
    size_t len;

    if (path == NULL) {
        return 0;
    }
    len = strlen(path);
    return len >= 5 && strcmp(path + len - 4, ".age") == 0;
}

static int hex_value(unsigned char c)
{
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A' + 10);
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a' + 10);
    }
    return -1;
}

static int is_unreserved(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' ||
           c == '~';
}

static int encode_canonical(const char *path, char *out, size_t out_size,
                            char *err, size_t err_size)
{
    size_t len;
    size_t pos = 0;
    char upper_drive = '\0';

    if (path == NULL || out == NULL || out_size == 0) {
        set_err(err, err_size, "invalid path encoding request");
        return -1;
    }
    len = strlen(path);
    if (len >= 2 && path[1] == ':' && isalpha((unsigned char)path[0]) &&
        (len == 2 || path[2] == '/')) {
        upper_drive = (char)toupper((unsigned char)path[0]);
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (i == 0 && upper_drive != '\0') {
            c = (unsigned char)upper_drive;
        }
        if (is_unreserved(c) || c == '/') {
            if (pos + 1 >= out_size) {
                set_err(err, err_size, "file path is too long");
                return -1;
            }
            out[pos++] = (char)c;
        } else {
            static const char hex[] = "0123456789ABCDEF";
            if (pos + 3 >= out_size) {
                set_err(err, err_size, "file path is too long");
                return -1;
            }
            out[pos++] = '%';
            out[pos++] = hex[c >> 4];
            out[pos++] = hex[c & 0x0f];
        }
    }
    out[pos] = '\0';
    return 0;
}

static int validate_decoded_path(const char *decoded, size_t len)
{
    size_t start;

    if (len == 0 || len >= CV_MAX_PATH) {
        return -1;
    }
    if (decoded[0] == '/') {
        if (len >= 2 && decoded[1] == '/') {
            start = 2;
            if (len <= start || decoded[start] == '/') {
                return -1;
            }
        } else {
            start = 1;
            if (len <= start) {
                return -1;
            }
        }
    } else if (len >= 3 && decoded[0] >= 'A' && decoded[0] <= 'Z' &&
               decoded[1] == ':' && decoded[2] == '/') {
        start = 3;
        if (len <= start) {
            return -1;
        }
    } else {
        return -1;
    }
    if (decoded[len - 1] == '/') {
        return -1;
    }
    {
        size_t seg_start = start;
        for (size_t i = start; i <= len; i++) {
            if (i == len || decoded[i] == '/') {
                size_t seg_len = i - seg_start;
                if (seg_len == 0) {
                    return -1;
                }
                if (seg_len == 1 && decoded[seg_start] == '.') {
                    return -1;
                }
                if (seg_len == 2 && decoded[seg_start] == '.' &&
                    decoded[seg_start + 1] == '.') {
                    return -1;
                }
                seg_start = i + 1;
            }
        }
    }
    return 0;
}

int cv_file_path_validate(const char *encoded, char *decoded,
                          size_t decoded_size, char *err, size_t err_size)
{
    char buf[CV_MAX_PATH];
    size_t len;
    size_t out_len = 0;

    if (encoded == NULL) {
        set_err(err, err_size, "invalid empty file path");
        return -1;
    }
    len = strlen(encoded);
    if (len == 0 || len >= sizeof(buf)) {
        set_err(err, err_size, "invalid or overlong file path");
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)encoded[i];
        if (c == '%') {
            int hi;
            int lo;
            if (i + 2 >= len) {
                set_err(err, err_size, "malformed percent escape in file path");
                return -1;
            }
            hi = hex_value((unsigned char)encoded[i + 1]);
            lo = hex_value((unsigned char)encoded[i + 2]);
            if (hi < 0 || lo < 0) {
                set_err(err, err_size, "malformed percent escape in file path");
                return -1;
            }
            if (out_len + 1 >= sizeof(buf)) {
                set_err(err, err_size, "file path is too long");
                return -1;
            }
            buf[out_len++] = (char)((hi << 4) | lo);
            i += 2;
        } else {
            if (out_len + 1 >= sizeof(buf)) {
                set_err(err, err_size, "file path is too long");
                return -1;
            }
            buf[out_len++] = (char)c;
        }
    }
    buf[out_len] = '\0';
    for (size_t i = 0; i < out_len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20 || c == 0x7f) {
            set_err(err, err_size, "file path contains control characters");
            return -1;
        }
    }
    if (validate_decoded_path(buf, out_len) != 0) {
        set_err(err, err_size,
                "file path must be a canonical absolute path");
        return -1;
    }
    {
        char reencoded[CV_MAX_PATH];
        if (encode_canonical(buf, reencoded, sizeof(reencoded), NULL, 0) !=
                0 ||
            strcmp(reencoded, encoded) != 0) {
            set_err(err, err_size, "file path is not canonical");
            return -1;
        }
    }
    if (decoded != NULL) {
        if (out_len >= decoded_size) {
            set_err(err, err_size, "file path buffer is too small");
            return -1;
        }
        memcpy(decoded, buf, out_len + 1);
    }
    return 0;
}

int cv_file_path_key_valid(const char *encoded)
{
    return cv_file_path_validate(encoded, NULL, 0, NULL, 0) == 0;
}

int cv_file_path_encode(const char *canonical_path, char *out, size_t out_size,
                        char *err, size_t err_size)
{
    return encode_canonical(canonical_path, out, out_size, err, err_size);
}

#ifdef _WIN32
static int win_normalize_forward(const char *in, char *out, size_t out_size)
{
    size_t len = strlen(in);
    size_t pos = 0;
    size_t start = 0;

    if (strncmp(in, "\\\\?\\UNC\\", 8) == 0) {
        if (out_size < 3) {
            return -1;
        }
        out[pos++] = '/';
        out[pos++] = '/';
        start = 8;
    } else if (strncmp(in, "\\\\?\\", 4) == 0) {
        start = 4;
    }
    for (size_t i = start; i < len; i++) {
        char c = in[i] == '\\' ? '/' : in[i];
        if (pos + 1 >= out_size) {
            return -1;
        }
        out[pos++] = c;
    }
    out[pos] = '\0';
    if (pos >= 2 && out[1] == ':' && isalpha((unsigned char)out[0])) {
        out[0] = (char)toupper((unsigned char)out[0]);
    }
    return 0;
}

int cv_canonical_path(const char *path, char *out, size_t out_size, char *err,
                      size_t err_size)
{
    HANDLE h;
    char full[CV_MAX_PATH * 2];
    DWORD n;
    DWORD needed;

    if (path == NULL || out == NULL || out_size == 0) {
        set_err(err, err_size, "invalid path");
        return -1;
    }
    h = CreateFileA(path, 0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        needed = GetFinalPathNameByHandleA(h, full, (DWORD)sizeof(full),
                                           FILE_NAME_NORMALIZED);
        CloseHandle(h);
        if (needed == 0 || needed >= sizeof(full)) {
            set_err(err, err_size, "cannot resolve path: %s", path);
            return -1;
        }
        if (win_normalize_forward(full, out, out_size) != 0) {
            set_err(err, err_size, "path is too long");
            return -1;
        }
        return 0;
    }
    n = GetFullPathNameA(path, (DWORD)sizeof(full), full, NULL);
    if (n == 0 || n >= sizeof(full)) {
        set_err(err, err_size, "cannot resolve path: %s", path);
        return -1;
    }
    if (win_normalize_forward(full, out, out_size) != 0) {
        set_err(err, err_size, "path is too long");
        return -1;
    }
    return 0;
}
#else
int cv_canonical_path(const char *path, char *out, size_t out_size, char *err,
                      size_t err_size)
{
    char *resolved;

    if (path == NULL || out == NULL || out_size == 0) {
        set_err(err, err_size, "invalid path");
        return -1;
    }
    resolved = realpath(path, NULL);
    if (resolved == NULL) {
        set_err(err, err_size, "cannot resolve path: %s", path);
        return -1;
    }
    if (strlen(resolved) >= out_size) {
        free(resolved);
        set_err(err, err_size, "path is too long");
        return -1;
    }
    strcpy(out, resolved);
    free(resolved);
    return 0;
}
#endif
