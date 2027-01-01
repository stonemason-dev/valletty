#include "vault.h"

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "crypto.h"
#include "platform.h"
#include "pathkey.h"

#define CV_MAX_FILE (1024u * 1024u + 128u)
#define CV_MAX_PLAIN CV_VAULT_MAX_PLAIN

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

int cv_vault_default_path(char *out, size_t out_size, char *err,
                          size_t err_size)
{
    const char *env = getenv("VALLETTY_VAULT");
#ifdef _WIN32
    const char *home = getenv("USERPROFILE");
#else
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
#endif
    int n;

    if (out == NULL || out_size == 0) {
        set_err(err, err_size, "invalid vault path buffer");
        return -1;
    }
    if (env != NULL && env[0] != '\0') {
        n = snprintf(out, out_size, "%s", env);
#ifndef _WIN32
    } else if (xdg != NULL && xdg[0] != '\0') {
        n = snprintf(out, out_size, "%s/valletty/vault", xdg);
#endif
    } else if (home != NULL && home[0] != '\0') {
        n = snprintf(out, out_size,
                     "%s/.config/valletty/vault", home);
    } else {
#ifdef _WIN32
        set_err(err, err_size,
                "USERPROFILE is not set; use --vault or VALLETTY_VAULT");
#else
        set_err(err, err_size,
                "HOME is not set; use --vault or VALLETTY_VAULT");
#endif
        return -1;
    }
    if (n < 0 || (size_t)n >= out_size) {
        set_err(err, err_size, "vault path is too long");
        return -1;
    }
    cv_path_forward_slashes(out);
    return 0;
}

int cv_vault_prepare(const char *path, char *err, size_t err_size)
{
    const char *slash = NULL;
    char *dir;
    int rc;

    if (path == NULL || path[0] == '\0') {
        set_err(err, err_size, "vault path is empty");
        return -1;
    }
    for (const char *p = path; *p; p++) {
        if (*p == '/' || *p == '\\') {
            slash = p;
        }
    }
    if (slash != NULL && slash != path) {
        dir = cv_strndup(path, (size_t)(slash - path));
        if (dir == NULL) {
            set_err(err, err_size, "out of memory");
            return -1;
        }
        rc = cv_mkdir_p(dir, err, err_size);
        free(dir);
        if (rc != 0) {
            return rc;
        }
    }
    return cv_validate_parent_dir(path, err, err_size);
}

int cv_vault_lock(const char *path, int *lock_fd, char *err, size_t err_size)
{
    char *lock_path;
    int fd;
    size_t len;

    if (path == NULL || lock_fd == NULL) {
        set_err(err, err_size, "invalid lock request");
        return -1;
    }
    len = strlen(path) + 6;
    lock_path = malloc(len);
    if (lock_path == NULL) {
        set_err(err, err_size, "out of memory");
        return -1;
    }
    snprintf(lock_path, len, "%s.lock", path);
    fd = cv_open_private_lock(lock_path);
    if (fd < 0) {
        set_err(err, err_size, "cannot open lock file %s: %s", lock_path,
                strerror(errno));
        free(lock_path);
        return -1;
    }
    free(lock_path);
    if (!cv_fd_is_regular(fd)) {
        set_err(err, err_size, "lock path is not a regular file");
        close(fd);
        return -1;
    }
    if (cv_lock_exclusive(fd) != 0) {
        set_err(err, err_size, "cannot lock vault: %s", strerror(errno));
        close(fd);
        return -1;
    }
    *lock_fd = fd;
    return 0;
}

void cv_vault_unlock(int lock_fd)
{
    if (lock_fd >= 0) {
        close(lock_fd);
    }
}

int cv_vault_peek_version(const char *path, unsigned int *version, char *err,
                          size_t err_size)
{
    int fd = -1;
    long long file_size = 0;
    int is_private = 0;
    unsigned char hdr[12];
    size_t got = 0;
    uint32_t ver;

    if (path == NULL || version == NULL) {
        set_err(err, err_size, "invalid vault request");
        return -1;
    }
    *version = 0;
    if (cv_validate_parent_dir(path, err, err_size) != 0) {
        return -1;
    }
    fd = cv_open_read_safe(path);
    if (fd < 0) {
        if (errno == ENOENT) {
            set_err(err, err_size,
                    "vault %s does not exist; run init first", path);
        } else {
            set_err(err, err_size, "cannot open vault %s: %s", path,
                    strerror(errno));
        }
        return -1;
    }
    if (!cv_fd_is_regular(fd)) {
        set_err(err, err_size, "vault %s is not a regular file", path);
        close(fd);
        return -1;
    }
    if (cv_fd_mode_private(fd, &is_private) != 0 || !is_private) {
        set_err(err, err_size,
                "vault %s has group or other permissions; run chmod 600 %s",
                path, path);
        close(fd);
        return -1;
    }
    if (cv_fd_size(fd, &file_size) != 0 || file_size <= 0 ||
        (unsigned long long)file_size > CV_MAX_FILE) {
        set_err(err, err_size, "vault %s has an invalid size", path);
        close(fd);
        return -1;
    }
    while (got < sizeof(hdr)) {
        ssize_t n = read(fd, hdr + got, sizeof(hdr) - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            set_err(err, err_size, "cannot read vault %s: %s", path,
                    strerror(errno));
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }
    close(fd);
    if (got < sizeof(hdr)) {
        set_err(err, err_size, "vault %s is not a valid vault file", path);
        return -1;
    }
    ver = ((uint32_t)hdr[8] << 24) | ((uint32_t)hdr[9] << 16) |
          ((uint32_t)hdr[10] << 8) | (uint32_t)hdr[11];
    if (memcmp(hdr, "VALLETTY", 8) == 0 && ver == 5) {
        *version = 5;
    } else {
        set_err(err, err_size, "vault %s is not a valid vault file", path);
        return -1;
    }
    return 0;
}

static int append_bytes(char *buf, size_t *len, size_t cap,
                        const char *data, size_t data_len)
{
    if (data_len > cap || *len > cap - data_len) {
        return -1;
    }
    if (data_len > 0) {
        memcpy(buf + *len, data, data_len);
    }
    *len += data_len;
    return 0;
}

static int append_str(char *buf, size_t *len, size_t cap, const char *text)
{
    return append_bytes(buf, len, cap, text, strlen(text));
}

static int append_line(char *buf, size_t *len, size_t cap, const char *key,
                       const char *value)
{
    return append_str(buf, len, cap, key) ||
           append_str(buf, len, cap, "=") ||
           append_str(buf, len, cap, value) ||
           append_str(buf, len, cap, "\n");
}

static int path_is_safe(const cv_entry *entry)
{
    char normalized[CV_MAX_PATH];
    int rc;

    if (strcmp(entry->protocol, "file") == 0) {
        return cv_file_path_key_valid(entry->path);
    }
    rc = cv_normalize_path(entry->path, normalized, sizeof(normalized));
    cv_cleanse(normalized, sizeof(normalized));
    return rc == 0;
}

static int append_entry(char *buf, size_t *len, size_t cap,
                        const cv_entry *entry)
{
    if (!cv_field_clean(entry->protocol) ||
        !cv_field_clean(entry->host) || !cv_field_clean(entry->path) ||
        !cv_field_clean(entry->username) || !cv_field_clean(entry->password) ||
        !path_is_safe(entry)) {
        return -1;
    }
    if (strcmp(entry->protocol, "file") == 0 &&
        (entry->host[0] != '\0' || entry->username[0] != '\0')) {
        return -1;
    }
    if (strlen(entry->protocol) >= CV_MAX_PROTOCOL ||
        strlen(entry->host) >= CV_MAX_HOST ||
        strlen(entry->path) >= CV_MAX_PATH ||
        strlen(entry->username) >= CV_MAX_USERNAME ||
        strlen(entry->password) >= CV_MAX_PASSWORD) {
        return -1;
    }
    if (append_str(buf, len, cap, "entry\n") ||
        append_line(buf, len, cap, "protocol", entry->protocol) ||
        append_line(buf, len, cap, "host", entry->host) ||
        append_line(buf, len, cap, "path", entry->path) ||
        append_line(buf, len, cap, "username", entry->username) ||
        append_line(buf, len, cap, "password", entry->password)) {
        return -1;
    }
    return 0;
}

static int serialize_vault(const cv_vault *vault, char *buf, size_t cap,
                           size_t *out_len)
{
    size_t len = 0;

    if (append_str(buf, &len, cap, "vault 1\n") != 0) {
        return -1;
    }
    for (size_t i = 0; i < vault->count; i++) {
        if (append_entry(buf, &len, cap, &vault->entries[i]) != 0) {
            return -1;
        }
    }
    *out_len = len;
    return 0;
}

int cv_vault_serialize_plaintext(const cv_vault *vault, char *buf, size_t cap,
                                 size_t *out_len)
{
    if (vault == NULL || buf == NULL || out_len == NULL) {
        return -1;
    }
    return serialize_vault(vault, buf, cap, out_len);
}

static int copy_line_value(const char *line, const char *prefix, char *dst,
                           size_t dst_size)
{
    size_t prefix_len = strlen(prefix);
    size_t value_len;

    if (strncmp(line, prefix, prefix_len) != 0) {
        return -1;
    }
    value_len = strlen(line + prefix_len);
    if (value_len == 0 || value_len >= dst_size) {
        return -1;
    }
    memcpy(dst, line + prefix_len, value_len + 1);
    return 0;
}

static int next_line(char **p, char *end, char **line_out)
{
    char *nl;

    if (*p >= end) {
        return 0;
    }
    nl = memchr(*p, '\n', (size_t)(end - *p));
    if (nl == NULL) {
        return -1;
    }
    *nl = '\0';
    *line_out = *p;
    *p = nl + 1;
    return 1;
}

static int parse_fail(cv_vault *vault, char *err, size_t err_size,
                      const char *message)
{
    if (vault != NULL) {
        if (vault->entries != NULL) {
            cv_cleanse(vault->entries,
                       sizeof(cv_entry) * (size_t)CV_VAULT_MAX_ENTRIES);
        }
        vault->count = 0;
    }
    set_err(err, err_size, "%s", message);
    return -1;
}

static int parse_vault(char *text, size_t text_len, cv_vault *vault,
                       char *err, size_t err_size)
{
    char *p = text;
    char *end = text + text_len;
    char *line = NULL;
    int got;

    if (vault->entries == NULL) {
        void *entries = NULL;
        if (vault->arena.limit == 0) {
            cv_secret_arena_init(&vault->arena);
        }
        if (cv_secret_arena_alloc_fallback(
                &vault->arena,
                sizeof(cv_entry) * (size_t)CV_VAULT_MAX_ENTRIES, &entries,
                err, err_size) != 0) {
            return -1;
        }
        vault->entries = (cv_entry *)entries;
    }
    vault->count = 0;
    if (text_len == 0 || memchr(text, '\0', text_len) != NULL ||
        text[text_len - 1] != '\n') {
        return parse_fail(vault, err, err_size,
                          "vault plaintext is malformed");
    }
    got = next_line(&p, end, &line);
    if (got != 1 || strcmp(line, "vault 1") != 0) {
        return parse_fail(vault, err, err_size,
                          "unsupported vault version");
    }

    while (p < end) {
        cv_entry *entry;

        got = next_line(&p, end, &line);
        if (got != 1 || strcmp(line, "entry") != 0) {
            goto malformed;
        }
        if (vault->count >= CV_VAULT_MAX_ENTRIES) {
            return parse_fail(vault, err, err_size,
                              "vault has too many entries");
        }
        entry = &vault->entries[vault->count];

        if (next_line(&p, end, &line) != 1 ||
            copy_line_value(line, "protocol=", entry->protocol,
                            sizeof(entry->protocol)) != 0) {
            goto malformed;
        }
        if (next_line(&p, end, &line) != 1) {
            goto malformed;
        }
        if (strcmp(entry->protocol, "file") == 0) {
            const char *host;
            if (strncmp(line, "host=", 5) != 0) {
                goto malformed;
            }
            host = line + 5;
            if (host[0] == '\0' || strcmp(host, "localhost") == 0) {
                entry->host[0] = '\0';
            } else {
                goto malformed;
            }
        } else if (copy_line_value(line, "host=", entry->host,
                                   sizeof(entry->host)) != 0) {
            goto malformed;
        }
        if (next_line(&p, end, &line) != 1 ||
            strncmp(line, "path=", 5) != 0 ||
            strlen(line + 5) >= sizeof(entry->path)) {
            goto malformed;
        }
        if (strcmp(entry->protocol, "file") == 0) {
            if (!cv_file_path_key_valid(line + 5)) {
                return parse_fail(vault, err, err_size,
                                  "vault entry has an unsafe credential path");
            }
            memcpy(entry->path, line + 5, strlen(line + 5) + 1);
        } else if (cv_normalize_path(line + 5, entry->path,
                                     sizeof(entry->path)) != 0) {
            return parse_fail(vault, err, err_size,
                              "vault entry has an unsafe credential path");
        }
        if (next_line(&p, end, &line) != 1) {
            goto malformed;
        }
        if (strcmp(entry->protocol, "file") == 0) {
            const char *username;
            if (strncmp(line, "username=", 9) != 0) {
                goto malformed;
            }
            username = line + 9;
            if (username[0] == '\0' || strcmp(username, "env") == 0) {
                entry->username[0] = '\0';
            } else {
                goto malformed;
            }
        } else if (copy_line_value(line, "username=", entry->username,
                                   sizeof(entry->username)) != 0) {
            goto malformed;
        }
        if (next_line(&p, end, &line) != 1 ||
            copy_line_value(line, "password=", entry->password,
                            sizeof(entry->password)) != 0) {
            goto malformed;
        }
        if (!cv_field_clean(entry->protocol) ||
            !cv_field_clean(entry->host) || !cv_field_clean(entry->path) ||
            !cv_field_clean(entry->username) ||
            !cv_field_clean(entry->password) ||
            cv_vault_find(vault, entry) >= 0) {
            return parse_fail(vault, err, err_size,
                              "vault plaintext is malformed");
        }
        vault->count++;
    }
    return 0;

malformed:
    return parse_fail(vault, err, err_size, "vault plaintext is malformed");
}

int cv_vault_parse_plaintext(char *text, size_t text_len, cv_vault *vault,
                             char *err, size_t err_size)
{
    if (text == NULL || vault == NULL) {
        return -1;
    }
    return parse_vault(text, text_len, vault, err, err_size);
}

static int vault_load_impl(const char *path, const char *passphrase,
                           size_t passphrase_len,
                           const unsigned char *key,
                           const unsigned char *expected_salt,
                           cv_vault *vault, int *wrong_passphrase, char *err,
                           size_t err_size)
{
    int fd = -1;
    long long file_size = 0;
    int is_private = 0;
    unsigned char *raw = NULL;
    unsigned char *plain = NULL;
    size_t plain_len = 0;
    size_t got = 0;
    cv_crypto_info info;
    char crypt_err[256] = {0};
    int rc;

    if (wrong_passphrase != NULL) {
        *wrong_passphrase = 0;
    }
    memset(&info, 0, sizeof(info));
    if (path == NULL || vault == NULL) {
        set_err(err, err_size, "invalid vault load");
        return -1;
    }
    if (cv_validate_parent_dir(path, err, err_size) != 0) {
        return -1;
    }
    if (vault->arena.limit != 0 || vault->arena.live != 0) {
        cv_vault_clear(vault);
    }
    memset(vault, 0, sizeof(*vault));
    cv_secret_arena_init(&vault->arena);
    fd = cv_open_read_safe(path);
    if (fd < 0) {
        if (errno == ENOENT) {
            set_err(err, err_size,
                    "vault %s does not exist; run init first", path);
        } else {
            set_err(err, err_size, "cannot open vault %s: %s", path,
                    strerror(errno));
        }
        goto fail;
    }
    if (!cv_fd_is_regular(fd)) {
        set_err(err, err_size, "vault %s is not a regular file", path);
        goto fail;
    }
    if (cv_fd_mode_private(fd, &is_private) != 0 || !is_private) {
        set_err(err, err_size,
                "vault %s has group or other permissions; run chmod 600 %s",
                path, path);
        goto fail;
    }
    if (cv_fd_size(fd, &file_size) != 0 || file_size <= 0 ||
        (unsigned long long)file_size > CV_MAX_FILE) {
        set_err(err, err_size, "vault %s has an invalid size", path);
        goto fail;
    }
    if (cv_secret_arena_alloc_ordinary(&vault->arena, (size_t)file_size,
                                       (void **)&raw, err, err_size) != 0) {
        goto fail;
    }
    while (got < (size_t)file_size) {
        ssize_t n = read(fd, raw + got, (size_t)file_size - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            set_err(err, err_size, "cannot read vault %s: %s", path,
                    strerror(errno));
            goto fail;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }
    close(fd);
    fd = -1;
    if (got != (size_t)file_size) {
        set_err(err, err_size, "vault %s changed while reading", path);
        goto fail;
    }
    if (key != NULL) {
        rc = cv_decrypt_v5_key(&vault->arena, key, expected_salt, raw, got,
                               &info, &plain, &plain_len, crypt_err,
                               sizeof(crypt_err));
    } else {
        rc = cv_decrypt(&vault->arena, passphrase, passphrase_len, raw, got,
                        &info, &plain, &plain_len, crypt_err,
                        sizeof(crypt_err));
    }
    cv_secret_arena_free(&vault->arena, raw);
    raw = NULL;
    if (rc != CV_CRYPTO_OK) {
        memset(&info, 0, sizeof(info));
        cv_vault_clear(vault);
        if (rc == CV_CRYPTO_FORMAT) {
            set_err(err, err_size, "vault %s is not a valid vault file", path);
        } else if (rc == CV_CRYPTO_AUTH) {
            if (wrong_passphrase != NULL) {
                *wrong_passphrase = 1;
            }
            set_err(err, err_size,
                    "wrong passphrase or corrupt vault %s", path);
        } else if (crypt_err[0] != '\0') {
            set_err(err, err_size, "%s", crypt_err);
        } else {
            set_err(err, err_size, "cannot decrypt vault %s", path);
        }
        return -1;
    }
    vault->format_version = info.version;
    vault->scrypt_log_n = info.log_n;
    vault->scrypt_r = info.r;
    vault->scrypt_p = info.p;
    vault->salt = info.salt;
    vault->key = info.key;
    vault->auth_key = info.auth_key;
    memset(&info, 0, sizeof(info));
    rc = parse_vault((char *)plain, plain_len, vault, err, err_size);
    cv_secret_arena_free(&vault->arena, plain);
    plain = NULL;
    if (rc != 0) {
        cv_vault_clear(vault);
        return -1;
    }
    return 0;

fail:
    if (fd >= 0) {
        close(fd);
    }
    cv_vault_clear(vault);
    return -1;
}

int cv_vault_load(const char *path, const char *passphrase,
                  size_t passphrase_len, cv_vault *vault, char *err,
                  size_t err_size)
{
    return vault_load_impl(path, passphrase, passphrase_len, NULL, NULL, vault,
                           NULL, err, err_size);
}

int cv_vault_load_status(const char *path, const char *passphrase,
                         size_t passphrase_len, cv_vault *vault,
                         int *wrong_passphrase, char *err, size_t err_size)
{
    return vault_load_impl(path, passphrase, passphrase_len, NULL, NULL, vault,
                           wrong_passphrase, err, err_size);
}

int cv_vault_load_key(const char *path,
                      const unsigned char key[CV_VAULT_KEY_LEN],
                      const unsigned char salt[CV_VAULT_SALT_LEN],
                      cv_vault *vault, char *err, size_t err_size)
{
    if (key == NULL || salt == NULL) {
        set_err(err, err_size, "vault key material is unavailable");
        return -1;
    }
    return vault_load_impl(path, NULL, 0, key, salt, vault, NULL, err,
                           err_size);
}

static int derive_v5_material(cv_secret_arena *arena,
                              const char *passphrase,
                              size_t passphrase_len,
                              unsigned int log_n, unsigned int r,
                              unsigned int p,
                              unsigned char **salt_out,
                              unsigned char **enc_out,
                              unsigned char **auth_out, char *err,
                              size_t err_size)
{
    unsigned char *salt = NULL;
    unsigned char *enc = NULL;
    unsigned char *auth = NULL;
    char crypt_err[256] = {0};

    *salt_out = NULL;
    *enc_out = NULL;
    *auth_out = NULL;
    if (cv_secret_arena_alloc(arena, CV_CRYPTO_SALT_LEN, (void **)&salt, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_CRYPTO_KEY_LEN, (void **)&enc, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_CRYPTO_AUTH_KEY_LEN, (void **)&auth,
                              err, err_size) != 0) {
        if (salt != NULL) {
            cv_secret_arena_free(arena, salt);
        }
        if (enc != NULL) {
            cv_secret_arena_free(arena, enc);
        }
        if (auth != NULL) {
            cv_secret_arena_free(arena, auth);
        }
        return -1;
    }
    if (cv_generate_salt(salt) != CV_CRYPTO_OK) {
        set_err(err, err_size, "cannot encrypt vault");
        cv_secret_arena_free(arena, salt);
        cv_secret_arena_free(arena, enc);
        cv_secret_arena_free(arena, auth);
        return -1;
    }
    if (cv_derive_v5_keys(arena, passphrase, passphrase_len, salt, log_n, r,
                          p, enc, auth, crypt_err,
                          sizeof(crypt_err)) != CV_CRYPTO_OK) {
        if (crypt_err[0] != '\0') {
            set_err(err, err_size, "%s", crypt_err);
        } else {
            set_err(err, err_size, "cannot encrypt vault");
        }
        cv_secret_arena_free(arena, salt);
        cv_secret_arena_free(arena, enc);
        cv_secret_arena_free(arena, auth);
        return -1;
    }
    *salt_out = salt;
    *enc_out = enc;
    *auth_out = auth;
    return 0;
}

int cv_vault_save(const char *path, const char *passphrase,
                  size_t passphrase_len, cv_vault *vault, char *err,
                  size_t err_size)
{
    cv_secret_arena work;
    char *text = NULL;
    size_t text_len = 0;
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    unsigned char *new_salt = NULL;
    unsigned char *new_enc = NULL;
    unsigned char *new_auth = NULL;
    char *tmp_path = NULL;
    int fd = -1;
    int rc = -1;
    size_t off = 0;
    char crypt_err[256] = {0};

    cv_secret_arena_init(&work);
    if (path == NULL || vault == NULL || passphrase == NULL) {
        set_err(err, err_size, "invalid vault save");
        goto done;
    }
    if (cv_secret_arena_alloc_fallback(&work, CV_MAX_PLAIN, (void **)&text,
                                       err, err_size) != 0) {
        goto done;
    }
    if (serialize_vault(vault, text, CV_MAX_PLAIN, &text_len) != 0) {
        set_err(err, err_size, "vault is too large or has invalid fields");
        goto done;
    }
    {
        unsigned int log_n = 18;
        unsigned int r = 8;
        unsigned int p = 1;

        if (vault->scrypt_log_n >= 1 && vault->scrypt_log_n <= 63 &&
            vault->scrypt_r != 0 && vault->scrypt_p != 0) {
            log_n = vault->scrypt_log_n;
            r = vault->scrypt_r;
            p = vault->scrypt_p;
        }
        if (derive_v5_material(&vault->arena, passphrase, passphrase_len,
                               log_n, r, p, &new_salt, &new_enc, &new_auth,
                               err, err_size) != 0) {
            goto done;
        }
        if (cv_encrypt_v5(&work, new_enc, new_auth, new_salt, log_n, r, p,
                          (const unsigned char *)text, text_len, &blob,
                          &blob_len, crypt_err, sizeof(crypt_err)) !=
            CV_CRYPTO_OK) {
        if (crypt_err[0] != '\0') {
            set_err(err, err_size, "%s", crypt_err);
        } else {
            set_err(err, err_size, "cannot encrypt vault");
        }
            goto done;
        }
    }
    cv_secret_arena_free(&work, text);
    text = NULL;

    fd = cv_open_temp(path, &tmp_path);
    if (fd < 0) {
        set_err(err, err_size, "cannot create temporary vault file: %s",
                strerror(errno));
        goto done;
    }
    while (off < blob_len) {
        ssize_t n = write(fd, blob + off, blob_len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            set_err(err, err_size, "cannot write vault: %s", strerror(errno));
            goto done;
        }
        if (n == 0) {
            errno = EIO;
            set_err(err, err_size, "cannot write vault: %s", strerror(errno));
            goto done;
        }
        off += (size_t)n;
    }
    if (cv_fsync(fd) != 0) {
        set_err(err, err_size, "cannot sync vault: %s", strerror(errno));
        goto done;
    }
    if (close(fd) != 0) {
        fd = -1;
        set_err(err, err_size, "cannot close vault: %s", strerror(errno));
        goto done;
    }
    fd = -1;
    if (cv_rename_replace(tmp_path, path) != 0) {
        set_err(err, err_size, "cannot replace vault %s: %s", path,
                strerror(errno));
        goto done;
    }
    if (cv_fsync_parent(path) != 0) {
        set_err(err, err_size, "cannot sync vault directory: %s",
                strerror(errno));
        goto done;
    }
    rc = 0;

done:
    if (fd >= 0) {
        close(fd);
    }
    if (rc != 0 && tmp_path != NULL) {
        cv_remove_file(tmp_path);
    }
    free(tmp_path);
    if (rc == 0) {
        if (vault->salt != NULL) {
            (void)cv_secret_arena_free(&vault->arena, vault->salt);
        }
        if (vault->key != NULL) {
            (void)cv_secret_arena_free(&vault->arena, vault->key);
        }
        if (vault->auth_key != NULL) {
            (void)cv_secret_arena_free(&vault->arena, vault->auth_key);
        }
        vault->salt = new_salt;
        vault->key = new_enc;
        vault->auth_key = new_auth;
        vault->format_version = 5;
        if (vault->scrypt_log_n == 0 || vault->scrypt_r == 0 ||
            vault->scrypt_p == 0) {
            vault->scrypt_log_n = 18;
            vault->scrypt_r = 8;
            vault->scrypt_p = 1;
        }
    } else {
        if (new_salt != NULL) {
            cv_secret_arena_free(&vault->arena, new_salt);
        }
        if (new_enc != NULL) {
            cv_secret_arena_free(&vault->arena, new_enc);
        }
        if (new_auth != NULL) {
            cv_secret_arena_free(&vault->arena, new_auth);
        }
    }
    cv_secret_arena_release(&work);
    return rc;
}

int cv_vault_unlock_key(const char *path, const char *passphrase,
                        size_t passphrase_len,
                        unsigned char key_out[CV_VAULT_KEY_LEN],
                        unsigned char salt_out[CV_VAULT_SALT_LEN],
                        int *migrated_out, char *err, size_t err_size)
{
    cv_vault *vault = NULL;
    int lock_fd = -1;
    int rc = -1;

    if (migrated_out != NULL) {
        *migrated_out = 0;
    }
    if (key_out == NULL || salt_out == NULL) {
        set_err(err, err_size, "vault key buffer is unavailable");
        return -1;
    }
    memset(key_out, 0, CV_VAULT_KEY_LEN);
    memset(salt_out, 0, CV_VAULT_SALT_LEN);
    if (path == NULL) {
        set_err(err, err_size, "invalid vault path");
        return -1;
    }
    {
        int exists = cv_path_exists(path);
        if (exists == 0) {
            set_err(err, err_size,
                    "vault %s does not exist; run init first", path);
            return -1;
        }
        if (exists < 0) {
            set_err(err, err_size, "cannot inspect %s: %s", path,
                    strerror(errno));
            return -1;
        }
    }
    vault = calloc(1, sizeof(*vault));
    if (vault == NULL) {
        set_err(err, err_size, "out of memory");
        return -1;
    }
    if (cv_vault_lock(path, &lock_fd, err, err_size) != 0) {
        goto done;
    }
    if (cv_vault_load(path, passphrase, passphrase_len, vault, err,
                      err_size) != 0) {
        goto done;
    }
    if (vault->format_version == 5 && vault->key != NULL &&
        vault->salt != NULL) {
        memcpy(key_out, vault->key, CV_CRYPTO_KEY_LEN);
        memcpy(salt_out, vault->salt, CV_CRYPTO_SALT_LEN);
    } else {
        set_err(err, err_size, "vault %s is not a valid vault file", path);
        goto done;
    }
    rc = 0;

done:
    if (lock_fd >= 0) {
        cv_vault_unlock(lock_fd);
    }
    cv_vault_clear(vault);
    free(vault);
    if (rc != 0) {
        cv_cleanse(key_out, CV_VAULT_KEY_LEN);
        cv_cleanse(salt_out, CV_VAULT_SALT_LEN);
    }
    return rc;
}

int cv_vault_inspect_passphrase(const char *path, const char *passphrase,
                                size_t passphrase_len,
                                unsigned char key_out[CV_VAULT_KEY_LEN],
                                unsigned char salt_out[CV_VAULT_SALT_LEN],
                                int *is_legacy, char *err, size_t err_size)
{
    cv_vault *vault = NULL;
    int rc = -1;

    if (key_out == NULL || salt_out == NULL || is_legacy == NULL) {
        set_err(err, err_size, "invalid vault inspect request");
        return -1;
    }
    memset(key_out, 0, CV_VAULT_KEY_LEN);
    memset(salt_out, 0, CV_VAULT_SALT_LEN);
    *is_legacy = 0;
    if (path == NULL) {
        set_err(err, err_size, "invalid vault path");
        return -1;
    }
    {
        int exists = cv_path_exists(path);
        if (exists == 0) {
            set_err(err, err_size,
                    "vault %s does not exist; run init first", path);
            return -1;
        }
        if (exists < 0) {
            set_err(err, err_size, "cannot inspect %s: %s", path,
                    strerror(errno));
            return -1;
        }
    }
    vault = calloc(1, sizeof(*vault));
    if (vault == NULL) {
        set_err(err, err_size, "out of memory");
        return -1;
    }
    if (cv_vault_load(path, passphrase, passphrase_len, vault, err,
                      err_size) != 0) {
        goto done;
    }
    if (vault->format_version == 5 && vault->key != NULL &&
        vault->salt != NULL && vault->auth_key != NULL) {
        memcpy(key_out, vault->key, CV_VAULT_KEY_LEN);
        memcpy(salt_out, vault->salt, CV_VAULT_SALT_LEN);
    } else {
        set_err(err, err_size, "vault %s is not a valid vault file", path);
        goto done;
    }
    rc = 0;

done:
    cv_vault_clear(vault);
    free(vault);
    if (rc != 0) {
        cv_cleanse(key_out, CV_VAULT_KEY_LEN);
        cv_cleanse(salt_out, CV_VAULT_SALT_LEN);
    }
    return rc;
}

int cv_vault_select_match(const cv_vault *vault, const cv_entry *request,
                          long *index_out)
{
    long best = -1;
    size_t best_len = 0;
    int ties = 0;

    if (vault == NULL || request == NULL || index_out == NULL) {
        return -1;
    }
    for (size_t i = 0; i < vault->count; i++) {
        const cv_entry *entry = &vault->entries[i];
        size_t len;

        if (!cv_entry_matches(entry, request)) {
            continue;
        }
        len = strlen(entry->path);
        if (best < 0 || len > best_len) {
            best = (long)i;
            best_len = len;
            ties = 1;
        } else if (len == best_len) {
            ties++;
        }
    }
    if (best < 0) {
        return 1;
    }
    if (ties > 1) {
        return -1;
    }
    *index_out = best;
    return 0;
}

long cv_vault_find(const cv_vault *vault, const cv_entry *key)
{
    if (vault == NULL || key == NULL || vault->entries == NULL) {
        return -1;
    }
    for (size_t i = 0; i < vault->count; i++) {
        if (cv_same_key(&vault->entries[i], key)) {
            return (long)i;
        }
    }
    return -1;
}

int cv_vault_put(cv_vault *vault, const cv_entry *entry)
{
    long index;

    if (vault == NULL || entry == NULL || vault->entries == NULL) {
        return -1;
    }
    index = cv_vault_find(vault, entry);
    if (index >= 0) {
        memcpy(&vault->entries[index], entry, sizeof(*entry));
        return 0;
    }
    if (vault->count >= CV_VAULT_MAX_ENTRIES) {
        return -1;
    }
    memcpy(&vault->entries[vault->count], entry, sizeof(*entry));
    vault->count++;
    return 0;
}

void cv_vault_remove_at(cv_vault *vault, size_t index)
{
    if (vault == NULL || vault->entries == NULL || index >= vault->count) {
        return;
    }
    cv_entry_clean(&vault->entries[index]);
    if (index + 1 < vault->count) {
        memmove(&vault->entries[index], &vault->entries[index + 1],
                (vault->count - index - 1) * sizeof(vault->entries[0]));
    }
    memset(&vault->entries[vault->count - 1], 0,
           sizeof(vault->entries[0]));
    vault->count--;
}

void cv_vault_clear(cv_vault *vault)
{
    if (vault != NULL) {
        cv_secret_arena_release(&vault->arena);
        memset(vault, 0, sizeof(*vault));
    }
}
