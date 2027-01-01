#include "credential.h"
#include "platform.h"
#include "crypto.h"
#include "pathkey.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CV_GIT_LINE_MAX 8192


static int copy_lower_span(const char *in, size_t len, char *out,
                           size_t out_size, int allow_host_chars)
{
    if (in == NULL || out == NULL || out_size == 0 || len == 0 ||
        len >= out_size) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c <= 0x20 || c == 0x7f) {
            return -1;
        }
        if (allow_host_chars) {
            if (c == '/' || c == '\\' || c == '@') {
                return -1;
            }
        } else {
            if (!(isalnum(c) || c == '+' || c == '-' || c == '.')) {
                return -1;
            }
        }
        out[i] = (char)tolower(c);
    }
    out[len] = '\0';
    return 0;
}

int cv_normalize_protocol_span(const char *in, size_t in_len, char *out,
                               size_t out_size)
{
    return copy_lower_span(in, in_len, out, out_size, 0);
}

int cv_normalize_host_span(const char *in, size_t in_len, char *out,
                           size_t out_size)
{
    return copy_lower_span(in, in_len, out, out_size, 1);
}

int cv_normalize_protocol(const char *in, char *out, size_t out_size)
{
    if (in == NULL) {
        return -1;
    }
    return copy_lower_span(in, strlen(in), out, out_size, 0);
}

int cv_normalize_host(const char *in, char *out, size_t out_size)
{
    if (in == NULL) {
        return -1;
    }
    return copy_lower_span(in, strlen(in), out, out_size, 1);
}

static int has_encoded_dot_or_separator(const char *path, size_t len)
{
    for (size_t i = 0; i + 2 < len; i++) {
        unsigned char a;
        unsigned char b;

        if (path[i] != '%') {
            continue;
        }
        a = (unsigned char)path[i + 1];
        b = (unsigned char)tolower((unsigned char)path[i + 2]);
        if (a == '2' && (b == 'e' || b == 'f')) {
            return 1;
        }
        if (a == '5' && b == 'c') {
            return 1;
        }
    }
    return 0;
}

static int has_dot_segment(const char *path, size_t len)
{
    size_t seg_start = 0;

    for (size_t i = 0; i <= len; i++) {
        if (i == len || path[i] == '/') {
            size_t seg_len = i - seg_start;

            if (seg_len == 1 && path[seg_start] == '.') {
                return 1;
            }
            if (seg_len == 2 && path[seg_start] == '.' &&
                path[seg_start + 1] == '.') {
                return 1;
            }
            seg_start = i + 1;
        }
    }
    return 0;
}

int cv_normalize_path_span(const char *in, size_t in_len, char *out,
                           size_t out_size)
{
    size_t len;
    size_t start = 0;

    if (in == NULL || out == NULL || out_size == 0) {
        return -1;
    }
    len = in_len;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c <= 0x20 || c == 0x7f || c == '\\') {
            return -1;
        }
    }
    if (has_encoded_dot_or_separator(in, len)) {
        return -1;
    }
    while (start < len && in[start] == '/') {
        start++;
    }
    len -= start;
    while (len > 0 && in[start + len - 1] == '/') {
        len--;
    }
    if (has_dot_segment(in + start, len)) {
        return -1;
    }
    if (len >= out_size) {
        return -1;
    }
    memmove(out, in + start, len);
    out[len] = '\0';
    return 0;
}

int cv_normalize_path(const char *in, char *out, size_t out_size)
{
    if (in == NULL) {
        return -1;
    }
    return cv_normalize_path_span(in, strlen(in), out, out_size);
}

int cv_field_clean(const char *value)
{
    if (value == NULL) {
        return 0;
    }
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (*p == '\n' || *p == '\r' || *p == '\0') {
            return 0;
        }
    }
    return 1;
}

static void set_url_error(char *err, size_t err_size, const char *detail)
{
    if (err != NULL && err_size > 0) {
        snprintf(err, err_size, "invalid URL: %s", detail);
    }
}

int cv_parse_url(const char *url, cv_entry *out, char *err, size_t err_size)
{
    const char *sep;
    const char *authority;
    const char *slash;
    const char *end;
    char scheme[CV_MAX_PROTOCOL] = {0};
    char host[CV_MAX_HOST] = {0};
    char path[CV_MAX_PATH] = {0};
    size_t scheme_len;
    size_t host_len;
    size_t path_len = 0;
    int rc = -1;

    if (url == NULL || out == NULL) {
        set_url_error(err, err_size, "invalid input");
        goto done;
    }
    for (const unsigned char *p = (const unsigned char *)url; *p; p++) {
        if (*p <= 0x20 || *p == 0x7f) {
            set_url_error(err, err_size, "whitespace or control character");
            goto done;
        }
        if (*p == '?' || *p == '#') {
            set_url_error(err, err_size, "query or fragment");
            goto done;
        }
    }
    sep = strstr(url, "://");
    if (sep == NULL) {
        set_url_error(err, err_size, "missing scheme");
        goto done;
    }
    scheme_len = (size_t)(sep - url);
    if (scheme_len == 0 || scheme_len >= sizeof(scheme)) {
        set_url_error(err, err_size, "protocol");
        goto done;
    }
    memcpy(scheme, url, scheme_len);
    scheme[scheme_len] = '\0';
    if (cv_normalize_protocol(scheme, out->protocol,
                              sizeof(out->protocol)) != 0) {
        set_url_error(err, err_size, "protocol");
        goto done;
    }

    authority = sep + 3;
    slash = strchr(authority, '/');
    end = slash != NULL ? slash : authority + strlen(authority);
    host_len = (size_t)(end - authority);
    if (host_len == 0 || host_len >= sizeof(host)) {
        set_url_error(err, err_size, "host");
        goto done;
    }
    memcpy(host, authority, host_len);
    host[host_len] = '\0';
    if (cv_normalize_host(host, out->host, sizeof(out->host)) != 0) {
        set_url_error(err, err_size, "host");
        goto done;
    }

    if (slash != NULL) {
        path_len = strlen(slash + 1);
        if (path_len >= sizeof(path)) {
            set_url_error(err, err_size, "path");
            goto done;
        }
        memcpy(path, slash + 1, path_len + 1);
        if (cv_normalize_path(path, out->path, sizeof(out->path)) != 0) {
            set_url_error(err, err_size, "path");
            goto done;
        }
    } else {
        out->path[0] = '\0';
    }
    out->username[0] = '\0';
    out->password[0] = '\0';
    rc = 0;

done:
    cv_cleanse(scheme, sizeof(scheme));
    cv_cleanse(host, sizeof(host));
    cv_cleanse(path, sizeof(path));
    if (rc != 0 && out != NULL) {
        cv_entry_clean(out);
    }
    return rc;
}

static int set_field(char *dst, size_t dst_size, const char *value)
{
    size_t len = strlen(value);

    if (len >= dst_size) {
        return -1;
    }
    memcpy(dst, value, len + 1);
    return 0;
}

typedef int (*cv_git_char_reader)(void *ctx, char *out);

static int git_read_fd_char(void *ctx, char *out)
{
    int fd = *(const int *)ctx;
    for (;;) {
        ssize_t n = read(fd, out, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        return n == 0 ? 0 : 1;
    }
}

static int git_read_common(cv_git_char_reader next, void *ctx,
                           cv_secret_arena *arena, cv_entry *out,
                           cv_helper_state_input *helper, char *err,
                           size_t err_size)
{
    char *line = NULL;
    int got_any = 0;
    int got_protocol = 0;
    int got_host = 0;
    int got_path = 0;
    int rc = -1;

    if (arena == NULL || out == NULL || next == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (helper != NULL) {
        memset(helper, 0, sizeof(*helper));
    }
    if (cv_secret_arena_alloc(arena, CV_GIT_LINE_MAX, (void **)&line, err,
                              err_size) != 0) {
        return -1;
    }
    for (;;) {
        size_t raw_len = 0;
        size_t len;
        int eof = 0;
        char *eq;
        char *key;
        char *value;

        cv_cleanse(line, CV_GIT_LINE_MAX);
        for (;;) {
            int r;
            if (raw_len + 1 >= CV_GIT_LINE_MAX) {
                if (err != NULL && err_size > 0) {
                    snprintf(err, err_size,
                             "credential input line is too long");
                }
                goto fail;
            }
            r = next(ctx, &line[raw_len]);
            if (r < 0) {
                if (err != NULL && err_size > 0) {
                    snprintf(err, err_size, "cannot read credential input");
                }
                goto fail;
            }
            if (r == 0) {
                eof = 1;
                break;
            }
            raw_len++;
            if (line[raw_len - 1] == '\n') {
                break;
            }
        }
        line[raw_len] = '\0';
        if (raw_len == 0 && eof) {
            break;
        }
        len = raw_len;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) {
            if (got_any) {
                break;
            }
            if (eof) {
                break;
            }
            continue;
        }
        if (strlen(line) != len) {
            goto fail;
        }
        got_any = 1;
        eq = strchr(line, '=');
        if (eq == NULL) {
            if (eof) {
                break;
            }
            continue;
        }
        *eq = '\0';
        key = line;
        value = eq + 1;
        if (strcmp(key, "protocol") == 0) {
            if (cv_normalize_protocol(value, out->protocol,
                                      sizeof(out->protocol)) != 0) {
                goto fail;
            }
            got_protocol = 1;
        } else if (strcmp(key, "host") == 0) {
            if (value[0] == '\0') {
                out->host[0] = '\0';
            } else if (cv_normalize_host(value, out->host,
                                         sizeof(out->host)) != 0) {
                goto fail;
            }
            got_host = 1;
        } else if (strcmp(key, "path") == 0) {
            if (!cv_field_clean(value) ||
                set_field(out->path, sizeof(out->path), value) != 0) {
                goto fail;
            }
            got_path = 1;
        } else if (strcmp(key, "username") == 0) {
            if (!cv_field_clean(value) ||
                set_field(out->username, sizeof(out->username), value) != 0) {
                goto fail;
            }
        } else if (strcmp(key, "password") == 0) {
            if (!cv_field_clean(value) ||
                set_field(out->password, sizeof(out->password), value) != 0) {
                goto fail;
            }
        } else if (strcmp(key, "capability[]") == 0) {
            if (helper != NULL && strcmp(value, "state") == 0) {
                helper->state_capable = 1;
            }
        } else if (strcmp(key, "state[]") == 0) {
            size_t value_len = strlen(value);

            if (helper != NULL &&
                helper->state_count < CV_HELPER_STATE_MAX_INPUT &&
                value_len < CV_HELPER_STATE_MAX && cv_field_clean(value)) {
                memcpy(helper->states[helper->state_count], value,
                       value_len + 1);
                helper->state_count++;
            }
        }
        /* Unknown keys are ignored so newer git protocol fields do not break. */
        if (eof) {
            break;
        }
    }
    if (!got_any || !got_protocol || !got_host) {
        goto fail;
    }
    if (out->host[0] == '\0' && strcmp(out->protocol, "file") != 0) {
        goto fail;
    }
    if (got_path) {
        if (strcmp(out->protocol, "file") == 0) {
            if (!cv_file_path_key_valid(out->path)) {
                goto fail;
            }
        } else {
            char normalized[CV_MAX_PATH];
            if (cv_normalize_path(out->path, normalized,
                                  sizeof(normalized)) != 0) {
                cv_cleanse(normalized, sizeof(normalized));
                goto fail;
            }
            memcpy(out->path, normalized, strlen(normalized) + 1);
            cv_cleanse(normalized, sizeof(normalized));
        }
    }
    rc = 0;

fail:
    if (line != NULL) {
        cv_secret_arena_free(arena, line);
    }
    if (rc != 0) {
        cv_entry_clean(out);
    }
    return rc;
}

typedef struct {
    const unsigned char *data;
    size_t len;
    size_t pos;
} cv_git_mem_reader;

static int git_read_mem_char(void *ctx, char *out)
{
    cv_git_mem_reader *reader = (cv_git_mem_reader *)ctx;

    if (reader->pos >= reader->len) {
        return 0;
    }
    *out = (char)reader->data[reader->pos++];
    return 1;
}

static int git_read_arena_common(cv_git_char_reader next, void *ctx,
                                 cv_secret_arena *arena, cv_entry **out,
                                 char *err, size_t err_size)
{
    void *mem = NULL;
    cv_entry *entry;
    int rc;

    if (out == NULL) {
        return -1;
    }
    *out = NULL;
    if (arena == NULL) {
        return -1;
    }
    if (cv_secret_arena_alloc(arena, sizeof(cv_entry), &mem, err, err_size) !=
        0) {
        return -1;
    }
    entry = (cv_entry *)mem;
    rc = git_read_common(next, ctx, arena, entry, NULL, err, err_size);
    if (rc != 0) {
        cv_secret_arena_free(arena, entry);
        return rc;
    }
    *out = entry;
    return 0;
}

static int git_read_input_common(cv_git_char_reader next, void *ctx,
                                 cv_secret_arena *arena, cv_git_input **out,
                                 char *err, size_t err_size)
{
    void *mem = NULL;
    cv_git_input *input;
    int rc;

    if (out == NULL) {
        return -1;
    }
    *out = NULL;
    if (arena == NULL) {
        return -1;
    }
    if (cv_secret_arena_alloc(arena, sizeof(cv_git_input), &mem, err,
                              err_size) != 0) {
        return -1;
    }
    input = (cv_git_input *)mem;
    rc = git_read_common(next, ctx, arena, &input->entry, &input->helper, err,
                         err_size);
    if (rc != 0) {
        cv_secret_arena_free(arena, input);
        return rc;
    }
    *out = input;
    return 0;
}

int cv_git_read_fd_arena(int fd, cv_secret_arena *arena, cv_entry **out,
                         char *err, size_t err_size)
{
    int input_fd = fd;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    return git_read_arena_common(git_read_fd_char, &input_fd, arena, out, err,
                                 err_size);
}

int cv_git_read_mem_arena(const unsigned char *data, size_t len,
                          cv_secret_arena *arena, cv_entry **out, char *err,
                          size_t err_size)
{
    cv_git_mem_reader reader;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    if (data == NULL && len > 0) {
        return -1;
    }
    reader.data = data;
    reader.len = len;
    reader.pos = 0;
    return git_read_arena_common(git_read_mem_char, &reader, arena, out, err,
                                 err_size);
}

int cv_git_read_fd_arena_input(int fd, cv_secret_arena *arena,
                               cv_git_input **out, char *err,
                               size_t err_size)
{
    int input_fd = fd;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    return git_read_input_common(git_read_fd_char, &input_fd, arena, out, err,
                                 err_size);
}

int cv_git_read_mem_arena_input(const unsigned char *data, size_t len,
                                cv_secret_arena *arena, cv_git_input **out,
                                char *err, size_t err_size)
{
    cv_git_mem_reader reader;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    if (data == NULL && len > 0) {
        return -1;
    }
    reader.data = data;
    reader.len = len;
    reader.pos = 0;
    return git_read_input_common(git_read_mem_char, &reader, arena, out, err,
                                 err_size);
}

int cv_path_matches(const char *entry_path, const char *request_path)
{
    size_t entry_len;
    size_t request_len;

    if (entry_path == NULL || request_path == NULL) {
        return 0;
    }
    entry_len = strlen(entry_path);
    request_len = strlen(request_path);
    if (entry_len == 0) {
        return 1;
    }
    if (entry_len > request_len) {
        return 0;
    }
    if (memcmp(entry_path, request_path, entry_len) != 0) {
        return 0;
    }
    return entry_len == request_len || request_path[entry_len] == '/';
}

int cv_same_key(const cv_entry *a, const cv_entry *b)
{
    return strcmp(a->protocol, b->protocol) == 0 &&
           strcmp(a->host, b->host) == 0 &&
           strcmp(a->path, b->path) == 0 &&
           strcmp(a->username, b->username) == 0;
}

int cv_entry_matches(const cv_entry *entry, const cv_entry *request)
{
    if (strcmp(entry->protocol, request->protocol) != 0) {
        return 0;
    }
    if (strcmp(entry->host, request->host) != 0) {
        return 0;
    }
    if (strcmp(entry->protocol, "file") == 0) {
        if (strcmp(entry->path, request->path) != 0) {
            return 0;
        }
    } else if (!cv_path_matches(entry->path, request->path)) {
        return 0;
    }
    if (request->username[0] != '\0' &&
        strcmp(entry->username, request->username) != 0) {
        return 0;
    }
    return 1;
}

void cv_entry_clean(cv_entry *entry)
{
    if (entry != NULL) {
        cv_cleanse(entry, sizeof(*entry));
    }
}

int cv_entry_ptr_compare(const void *a, const void *b)
{
    const cv_entry *ea = *(const cv_entry *const *)a;
    const cv_entry *eb = *(const cv_entry *const *)b;
    int rc;

    rc = strcmp(ea->protocol, eb->protocol);
    if (rc != 0) {
        return rc;
    }
    rc = strcmp(ea->host, eb->host);
    if (rc != 0) {
        return rc;
    }
    rc = strcmp(ea->path, eb->path);
    if (rc != 0) {
        return rc;
    }
    return strcmp(ea->username, eb->username);
}

/* Helper state tokens: vlh1.m.<ctx><user><salt><verifier> for a matched get
 * result, and vlh1.n.<ctx><user> for a no-match result. The context digest is
 * keyed with a fixed public label over length-prefixed normalized fields. */
static const unsigned char cv_helper_ctx_key[] =
    "valletty-helper-state-v1 context";

typedef struct {
    int matched;
    unsigned char ctx_digest[CV_HELPER_STATE_DIGEST_LEN];
    char username[CV_MAX_USERNAME];
    unsigned char salt[CV_HELPER_STATE_SALT_LEN];
    unsigned char verifier[CV_HELPER_STATE_VERIFIER_LEN];
} cv_helper_state_parsed;

static void helper_set_err(char *err, size_t err_size, const char *msg)
{
    if (err != NULL && err_size > 0) {
        snprintf(err, err_size, "%s", msg);
    }
}

static void helper_put_u32be(unsigned char *dst, size_t value)
{
    dst[0] = (unsigned char)((value >> 24) & 0xffu);
    dst[1] = (unsigned char)((value >> 16) & 0xffu);
    dst[2] = (unsigned char)((value >> 8) & 0xffu);
    dst[3] = (unsigned char)(value & 0xffu);
}

static int helper_hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a' + 10);
    }
    return -1;
}

static int helper_decode_hex(const char *in, size_t in_len, unsigned char *out,
                             size_t out_len)
{
    if (in == NULL || out == NULL || in_len != out_len * 2) {
        return -1;
    }
    for (size_t i = 0; i < out_len; i++) {
        int hi = helper_hex_digit((unsigned char)in[i * 2]);
        int lo = helper_hex_digit((unsigned char)in[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

static int helper_ct_equal(const unsigned char *a, const unsigned char *b,
                           size_t len)
{
    volatile unsigned char diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int helper_append_bytes(char *buf, size_t cap, size_t *pos,
                               const char *data, size_t len)
{
    if (*pos >= cap || len >= cap - *pos) {
        return -1;
    }
    memcpy(buf + *pos, data, len);
    *pos += len;
    return 0;
}

static int helper_append_hex(char *buf, size_t cap, size_t *pos,
                             const unsigned char *data, size_t len)
{
    static const char digits[] = "0123456789abcdef";

    for (size_t i = 0; i < len; i++) {
        if (*pos + 2 >= cap) {
            return -1;
        }
        buf[(*pos)++] = digits[data[i] >> 4];
        buf[(*pos)++] = digits[data[i] & 0x0fu];
    }
    return 0;
}

static int helper_ctx_digest(cv_secret_arena *arena, const cv_entry *request,
                             unsigned char out[CV_HELPER_STATE_DIGEST_LEN],
                             char *err, size_t err_size)
{
    size_t protocol_len = strlen(request->protocol);
    size_t host_len = strlen(request->host);
    size_t path_len = strlen(request->path);
    size_t total = 4 + protocol_len + 4 + host_len + 4 + path_len;
    unsigned char *msg = NULL;
    size_t pos = 0;
    int rc = -1;

    if (cv_secret_arena_alloc(arena, total, (void **)&msg, err,
                              err_size) != 0) {
        return -1;
    }
    helper_put_u32be(msg + pos, protocol_len);
    pos += 4;
    memcpy(msg + pos, request->protocol, protocol_len);
    pos += protocol_len;
    helper_put_u32be(msg + pos, host_len);
    pos += 4;
    memcpy(msg + pos, request->host, host_len);
    pos += host_len;
    helper_put_u32be(msg + pos, path_len);
    pos += 4;
    memcpy(msg + pos, request->path, path_len);
    if (cv_hmac_sha256(arena, cv_helper_ctx_key,
                       sizeof(cv_helper_ctx_key) - 1, msg, total, out, err,
                       err_size) == 0) {
        rc = 0;
    }
    cv_secret_arena_free(arena, msg);
    return rc;
}

static int helper_state_parse(const char *token, cv_helper_state_parsed *out)
{
    const char *p;
    const char *user_start;
    size_t len;
    size_t user_hex_len;
    size_t decoded_user_len;
    const char *dot;

    if (token == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    len = strlen(token);
    if (len >= CV_HELPER_STATE_MAX || strncmp(token, "vlh1.", 5) != 0) {
        return -1;
    }
    p = token + 5;
    if (*p != 'm' && *p != 'n') {
        return -1;
    }
    out->matched = (*p == 'm');
    p++;
    if (*p != '.') {
        return -1;
    }
    p++;
    if ((size_t)(p - token) + 65 > len ||
        helper_decode_hex(p, 64, out->ctx_digest,
                          CV_HELPER_STATE_DIGEST_LEN) != 0) {
        return -1;
    }
    p += 64;
    if (*p != '.') {
        return -1;
    }
    p++;
    user_start = p;
    dot = strchr(p, '.');
    if (dot == NULL) {
        user_hex_len = len - (size_t)(p - token);
        p = token + len;
    } else {
        user_hex_len = (size_t)(dot - p);
        p = dot;
    }
    if (user_hex_len % 2 != 0 ||
        user_hex_len > (size_t)(CV_MAX_USERNAME - 1) * 2) {
        return -1;
    }
    if (out->matched && user_hex_len == 0) {
        return -1;
    }
    decoded_user_len = user_hex_len / 2;
    if (helper_decode_hex(user_start, user_hex_len,
                          (unsigned char *)out->username,
                          decoded_user_len) != 0) {
        return -1;
    }
    for (size_t i = 0; i < decoded_user_len; i++) {
        unsigned char c = (unsigned char)out->username[i];

        if (c == 0 || c == '\r' || c == '\n') {
            return -1;
        }
    }
    out->username[decoded_user_len] = '\0';
    if (!out->matched) {
        return *p == '\0' ? 0 : -1;
    }
    if (*p != '.') {
        return -1;
    }
    p++;
    if ((size_t)(p - token) + 33 > len ||
        helper_decode_hex(p, 32, out->salt,
                          CV_HELPER_STATE_SALT_LEN) != 0) {
        return -1;
    }
    p += 32;
    if (*p != '.') {
        return -1;
    }
    p++;
    if ((size_t)(p - token) + 64 != len ||
        helper_decode_hex(p, 64, out->verifier,
                          CV_HELPER_STATE_VERIFIER_LEN) != 0) {
        return -1;
    }
    return 0;
}

int cv_helper_state_format(cv_secret_arena *arena, const cv_entry *request,
                           const char *username, int matched,
                           const char *password, char **token_out, char *err,
                           size_t err_size)
{
    void *digest_mem = NULL;
    void *salt_mem = NULL;
    void *verifier_mem = NULL;
    unsigned char *digest = NULL;
    unsigned char *salt = NULL;
    unsigned char *verifier = NULL;
    char *token = NULL;
    size_t pos = 0;
    size_t user_len;
    int rc = -1;

    if (token_out != NULL) {
        *token_out = NULL;
    }
    if (arena == NULL || request == NULL || username == NULL ||
        token_out == NULL) {
        helper_set_err(err, err_size, "invalid helper state request");
        return -1;
    }
    user_len = strlen(username);
    if (user_len >= CV_MAX_USERNAME || !cv_field_clean(username) ||
        (matched && (user_len == 0 || password == NULL ||
                     !cv_field_clean(password)))) {
        helper_set_err(err, err_size, "invalid helper state input");
        return -1;
    }
    if (cv_secret_arena_alloc(arena, CV_HELPER_STATE_DIGEST_LEN, &digest_mem,
                              err, err_size) != 0) {
        goto done;
    }
    digest = (unsigned char *)digest_mem;
    if (helper_ctx_digest(arena, request, digest, err, err_size) != 0) {
        goto done;
    }
    if (matched) {
        if (cv_secret_arena_alloc(arena, CV_HELPER_STATE_SALT_LEN, &salt_mem,
                                  err, err_size) != 0 ||
            cv_secret_arena_alloc(arena, CV_HELPER_STATE_VERIFIER_LEN,
                                  &verifier_mem, err, err_size) != 0) {
            goto done;
        }
        salt = (unsigned char *)salt_mem;
        verifier = (unsigned char *)verifier_mem;
        if (cv_random_bytes(salt, CV_HELPER_STATE_SALT_LEN) != 0) {
            helper_set_err(err, err_size,
                           "cannot generate helper state salt");
            goto done;
        }
        if (cv_hmac_sha256(arena, salt, CV_HELPER_STATE_SALT_LEN,
                           (const unsigned char *)password, strlen(password),
                           verifier, err, err_size) != 0) {
            goto done;
        }
    }
    if (cv_secret_arena_alloc(arena, CV_HELPER_STATE_MAX, (void **)&token,
                              err, err_size) != 0) {
        goto done;
    }
    if (helper_append_bytes(token, CV_HELPER_STATE_MAX, &pos, "vlh1.",
                            5) != 0 ||
        helper_append_bytes(token, CV_HELPER_STATE_MAX, &pos,
                            matched ? "m" : "n", 1) != 0 ||
        helper_append_bytes(token, CV_HELPER_STATE_MAX, &pos, ".", 1) != 0 ||
        helper_append_hex(token, CV_HELPER_STATE_MAX, &pos, digest,
                          CV_HELPER_STATE_DIGEST_LEN) != 0 ||
        helper_append_bytes(token, CV_HELPER_STATE_MAX, &pos, ".", 1) != 0 ||
        helper_append_hex(token, CV_HELPER_STATE_MAX, &pos,
                          (const unsigned char *)username, user_len) != 0) {
        goto done;
    }
    if (matched) {
        if (helper_append_bytes(token, CV_HELPER_STATE_MAX, &pos, ".", 1) !=
                0 ||
            helper_append_hex(token, CV_HELPER_STATE_MAX, &pos, salt,
                              CV_HELPER_STATE_SALT_LEN) != 0 ||
            helper_append_bytes(token, CV_HELPER_STATE_MAX, &pos, ".", 1) !=
                0 ||
            helper_append_hex(token, CV_HELPER_STATE_MAX, &pos, verifier,
                              CV_HELPER_STATE_VERIFIER_LEN) != 0) {
            goto done;
        }
    }
    token[pos] = '\0';
    *token_out = token;
    token = NULL;
    rc = 0;

done:
    if (token != NULL) {
        cv_secret_arena_free(arena, token);
    }
    if (verifier_mem != NULL) {
        cv_secret_arena_free(arena, verifier_mem);
    }
    if (salt_mem != NULL) {
        cv_secret_arena_free(arena, salt_mem);
    }
    if (digest_mem != NULL) {
        cv_secret_arena_free(arena, digest_mem);
    }
    return rc;
}

static int helper_state_check_noop(cv_secret_arena *arena,
                                   const cv_helper_state_input *states,
                                   const cv_entry *request, int want_matched,
                                   char *err, size_t err_size)
{
    void *parsed_mem = NULL;
    void *digest_mem = NULL;
    void *verifier_mem = NULL;
    cv_helper_state_parsed *parsed = NULL;
    unsigned char *digest = NULL;
    unsigned char *verifier = NULL;
    int rc = 0;

    if (arena == NULL || states == NULL || request == NULL) {
        helper_set_err(err, err_size, "invalid helper state check");
        return -1;
    }
    if (!states->state_capable ||
        states->state_count == 0) {
        return 0;
    }
    if (cv_secret_arena_alloc(arena, sizeof(cv_helper_state_parsed), &parsed_mem,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_HELPER_STATE_DIGEST_LEN, &digest_mem,
                              err, err_size) != 0 ||
        (want_matched &&
         cv_secret_arena_alloc(arena, CV_HELPER_STATE_VERIFIER_LEN,
                               &verifier_mem, err, err_size) != 0)) {
        rc = -1;
        goto done;
    }
    parsed = (cv_helper_state_parsed *)parsed_mem;
    digest = (unsigned char *)digest_mem;
    verifier = (unsigned char *)verifier_mem;
    for (size_t i = 0;
         i < states->state_count && i < CV_HELPER_STATE_MAX_INPUT; i++) {
        if (helper_state_parse(states->states[i], parsed) != 0 ||
            parsed->matched != want_matched) {
            continue;
        }
        if (helper_ctx_digest(arena, request, digest, err, err_size) != 0) {
            rc = -1;
            goto done;
        }
        if (want_matched) {
            if (!helper_ct_equal(digest, parsed->ctx_digest,
                                 CV_HELPER_STATE_DIGEST_LEN) ||
                strcmp(parsed->username, request->username) != 0) {
                continue;
            }
            if (cv_hmac_sha256(arena, parsed->salt,
                               CV_HELPER_STATE_SALT_LEN,
                               (const unsigned char *)request->password,
                               strlen(request->password), verifier, err,
                               err_size) != 0) {
                rc = -1;
                goto done;
            }
            if (helper_ct_equal(verifier, parsed->verifier,
                                CV_HELPER_STATE_VERIFIER_LEN)) {
                rc = 1;
                goto done;
            }
        } else if (helper_ct_equal(digest, parsed->ctx_digest,
                                   CV_HELPER_STATE_DIGEST_LEN) &&
                   (parsed->username[0] == '\0' ||
                    strcmp(parsed->username, request->username) == 0)) {
            rc = 1;
            goto done;
        }
    }

done:
    if (verifier_mem != NULL) {
        cv_secret_arena_free(arena, verifier_mem);
    }
    if (digest_mem != NULL) {
        cv_secret_arena_free(arena, digest_mem);
    }
    if (parsed_mem != NULL) {
        cv_secret_arena_free(arena, parsed_mem);
    }
    return rc;
}

int cv_helper_state_store_noop(cv_secret_arena *arena,
                               const cv_helper_state_input *states,
                               const cv_entry *request, char *err,
                               size_t err_size)
{
    return helper_state_check_noop(arena, states, request, 1, err, err_size);
}

int cv_helper_state_erase_noop(cv_secret_arena *arena,
                               const cv_helper_state_input *states,
                               const cv_entry *request, char *err,
                               size_t err_size)
{
    return helper_state_check_noop(arena, states, request, 0, err, err_size);
}

int cv_helper_state_erase_lookup(cv_secret_arena *arena,
                                 const cv_helper_state_input *states,
                                 const cv_entry *request,
                                 const cv_vault *vault, long *index_out,
                                 char *err, size_t err_size)
{
    void *parsed_mem = NULL;
    void *digest_mem = NULL;
    void *verifier_mem = NULL;
    cv_helper_state_parsed *parsed = NULL;
    unsigned char *digest = NULL;
    unsigned char *verifier = NULL;
    int rc = 0;
    int saw_matching_token = 0;

    if (index_out != NULL) {
        *index_out = -1;
    }
    if (arena == NULL || states == NULL || request == NULL ||
        vault == NULL || index_out == NULL) {
        helper_set_err(err, err_size, "invalid helper erase lookup");
        return -1;
    }
    if (!states->state_capable || states->state_count == 0) {
        return 0;
    }
    if (cv_secret_arena_alloc(arena, sizeof(cv_helper_state_parsed),
                              &parsed_mem, err, err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_HELPER_STATE_DIGEST_LEN, &digest_mem,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_HELPER_STATE_VERIFIER_LEN,
                              &verifier_mem, err, err_size) != 0) {
        rc = -1;
        goto done;
    }
    parsed = (cv_helper_state_parsed *)parsed_mem;
    digest = (unsigned char *)digest_mem;
    verifier = (unsigned char *)verifier_mem;
    for (size_t i = 0;
         i < states->state_count && i < CV_HELPER_STATE_MAX_INPUT; i++) {
        long found = -1;
        int count = 0;

        if (helper_state_parse(states->states[i], parsed) != 0 ||
            !parsed->matched) {
            continue;
        }
        if (helper_ctx_digest(arena, request, digest, err, err_size) != 0) {
            rc = -1;
            goto done;
        }
        if (!helper_ct_equal(digest, parsed->ctx_digest,
                             CV_HELPER_STATE_DIGEST_LEN)) {
            continue;
        }
        if (request->username[0] != '\0' &&
            strcmp(parsed->username, request->username) != 0) {
            continue;
        }
        saw_matching_token = 1;
        for (size_t j = 0; j < vault->count; j++) {
            const cv_entry *entry = &vault->entries[j];
            if (!cv_entry_matches(entry, request) ||
                strcmp(entry->username, parsed->username) != 0) {
                continue;
            }
            if (cv_hmac_sha256(arena, parsed->salt,
                               CV_HELPER_STATE_SALT_LEN,
                               (const unsigned char *)entry->password,
                               strlen(entry->password), verifier, err,
                               err_size) != 0) {
                rc = -1;
                goto done;
            }
            if (helper_ct_equal(verifier, parsed->verifier,
                                CV_HELPER_STATE_VERIFIER_LEN)) {
                found = (long)j;
                count++;
            }
        }
        if (count == 1) {
            *index_out = found;
            rc = 1;
            goto done;
        }
        if (count > 1) {
            helper_set_err(err, err_size,
                           "multiple credentials match the stored token");
            rc = -1;
            goto done;
        }
    }
    if (saw_matching_token) {
        helper_set_err(err, err_size,
                       "stored credential changed since get; not erased");
        rc = -1;
        goto done;
    }
    rc = 0;

done:
    if (verifier_mem != NULL) {
        cv_secret_arena_free(arena, verifier_mem);
    }
    if (digest_mem != NULL) {
        cv_secret_arena_free(arena, digest_mem);
    }
    if (parsed_mem != NULL) {
        cv_secret_arena_free(arena, parsed_mem);
    }
    return rc;
}
