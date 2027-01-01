#include "age.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "crypto_backend.h"

#define CV_AGE_SALT_LEN 16u
#define CV_AGE_FILE_KEY_LEN 16u
#define CV_AGE_CHUNK_SIZE 65536u
#define CV_AGE_NONCE_LEN 16u
#define CV_AGE_CHACHA_NONCE_LEN 12u
#define CV_AGE_TAG_LEN 16u
#define CV_AGE_KEY_LEN 32u
#define CV_AGE_STREAM_OVERHEAD (CV_AGE_CHUNK_SIZE + CV_AGE_TAG_LEN)
#define CV_AGE_MAX_HEADER 512u

static const char age_version[] = "age-encryption.org/v1\n";
static const char age_scrypt_label[] = "age-encryption.org/v1/scrypt";
static const char age_info_header[] = "header";
static const char age_info_payload[] = "payload";

static void set_err(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;

    if (err == NULL || err_size == 0) {
        return;
    }
    err[0] = '\0';
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static int ct_equal(const unsigned char *a, const unsigned char *b, size_t len)
{
    volatile unsigned char diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int b64_value(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_encode(const unsigned char *in, size_t in_len, char *out,
                      size_t out_size)
{
    static const char tab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t need = (in_len / 3) * 4 + (in_len % 3 == 0 ? 0 : in_len % 3 + 1);

    if (out_size <= need) {
        return -1;
    }
    size_t pos = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        size_t rem = in_len - i;
        if (rem > 1) v |= (uint32_t)in[i + 1] << 8;
        if (rem > 2) v |= (uint32_t)in[i + 2];
        out[pos++] = tab[(v >> 18) & 63];
        out[pos++] = tab[(v >> 12) & 63];
        if (rem > 1) {
            out[pos++] = tab[(v >> 6) & 63];
        }
        if (rem > 2) {
            out[pos++] = tab[v & 63];
        }
    }
    out[pos] = '\0';
    return 0;
}

static int b64_decode(const char *in, size_t in_len, unsigned char *out,
                      size_t out_size, size_t *out_len)
{
    size_t full;
    size_t pos = 0;

    if (in_len == 0 || in_len % 4 == 1) {
        return -1;
    }
    for (size_t i = 0; i < in_len; i++) {
        if (in[i] == '=' || b64_value((unsigned char)in[i]) < 0) {
            return -1;
        }
    }
    full = in_len / 4;
    if ((in_len % 4 == 2 && out_size < full * 3 + 1) ||
        (in_len % 4 == 3 && out_size < full * 3 + 2) ||
        (in_len % 4 == 0 && out_size < full * 3)) {
        return -1;
    }
    for (size_t i = 0; i < full; i++) {
        uint32_t v = ((uint32_t)b64_value((unsigned char)in[i * 4]) << 18) |
                     ((uint32_t)b64_value((unsigned char)in[i * 4 + 1]) << 12) |
                     ((uint32_t)b64_value((unsigned char)in[i * 4 + 2]) << 6) |
                     (uint32_t)b64_value((unsigned char)in[i * 4 + 3]);
        out[pos++] = (unsigned char)(v >> 16);
        out[pos++] = (unsigned char)(v >> 8);
        out[pos++] = (unsigned char)v;
    }
    if (in_len % 4 == 2) {
        int a = b64_value((unsigned char)in[full * 4]);
        int b = b64_value((unsigned char)in[full * 4 + 1]);
        if ((b & 0x0f) != 0) return -1;
        out[pos++] = (unsigned char)((a << 2) | (b >> 4));
    } else if (in_len % 4 == 3) {
        int a = b64_value((unsigned char)in[full * 4]);
        int b = b64_value((unsigned char)in[full * 4 + 1]);
        int c = b64_value((unsigned char)in[full * 4 + 2]);
        if ((c & 0x03) != 0) return -1;
        out[pos++] = (unsigned char)((a << 2) | (b >> 4));
        out[pos++] = (unsigned char)(((b & 0x0f) << 4) | (c >> 2));
    }
    *out_len = pos;
    return 0;
}

static void make_chunk_nonce(unsigned char nonce[12], uint64_t counter,
                             int final_chunk)
{
    memset(nonce, 0, 12);
    for (size_t j = 0; j < 8; j++) {
        nonce[10 - j] = (unsigned char)((counter >> (8 * j)) & 0xff);
    }
    nonce[11] = final_chunk ? 1 : 0;
}

static int parse_log_n(const char *s, size_t len, unsigned int *out)
{
    unsigned int value = 0;

    if (len == 0 || len > 2) {
        return -1;
    }
    if (s[0] == '0') {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        value = value * 10u + (unsigned int)(s[i] - '0');
    }
    if (value < 1 || value > 63) {
        return -1;
    }
    *out = value;
    return 0;
}

int cv_age_encrypt(cv_secret_arena *arena, const char *passphrase,
                   size_t passphrase_len, unsigned int log_n,
                   const unsigned char *plain, size_t plain_len,
                   unsigned char **out, size_t *out_len, char *err,
                   size_t err_size)
{
    cv_secret_arena work;
    unsigned char *salt = NULL;
    unsigned char *nonce = NULL;
    unsigned char *file_key = NULL;
    unsigned char *wrap_key = NULL;
    unsigned char *header_key = NULL;
    unsigned char *payload_key = NULL;
    unsigned char *body = NULL;
    unsigned char *mac = NULL;
    unsigned char *scrypt_salt = NULL;
    unsigned char *blob = NULL;
    char salt_b64[32];
    char body_b64[64];
    char mac_b64[64];
    char header[CV_AGE_MAX_HEADER];
    size_t header_prefix_len;
    size_t header_len;
    size_t total;
    size_t chunks;
    size_t pos;
    size_t off = 0;
    char zero_nonce[12] = {0};
    int rc = -1;

    if (out != NULL) *out = NULL;
    if (out_len != NULL) *out_len = 0;
    if (arena == NULL || passphrase == NULL || out == NULL || out_len == NULL ||
        (plain == NULL && plain_len > 0) || log_n < 1 || log_n > 63) {
        set_err(err, err_size, "invalid age encryption request");
        return -1;
    }
    cv_secret_arena_init(&work);
    if (cv_secret_arena_alloc(&work, CV_AGE_SALT_LEN, (void **)&salt, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_NONCE_LEN, (void **)&nonce, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_FILE_KEY_LEN, (void **)&file_key,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&wrap_key, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&header_key,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&payload_key,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&body, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&mac, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(&work, sizeof(age_scrypt_label) - 1 +
                                          CV_AGE_SALT_LEN,
                              (void **)&scrypt_salt, err, err_size) != 0) {
        goto done;
    }
    if (cv_be_random(salt, CV_AGE_SALT_LEN) != 0 ||
        cv_be_random(nonce, CV_AGE_NONCE_LEN) != 0 ||
        cv_be_random(file_key, CV_AGE_FILE_KEY_LEN) != 0) {
        set_err(err, err_size, "cannot generate age random values");
        goto done;
    }
    memcpy(scrypt_salt, age_scrypt_label, sizeof(age_scrypt_label) - 1);
    memcpy(scrypt_salt + sizeof(age_scrypt_label) - 1, salt, CV_AGE_SALT_LEN);
    if (cv_be_scrypt_log(&work, passphrase, passphrase_len, scrypt_salt,
                         sizeof(age_scrypt_label) - 1 + CV_AGE_SALT_LEN,
                         wrap_key, CV_AGE_KEY_LEN, log_n, 8, 1, err,
                         err_size) != 0) {
        if (err != NULL && err_size > 0 && err[0] == '\0') {
            set_err(err, err_size, "cannot derive age scrypt key");
        }
        goto done;
    }
    if (cv_be_chacha20_poly1305_encrypt(
            &work, wrap_key, (const unsigned char *)zero_nonce, NULL, 0,
            file_key, CV_AGE_FILE_KEY_LEN, body, body + CV_AGE_FILE_KEY_LEN,
            err, err_size) != 0) {
        set_err(err, err_size, "cannot wrap age file key");
        goto done;
    }
    if (b64_encode(salt, CV_AGE_SALT_LEN, salt_b64, sizeof(salt_b64)) != 0 ||
        b64_encode(body, CV_AGE_KEY_LEN, body_b64, sizeof(body_b64)) != 0) {
        set_err(err, err_size, "cannot encode age header");
        goto done;
    }
    {
        int n = snprintf(header, sizeof(header),
                         "%s-> scrypt %s %u\n%s\n---",
                         age_version, salt_b64, log_n, body_b64);
        if (n < 0 || (size_t)n >= sizeof(header)) {
            set_err(err, err_size, "age header is too large");
            goto done;
        }
        header_prefix_len = (size_t)n;
    }
    if (cv_be_hkdf_sha256(&work, file_key, CV_AGE_FILE_KEY_LEN, NULL, 0,
                          (const unsigned char *)age_info_header,
                          sizeof(age_info_header) - 1, header_key, err,
                          err_size) != 0 ||
        cv_be_hmac_sha256(&work, header_key, CV_AGE_KEY_LEN,
                          (const unsigned char *)header, header_prefix_len,
                          mac, err, err_size) != 0) {
        set_err(err, err_size, "cannot authenticate age header");
        goto done;
    }
    if (b64_encode(mac, CV_AGE_KEY_LEN, mac_b64, sizeof(mac_b64)) != 0) {
        set_err(err, err_size, "cannot encode age header MAC");
        goto done;
    }
    if (plain == NULL) {
        plain = (const unsigned char *)"";
    }
    {
        int n = snprintf(header + header_prefix_len,
                         sizeof(header) - header_prefix_len, " %s\n",
                         mac_b64);
        if (n < 0 ||
            header_prefix_len + (size_t)n >= sizeof(header)) {
            set_err(err, err_size, "age header is too large");
            goto done;
        }
        header_len = header_prefix_len + (size_t)n;
    }
    if (cv_be_hkdf_sha256(&work, file_key, CV_AGE_FILE_KEY_LEN, nonce,
                          CV_AGE_NONCE_LEN,
                          (const unsigned char *)age_info_payload,
                          sizeof(age_info_payload) - 1, payload_key, err,
                          err_size) != 0) {
        set_err(err, err_size, "cannot derive age payload key");
        goto done;
    }
    if (plain_len > SIZE_MAX - CV_AGE_CHUNK_SIZE) {
        set_err(err, err_size, "age plaintext is too large");
        goto done;
    }
    chunks = plain_len == 0 ? 1 : (plain_len + CV_AGE_CHUNK_SIZE - 1) /
                                       CV_AGE_CHUNK_SIZE;
    if (header_len > SIZE_MAX - CV_AGE_NONCE_LEN ||
        plain_len > SIZE_MAX - header_len - CV_AGE_NONCE_LEN ||
        chunks > (SIZE_MAX - header_len - CV_AGE_NONCE_LEN - plain_len) /
                     CV_AGE_TAG_LEN) {
        set_err(err, err_size, "age plaintext is too large");
        goto done;
    }
    total = header_len + CV_AGE_NONCE_LEN + plain_len +
            chunks * CV_AGE_TAG_LEN;
    if (cv_secret_arena_alloc_ordinary(arena, total, (void **)&blob, err,
                                       err_size) != 0) {
        goto done;
    }
    memcpy(blob, header, header_len);
    memcpy(blob + header_len, nonce, CV_AGE_NONCE_LEN);
    pos = header_len + CV_AGE_NONCE_LEN;
    for (size_t i = 0; i < chunks; i++) {
        size_t chunk_len;
        int final_chunk = (i + 1 == chunks);
        unsigned char chunk_nonce[CV_AGE_CHACHA_NONCE_LEN];

        chunk_len = plain_len - off;
        if (chunk_len > CV_AGE_CHUNK_SIZE) {
            chunk_len = CV_AGE_CHUNK_SIZE;
        }
        if (!final_chunk) {
            chunk_len = CV_AGE_CHUNK_SIZE;
        }
        make_chunk_nonce(chunk_nonce, (uint64_t)i, final_chunk);
        if (cv_be_chacha20_poly1305_encrypt(
                &work, payload_key, chunk_nonce, NULL, 0, plain + off,
                chunk_len, blob + pos, blob + pos + chunk_len, err,
                err_size) != 0) {
            set_err(err, err_size, "cannot encrypt age payload");
            goto done;
        }
        pos += chunk_len + CV_AGE_TAG_LEN;
        off += chunk_len;
    }
    *out = blob;
    *out_len = total;
    blob = NULL;
    rc = 0;

done:
    if (blob != NULL) {
        cv_secret_arena_free(arena, blob);
    }
    cv_secret_arena_release(&work);
    return rc;
}

static int parse_age_header(const unsigned char *in, size_t in_len,
                            unsigned int *log_n_out,
                            unsigned char salt[CV_AGE_SALT_LEN],
                            unsigned char body[CV_AGE_KEY_LEN],
                            unsigned char mac[CV_AGE_KEY_LEN],
                            size_t *header_mac_prefix_len,
                            size_t *payload_off, char *err, size_t err_size)
{
    size_t pos = 0;
    size_t line_start;
    size_t line_end;
    const char *line;
    size_t line_len;
    const char *sp1;
    const char *sp2;
    const char *salt_arg;
    size_t salt_arg_len;
    size_t body_b64_len = 0;
    char body_b64[128];
    size_t decoded_len = 0;
    size_t mac_b64_len = 0;

    if (in_len < sizeof(age_version) - 1 ||
        memcmp(in, age_version, sizeof(age_version) - 1) != 0) {
        set_err(err, err_size, "invalid age header");
        return -1;
    }
    pos = sizeof(age_version) - 1;
    line_start = pos;
    line_end = line_start;
    while (line_end < in_len && in[line_end] != '\n') line_end++;
    if (line_end == in_len || line_end - line_start > 256) {
        set_err(err, err_size, "malformed age scrypt stanza");
        return -1;
    }
    line = (const char *)in + line_start;
    line_len = line_end - line_start;
    if (line_len < 10 || memcmp(line, "-> scrypt ", 10) != 0) {
        set_err(err, err_size, "age file must contain only an scrypt stanza");
        return -1;
    }
    line += 10;
    line_len -= 10;
    sp1 = memchr(line, ' ', line_len);
    if (sp1 == NULL) {
        set_err(err, err_size, "malformed age scrypt stanza");
        return -1;
    }
    salt_arg = line;
    salt_arg_len = (size_t)(sp1 - line);
    sp2 = memchr(sp1 + 1, ' ', line_len - (size_t)(sp1 - line) - 1);
    if (sp2 != NULL) {
        set_err(err, err_size, "malformed age scrypt stanza");
        return -1;
    }
    if (b64_decode(salt_arg, salt_arg_len, salt, CV_AGE_SALT_LEN,
                   &decoded_len) != 0 ||
        decoded_len != CV_AGE_SALT_LEN) {
        set_err(err, err_size, "invalid age scrypt salt");
        return -1;
    }
    {
        size_t salt_part_len = (size_t)(sp1 - line);
        line = sp1 + 1;
        line_len -= salt_part_len + 1;
    }
    if (parse_log_n(line, line_len, log_n_out) != 0) {
        set_err(err, err_size, "invalid age scrypt logN");
        return -1;
    }
    pos = line_end + 1;
    for (;;) {
        line_start = pos;
        line_end = line_start;
        while (line_end < in_len && in[line_end] != '\n') line_end++;
        if (line_end == in_len) {
            set_err(err, err_size, "truncated age header");
            return -1;
        }
        line_len = line_end - line_start;
        if (line_len > 64 || (body_b64_len + line_len >= sizeof(body_b64))) {
            set_err(err, err_size, "malformed age stanza body");
            return -1;
        }
        for (size_t i = 0; i < line_len; i++) {
            if (b64_value(in[line_start + i]) < 0 ||
                in[line_start + i] == '=') {
                set_err(err, err_size, "malformed age stanza body");
                return -1;
            }
        }
        memcpy(body_b64 + body_b64_len, in + line_start, line_len);
        body_b64_len += line_len;
        pos = line_end + 1;
        if (line_len < 64) {
            break;
        }
    }
    if (b64_decode(body_b64, body_b64_len, body, CV_AGE_KEY_LEN,
                   &decoded_len) != 0 ||
        decoded_len != CV_AGE_KEY_LEN) {
        set_err(err, err_size, "invalid age wrapped file key");
        return -1;
    }
    line_start = pos;
    if (line_start + 4 + 43 + 1 > in_len ||
        memcmp(in + line_start, "--- ", 4) != 0 ||
        in[line_start + 4 + 43] != '\n') {
        set_err(err, err_size, "missing age header MAC");
        return -1;
    }
    for (size_t i = 0; i < 43; i++) {
        if (b64_value(in[line_start + 4 + i]) < 0 ||
            in[line_start + 4 + i] == '=') {
            set_err(err, err_size, "malformed age header MAC");
            return -1;
        }
    }
    mac_b64_len = 43;
    if (b64_decode((const char *)in + line_start + 4, mac_b64_len, mac,
                   CV_AGE_KEY_LEN, &decoded_len) != 0 ||
        decoded_len != CV_AGE_KEY_LEN) {
        set_err(err, err_size, "malformed age header MAC");
        return -1;
    }
    *header_mac_prefix_len = line_start + 3;
    *payload_off = line_start + 4 + 43 + 1;
    return 0;
}

int cv_age_decrypt(cv_secret_arena *arena, const char *passphrase,
                   size_t passphrase_len, const unsigned char *in,
                   size_t in_len, unsigned char **plain, size_t *plain_len,
                   unsigned int *log_n_out, char *err, size_t err_size)
{
    cv_secret_arena work;
    unsigned char salt[CV_AGE_SALT_LEN];
    unsigned char body[CV_AGE_KEY_LEN];
    unsigned char mac[CV_AGE_KEY_LEN];
    unsigned char zero_nonce[12] = {0};
    unsigned char *wrap_key = NULL;
    unsigned char *scrypt_salt = NULL;
    unsigned char *file_key = NULL;
    unsigned char *header_key = NULL;
    unsigned char *payload_key = NULL;
    unsigned char *computed_mac = NULL;
    unsigned char *outbuf = NULL;
    unsigned char nonce[CV_AGE_NONCE_LEN];
    unsigned int log_n = 0;
    size_t mac_prefix_len = 0;
    size_t payload_off = 0;
    size_t pos;
    size_t remaining;
    size_t out_len = 0;
    size_t chunk_index = 0;
    int rc = -1;

    if (plain != NULL) *plain = NULL;
    if (plain_len != NULL) *plain_len = 0;
    memset(salt, 0, sizeof(salt));
    memset(body, 0, sizeof(body));
    memset(mac, 0, sizeof(mac));
    if (arena == NULL || passphrase == NULL || in == NULL || plain == NULL ||
        plain_len == NULL) {
        set_err(err, err_size, "invalid age decryption request");
        return -1;
    }
    if (parse_age_header(in, in_len, &log_n, salt, body, mac,
                         &mac_prefix_len, &payload_off, err, err_size) != 0) {
        return -1;
    }
    if (payload_off + CV_AGE_NONCE_LEN + CV_AGE_TAG_LEN > in_len) {
        set_err(err, err_size, "truncated age payload");
        return -1;
    }
    cv_secret_arena_init(&work);
    if (cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&wrap_key, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(&work, sizeof(age_scrypt_label) - 1 +
                                          CV_AGE_SALT_LEN,
                              (void **)&scrypt_salt, err, err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_FILE_KEY_LEN, (void **)&file_key,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&header_key,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&payload_key,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(&work, CV_AGE_KEY_LEN, (void **)&computed_mac,
                              err, err_size) != 0) {
        goto done;
    }
    memcpy(scrypt_salt, age_scrypt_label, sizeof(age_scrypt_label) - 1);
    memcpy(scrypt_salt + sizeof(age_scrypt_label) - 1, salt, CV_AGE_SALT_LEN);
    if (cv_be_scrypt_log(&work, passphrase, passphrase_len, scrypt_salt,
                         sizeof(age_scrypt_label) - 1 + CV_AGE_SALT_LEN,
                         wrap_key, CV_AGE_KEY_LEN, log_n, 8, 1, err,
                         err_size) != 0) {
        if (err != NULL && err_size > 0 && err[0] == '\0') {
            set_err(err, err_size, "cannot derive age scrypt key");
        }
        goto done;
    }
    if (cv_be_chacha20_poly1305_decrypt(
            &work, wrap_key, zero_nonce, NULL, 0, body, CV_AGE_FILE_KEY_LEN,
            body + CV_AGE_FILE_KEY_LEN, file_key, err, err_size) != 0) {
        set_err(err, err_size, "wrong age password or corrupt file");
        goto done;
    }
    if (cv_be_hkdf_sha256(&work, file_key, CV_AGE_FILE_KEY_LEN, NULL, 0,
                          (const unsigned char *)age_info_header,
                          sizeof(age_info_header) - 1, header_key, err,
                          err_size) != 0 ||
        cv_be_hmac_sha256(&work, header_key, CV_AGE_KEY_LEN, in,
                          mac_prefix_len, computed_mac, err, err_size) != 0) {
        set_err(err, err_size, "cannot verify age header");
        goto done;
    }
    if (!ct_equal(computed_mac, mac, CV_AGE_KEY_LEN)) {
        set_err(err, err_size, "age header authentication failed");
        goto done;
    }
    memcpy(nonce, in + payload_off, CV_AGE_NONCE_LEN);
    if (cv_be_hkdf_sha256(&work, file_key, CV_AGE_FILE_KEY_LEN, nonce,
                          CV_AGE_NONCE_LEN,
                          (const unsigned char *)age_info_payload,
                          sizeof(age_info_payload) - 1, payload_key, err,
                          err_size) != 0) {
        set_err(err, err_size, "cannot derive age payload key");
        goto done;
    }
    pos = payload_off + CV_AGE_NONCE_LEN;
    remaining = in_len - pos;
    if (remaining < CV_AGE_TAG_LEN) {
        set_err(err, err_size, "truncated age payload");
        goto done;
    }
    if (cv_secret_arena_alloc(arena, remaining + 1, (void **)&outbuf, err,
                              err_size) != 0) {
        goto done;
    }
    while (remaining > CV_AGE_STREAM_OVERHEAD) {
        size_t chunk_len = CV_AGE_STREAM_OVERHEAD - CV_AGE_TAG_LEN;
        unsigned char chunk_nonce[CV_AGE_CHACHA_NONCE_LEN];
        make_chunk_nonce(chunk_nonce, (uint64_t)chunk_index, 0);
        if (cv_be_chacha20_poly1305_decrypt(
                &work, payload_key, chunk_nonce, NULL, 0, in + pos, chunk_len,
                in + pos + chunk_len, outbuf + out_len, err, err_size) != 0) {
            set_err(err, err_size, "corrupt age payload");
            goto done;
        }
        pos += CV_AGE_STREAM_OVERHEAD;
        remaining -= CV_AGE_STREAM_OVERHEAD;
        out_len += chunk_len;
        chunk_index++;
    }
    if (remaining < CV_AGE_TAG_LEN) {
        set_err(err, err_size, "truncated age payload");
        goto done;
    }
    {
        size_t chunk_len = remaining - CV_AGE_TAG_LEN;
        unsigned char chunk_nonce[CV_AGE_CHACHA_NONCE_LEN];
        if (chunk_len == 0 && chunk_index != 0) {
            set_err(err, err_size, "corrupt age payload");
            goto done;
        }
        make_chunk_nonce(chunk_nonce, (uint64_t)chunk_index, 1);
        if (cv_be_chacha20_poly1305_decrypt(
                &work, payload_key, chunk_nonce, NULL, 0, in + pos, chunk_len,
                in + pos + chunk_len, outbuf + out_len, err, err_size) != 0) {
            set_err(err, err_size, "corrupt age payload");
            goto done;
        }
        out_len += chunk_len;
    }
    outbuf[out_len] = '\0';
    *plain = outbuf;
    *plain_len = out_len;
    if (log_n_out != NULL) {
        *log_n_out = log_n;
    }
    outbuf = NULL;
    rc = 0;

done:
    if (outbuf != NULL) {
        cv_secret_arena_free(arena, outbuf);
    }
    cv_secret_arena_release(&work);
    return rc;
}
