#include "crypto.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "crypto_backend.h"

#define CV_MAGIC_V5 "VALLETTY"
#define CV_MAGIC_LEN 8
#define CV_VERSION_V5 5u
#define CV_SALT_LEN CV_CRYPTO_SALT_LEN
#define CV_NONCE_LEN CV_CRYPTO_NONCE_LEN
#define CV_TAG_LEN CV_CRYPTO_TAG_LEN
#define CV_AUTH_TAG_LEN CV_CRYPTO_AUTH_TAG_LEN
#define CV_V5_HEADER_LEN CV_CRYPTO_V5_HEADER_LEN
#define CV_V5_SALT_OFF 24u
#define CV_V5_NONCE_OFF 40u
#define CV_V5_LEN_OFF 52u
#define CV_V5_OFF_ENC_TAG (CV_V5_HEADER_LEN)
#define CV_V5_OFF_AUTH_TAG (CV_V5_HEADER_LEN + CV_TAG_LEN)
#define CV_KEY_LEN CV_CRYPTO_KEY_LEN
#define CV_AUTH_KEY_LEN CV_CRYPTO_AUTH_KEY_LEN
#define CV_MAX_PLAIN (1024u * 1024u)

#ifdef CV_TEST_HOOKS
static int test_decrypt_calls;
int cv_test_crypto_decrypt_calls(void)
{
    return test_decrypt_calls;
}
void cv_test_crypto_decrypt_reset(void)
{
    test_decrypt_calls = 0;
}
#endif

static const unsigned char cv_v5_info_enc[] = "valletty-v5 enc";
static const unsigned char cv_v5_info_auth[] = "valletty-v5 auth";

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

void cv_cleanse(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;

    if (p == NULL) {
        return;
    }
    while (len-- > 0) {
        *p++ = 0;
    }
}

static int constant_time_equal(const unsigned char *a,
                               const unsigned char *b, size_t len)
{
    volatile unsigned char diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static void put_u32(unsigned char *dst, uint32_t value)
{
    dst[0] = (unsigned char)(value >> 24);
    dst[1] = (unsigned char)(value >> 16);
    dst[2] = (unsigned char)(value >> 8);
    dst[3] = (unsigned char)value;
}

static uint32_t get_u32(const unsigned char *src)
{
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

static int derive_v5_keys_params(cv_secret_arena *arena,
                                 const char *passphrase,
                                 size_t passphrase_len,
                                 const unsigned char salt[CV_SALT_LEN],
                                 unsigned char k_enc[CV_KEY_LEN],
                                 unsigned char k_auth[CV_AUTH_KEY_LEN],
                                 unsigned int log_n, unsigned int r,
                                 unsigned int p, char *err,
                                 size_t err_size)
{
    unsigned char *master = NULL;
    int rc = CV_CRYPTO_INTERNAL;

    if (arena == NULL || passphrase == NULL || salt == NULL ||
        k_enc == NULL || k_auth == NULL || log_n == 0 || log_n > 63 ||
        r == 0 || p == 0) {
        set_err(err, err_size, "invalid key derivation request");
        if (k_enc != NULL) {
            cv_cleanse(k_enc, CV_KEY_LEN);
        }
        if (k_auth != NULL) {
            cv_cleanse(k_auth, CV_AUTH_KEY_LEN);
        }
        return CV_CRYPTO_INTERNAL;
    }
    if (cv_secret_arena_alloc(arena, CV_KEY_LEN, (void **)&master, err,
                              err_size) != 0) {
        cv_cleanse(k_enc, CV_KEY_LEN);
        cv_cleanse(k_auth, CV_AUTH_KEY_LEN);
        return CV_CRYPTO_INTERNAL;
    }
    if (cv_be_scrypt_log(arena, passphrase, passphrase_len, salt, CV_SALT_LEN,
                         master, CV_KEY_LEN, log_n, r, p, err,
                         err_size) != 0) {
        goto done;
    }
    if (cv_be_hkdf_sha256(arena, master, CV_KEY_LEN, NULL, 0,
                          cv_v5_info_enc, sizeof(cv_v5_info_enc) - 1, k_enc,
                          err, err_size) != 0 ||
        cv_be_hkdf_sha256(arena, master, CV_KEY_LEN, NULL, 0,
                          cv_v5_info_auth, sizeof(cv_v5_info_auth) - 1,
                          k_auth, err, err_size) != 0) {
        goto done;
    }
    rc = CV_CRYPTO_OK;

done:
    if (master != NULL) {
        cv_secret_arena_free(arena, master);
    }
    if (rc != CV_CRYPTO_OK) {
        cv_cleanse(k_enc, CV_KEY_LEN);
        cv_cleanse(k_auth, CV_AUTH_KEY_LEN);
    }
    return rc;
}

int cv_derive_v5_keys(cv_secret_arena *arena, const char *passphrase,
                      size_t passphrase_len,
                      const unsigned char salt[CV_SALT_LEN],
                      unsigned int log_n, unsigned int r, unsigned int p,
                      unsigned char k_enc[CV_KEY_LEN],
                      unsigned char k_auth[CV_AUTH_KEY_LEN], char *err,
                      size_t err_size)
{
    return derive_v5_keys_params(arena, passphrase, passphrase_len, salt,
                                 k_enc, k_auth, log_n, r, p, err, err_size);
}

int cv_hmac_sha256(cv_secret_arena *arena, const unsigned char *key,
                   size_t key_len, const unsigned char *msg, size_t msg_len,
                   unsigned char out[32], char *err, size_t err_size)
{
    if (arena == NULL || key == NULL || out == NULL ||
        (msg == NULL && msg_len > 0)) {
        set_err(err, err_size, "invalid HMAC request");
        if (out != NULL) {
            cv_cleanse(out, 32);
        }
        return CV_CRYPTO_INTERNAL;
    }
    if (cv_be_hmac_sha256(arena, key, key_len, msg, msg_len, out, err,
                          err_size) != 0) {
        cv_cleanse(out, 32);
        return CV_CRYPTO_INTERNAL;
    }
    return CV_CRYPTO_OK;
}

int cv_hkdf_sha256(cv_secret_arena *arena, const unsigned char *ikm,
                   size_t ikm_len, const unsigned char *salt, size_t salt_len,
                   const unsigned char *info, size_t info_len,
                   unsigned char out[32], char *err, size_t err_size)
{
    if (arena == NULL || (ikm == NULL && ikm_len > 0) ||
        (salt == NULL && salt_len > 0) || (info == NULL && info_len > 0) ||
        out == NULL) {
        set_err(err, err_size, "invalid HKDF request");
        if (out != NULL) {
            cv_cleanse(out, 32);
        }
        return CV_CRYPTO_INTERNAL;
    }
    if (cv_be_hkdf_sha256(arena, ikm, ikm_len, salt, salt_len, info, info_len,
                          out, err, err_size) != 0) {
        cv_cleanse(out, 32);
        return CV_CRYPTO_INTERNAL;
    }
    return CV_CRYPTO_OK;
}

int cv_generate_salt(unsigned char salt[CV_SALT_LEN])
{
    if (salt == NULL) {
        return CV_CRYPTO_INTERNAL;
    }
    if (cv_be_random(salt, CV_SALT_LEN) != 0) {
        cv_cleanse(salt, CV_SALT_LEN);
        return CV_CRYPTO_INTERNAL;
    }
    return CV_CRYPTO_OK;
}

int cv_encrypt_v5(cv_secret_arena *arena,
                  const unsigned char k_enc[CV_KEY_LEN],
                  const unsigned char k_auth[CV_AUTH_KEY_LEN],
                  const unsigned char salt[CV_SALT_LEN],
                  unsigned int log_n, unsigned int r, unsigned int p,
                  const unsigned char *plain, size_t plain_len,
                  unsigned char **out, size_t *out_len, char *err,
                  size_t err_size)
{
    unsigned char *buf = NULL;
    unsigned char *nonce;
    size_t blob_len;
    int rc = CV_CRYPTO_INTERNAL;

    if (arena == NULL || out == NULL || out_len == NULL || plain == NULL ||
        plain_len == 0 || plain_len > CV_MAX_PLAIN || k_enc == NULL ||
        k_auth == NULL || salt == NULL || log_n == 0 || log_n > 63 ||
        r == 0 || p == 0) {
        set_err(err, err_size, "invalid vault encryption request");
        return CV_CRYPTO_INTERNAL;
    }
    *out = NULL;
    *out_len = 0;
    if (plain_len > SIZE_MAX - CV_CRYPTO_V5_OVERHEAD) {
        set_err(err, err_size, "vault plaintext is too large");
        return CV_CRYPTO_INTERNAL;
    }
    blob_len = CV_CRYPTO_V5_OVERHEAD + plain_len;
    if (cv_secret_arena_alloc_ordinary(arena, blob_len, (void **)&buf, err,
                                       err_size) != 0) {
        return CV_CRYPTO_INTERNAL;
    }
    memcpy(buf, CV_MAGIC_V5, CV_MAGIC_LEN);
    put_u32(buf + CV_MAGIC_LEN, CV_VERSION_V5);
    put_u32(buf + CV_MAGIC_LEN + 4, log_n);
    put_u32(buf + CV_MAGIC_LEN + 8, r);
    put_u32(buf + CV_MAGIC_LEN + 12, p);
    memcpy(buf + CV_V5_SALT_OFF, salt, CV_SALT_LEN);
    nonce = buf + CV_V5_NONCE_OFF;
    if (cv_be_random(nonce, CV_NONCE_LEN) != 0) {
        set_err(err, err_size, "cannot generate vault nonce");
        goto done;
    }
    put_u32(buf + CV_V5_LEN_OFF, (uint32_t)plain_len);
    if (cv_be_chacha20_poly1305_encrypt(
            arena, k_enc, nonce, buf, CV_V5_HEADER_LEN, plain, plain_len,
            buf + CV_V5_HEADER_LEN, buf + CV_V5_OFF_ENC_TAG + plain_len, err,
            err_size) != 0) {
        goto done;
    }
    if (cv_hmac_sha256(arena, k_auth, CV_AUTH_KEY_LEN, buf,
                       CV_V5_OFF_AUTH_TAG + plain_len,
                       buf + CV_V5_OFF_AUTH_TAG + plain_len, err,
                       err_size) != CV_CRYPTO_OK) {
        goto done;
    }
    *out = buf;
    *out_len = blob_len;
    buf = NULL;
    rc = CV_CRYPTO_OK;

done:
    if (buf != NULL) {
        cv_secret_arena_free(arena, buf);
    }
    return rc;
}

static int parse_v5_length(const unsigned char *in, size_t in_len,
                           uint32_t *ct_len_out, unsigned int *log_n_out,
                           unsigned int *r_out, unsigned int *p_out)
{
    uint32_t ct_len;
    uint32_t log_n;
    uint32_t r;
    uint32_t p;

    if (in == NULL || in_len < CV_V5_HEADER_LEN || ct_len_out == NULL ||
        log_n_out == NULL || r_out == NULL || p_out == NULL) {
        return CV_CRYPTO_FORMAT;
    }
    if (memcmp(in, CV_MAGIC_V5, CV_MAGIC_LEN) != 0 ||
        get_u32(in + CV_MAGIC_LEN) != CV_VERSION_V5) {
        return CV_CRYPTO_FORMAT;
    }
    log_n = get_u32(in + CV_MAGIC_LEN + 4);
    r = get_u32(in + CV_MAGIC_LEN + 8);
    p = get_u32(in + CV_MAGIC_LEN + 12);
    if (log_n == 0 || log_n > 63 || r == 0 || p == 0) {
        return CV_CRYPTO_FORMAT;
    }
    ct_len = get_u32(in + CV_V5_LEN_OFF);
    if (ct_len == 0 || ct_len > CV_MAX_PLAIN ||
        in_len != (size_t)CV_CRYPTO_V5_OVERHEAD + (size_t)ct_len) {
        return CV_CRYPTO_FORMAT;
    }
    *ct_len_out = ct_len;
    *log_n_out = log_n;
    *r_out = r;
    *p_out = p;
    return CV_CRYPTO_OK;
}

static int decrypt_v5_passphrase(cv_secret_arena *arena,
                                 const char *passphrase,
                                 size_t passphrase_len,
                                 const unsigned char *in, size_t in_len,
                                 cv_crypto_info *info, unsigned char **plain,
                                 size_t *plain_len, char *err, size_t err_size)
{
    unsigned char *k_enc = NULL;
    unsigned char *k_auth = NULL;
    unsigned char *salt_copy = NULL;
    unsigned char *mac = NULL;
    unsigned char *buf = NULL;
    const unsigned char *salt;
    const unsigned char *nonce;
    const unsigned char *tag;
    uint32_t ct_len;
    unsigned int log_n;
    unsigned int r;
    unsigned int p;
    int rc = CV_CRYPTO_INTERNAL;

    rc = parse_v5_length(in, in_len, &ct_len, &log_n, &r, &p);
    if (rc != CV_CRYPTO_OK) {
        return rc;
    }
    rc = CV_CRYPTO_INTERNAL;
    salt = in + CV_V5_SALT_OFF;
    nonce = in + CV_V5_NONCE_OFF;
    tag = in + CV_V5_OFF_ENC_TAG + ct_len;
    if (cv_secret_arena_alloc(arena, CV_KEY_LEN, (void **)&k_enc, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_AUTH_KEY_LEN, (void **)&k_auth, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_SALT_LEN, (void **)&salt_copy, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_AUTH_TAG_LEN, (void **)&mac, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(arena, (size_t)ct_len + 1, (void **)&buf, err,
                              err_size) != 0) {
        goto done;
    }
    memcpy(salt_copy, salt, CV_SALT_LEN);
    if (derive_v5_keys_params(arena, passphrase, passphrase_len, salt_copy,
                              k_enc, k_auth, log_n, r, p, err,
                              err_size) != CV_CRYPTO_OK) {
        goto done;
    }
    if (cv_hmac_sha256(arena, k_auth, CV_AUTH_KEY_LEN, in,
                       CV_V5_OFF_AUTH_TAG + (size_t)ct_len, mac, err,
                       err_size) != CV_CRYPTO_OK) {
        goto done;
    }
    if (!constant_time_equal(mac, in + CV_V5_OFF_AUTH_TAG + ct_len,
                             CV_AUTH_TAG_LEN)) {
        rc = CV_CRYPTO_AUTH;
        goto done;
    }
    if (cv_secret_arena_free(arena, mac) != 0) {
        goto done;
    }
    mac = NULL;
    if (cv_be_chacha20_poly1305_decrypt(
            arena, k_enc, nonce, in, CV_V5_HEADER_LEN,
            in + CV_V5_HEADER_LEN, ct_len, tag, buf, err,
            err_size) != 0) {
        rc = CV_CRYPTO_AUTH;
        goto done;
    }
    buf[ct_len] = '\0';
    info->version = CV_VERSION_V5;
    info->log_n = log_n;
    info->r = r;
    info->p = p;
    info->salt = salt_copy;
    info->key = k_enc;
    info->auth_key = k_auth;
    *plain = buf;
    *plain_len = ct_len;
    salt_copy = NULL;
    k_enc = NULL;
    k_auth = NULL;
    buf = NULL;
    rc = CV_CRYPTO_OK;

done:
    if (buf != NULL) {
        cv_secret_arena_free(arena, buf);
    }
    if (mac != NULL) {
        cv_secret_arena_free(arena, mac);
    }
    if (salt_copy != NULL) {
        cv_secret_arena_free(arena, salt_copy);
    }
    if (k_enc != NULL) {
        cv_secret_arena_free(arena, k_enc);
    }
    if (k_auth != NULL) {
        cv_secret_arena_free(arena, k_auth);
    }
    return rc;
}

int cv_decrypt(cv_secret_arena *arena, const char *passphrase,
               size_t passphrase_len, const unsigned char *in, size_t in_len,
               cv_crypto_info *info, unsigned char **plain, size_t *plain_len,
               char *err, size_t err_size)
{
    int rc;

    if (arena == NULL || info == NULL || plain == NULL || plain_len == NULL ||
        in == NULL || passphrase == NULL) {
        set_err(err, err_size, "invalid vault decryption request");
        return CV_CRYPTO_INTERNAL;
    }
    memset(info, 0, sizeof(*info));
    *plain = NULL;
    *plain_len = 0;
    rc = decrypt_v5_passphrase(arena, passphrase, passphrase_len, in, in_len,
                               info, plain, plain_len, err, err_size);
    if (rc != CV_CRYPTO_OK) {
        memset(info, 0, sizeof(*info));
        *plain = NULL;
        *plain_len = 0;
    }
    return rc;
}

int cv_decrypt_v5_key(cv_secret_arena *arena,
                      const unsigned char key[CV_KEY_LEN],
                      const unsigned char expected_salt[CV_SALT_LEN],
                      const unsigned char *in, size_t in_len,
                      cv_crypto_info *info, unsigned char **plain,
                      size_t *plain_len, char *err, size_t err_size)
{
    unsigned char *key_copy = NULL;
    unsigned char *salt_copy = NULL;
    unsigned char *buf = NULL;
    const unsigned char *salt;
    const unsigned char *nonce;
    const unsigned char *tag;
    uint32_t ct_len;
    unsigned int log_n;
    unsigned int r;
    unsigned int p;
    int rc = CV_CRYPTO_INTERNAL;

    if (arena == NULL || key == NULL || expected_salt == NULL ||
        info == NULL || plain == NULL || plain_len == NULL || in == NULL) {
        set_err(err, err_size, "invalid vault decryption request");
        return CV_CRYPTO_INTERNAL;
    }
    memset(info, 0, sizeof(*info));
    *plain = NULL;
    *plain_len = 0;
    rc = parse_v5_length(in, in_len, &ct_len, &log_n, &r, &p);
    if (rc != CV_CRYPTO_OK) {
        return rc;
    }
    rc = CV_CRYPTO_INTERNAL;
    salt = in + CV_V5_SALT_OFF;
    nonce = in + CV_V5_NONCE_OFF;
    tag = in + CV_V5_OFF_ENC_TAG + ct_len;
    if (!constant_time_equal(salt, expected_salt, CV_SALT_LEN)) {
        rc = CV_CRYPTO_AUTH;
        goto done;
    }
    if (cv_secret_arena_alloc_locked(arena, CV_KEY_LEN,
                                     (void **)&key_copy, err,
                                     err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_SALT_LEN, (void **)&salt_copy, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(arena, (size_t)ct_len + 1, (void **)&buf, err,
                              err_size) != 0) {
        goto done;
    }
    memcpy(key_copy, key, CV_KEY_LEN);
    memcpy(salt_copy, salt, CV_SALT_LEN);
#ifdef CV_TEST_HOOKS
    test_decrypt_calls++;
#endif
    if (cv_be_chacha20_poly1305_decrypt_locked(
            arena, key_copy, nonce, in, CV_V5_HEADER_LEN,
            in + CV_V5_HEADER_LEN, ct_len, tag, buf, err,
            err_size) != 0) {
        rc = CV_CRYPTO_AUTH;
        goto done;
    }
    buf[ct_len] = '\0';
    info->version = CV_VERSION_V5;
    info->log_n = log_n;
    info->r = r;
    info->p = p;
    info->salt = salt_copy;
    info->key = key_copy;
    info->auth_key = NULL;
    *plain = buf;
    *plain_len = ct_len;
    salt_copy = NULL;
    key_copy = NULL;
    buf = NULL;
    rc = CV_CRYPTO_OK;

done:
    if (buf != NULL) {
        cv_secret_arena_free(arena, buf);
    }
    if (key_copy != NULL) {
        cv_secret_arena_free(arena, key_copy);
    }
    if (salt_copy != NULL) {
        cv_secret_arena_free(arena, salt_copy);
    }
    if (rc != CV_CRYPTO_OK) {
        memset(info, 0, sizeof(*info));
        *plain = NULL;
        *plain_len = 0;
    }
    return rc;
}
