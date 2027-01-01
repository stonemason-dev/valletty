#include "crypto_backend.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "platform.h"

#define CV_SCRYPT_SCRATCH_FACTOR 128u
#define CV_CHACHA_SCRATCH_SIZE 512u
#define CV_HMAC_SCRATCH_SIZE 512u
#define CV_HKDF_SCRATCH_SIZE 1024u

extern int cv_zig_scrypt_log(unsigned char *workspace, size_t workspace_len,
                             const char *passphrase, size_t passphrase_len,
                             const unsigned char *salt, size_t salt_len,
                             unsigned char *out, size_t out_len, uint32_t log_n,
                             uint32_t r, uint32_t p);
extern int cv_zig_chacha20_poly1305_encrypt(unsigned char *scratch,
                                            const unsigned char *key,
                                            const unsigned char *nonce,
                                            const unsigned char *aad,
                                            size_t aad_len,
                                            const unsigned char *plain,
                                            size_t plain_len,
                                            unsigned char *cipher,
                                            unsigned char *tag);
extern int cv_zig_chacha20_poly1305_decrypt(unsigned char *scratch,
                                            const unsigned char *key,
                                            const unsigned char *nonce,
                                            const unsigned char *aad,
                                            size_t aad_len,
                                            const unsigned char *cipher,
                                            size_t cipher_len,
                                            const unsigned char tag[16],
                                            unsigned char *plain);
extern int cv_zig_hmac_sha256(unsigned char *scratch,
                              const unsigned char *key, size_t key_len,
                              const unsigned char *msg, size_t msg_len,
                              unsigned char *out);
extern int cv_zig_hkdf_sha256(unsigned char *scratch,
                              const unsigned char *ikm, size_t ikm_len,
                              const unsigned char *salt, size_t salt_len,
                              const unsigned char *info, size_t info_len,
                              unsigned char *out);

int cv_be_random(unsigned char *buf, size_t len)
{
    return cv_random_bytes(buf, len);
}

static void set_scrypt_err(char *err, size_t err_size);

int cv_be_scrypt_log(cv_secret_arena *arena, const char *passphrase,
                     size_t passphrase_len, const unsigned char *salt,
                     size_t salt_len, unsigned char *out, size_t out_len,
                     unsigned int log_n, unsigned int r, unsigned int p,
                     char *err, size_t err_size)
{
    uint64_t n;
    uint64_t terms;
    uint64_t per;
    uint64_t total;
    size_t workspace_len;
    unsigned char *workspace = NULL;
    int rc;

    if (arena == NULL || passphrase == NULL || salt == NULL || out == NULL ||
        log_n == 0 || log_n > 63 || r == 0 || p == 0) {
        if (err != NULL && err_size > 0) {
            err[0] = '\0';
        }
        return -1;
    }
    n = (uint64_t)1u << log_n;
    if ((uint64_t)p > UINT64_MAX - n - 2u) {
        set_scrypt_err(err, err_size);
        return -1;
    }
    terms = n + (uint64_t)p + 2u;
    per = (uint64_t)CV_SCRYPT_SCRATCH_FACTOR * (uint64_t)r;
    if (terms > UINT64_MAX / per) {
        set_scrypt_err(err, err_size);
        return -1;
    }
    total = per * terms;
    if (total > (uint64_t)SIZE_MAX) {
        set_scrypt_err(err, err_size);
        return -1;
    }
    workspace_len = (size_t)total;
    if (cv_secret_arena_alloc_fallback_unbounded(arena, workspace_len,
                                                 (void **)&workspace, err,
                                                 err_size) != 0) {
        return -1;
    }
    rc = cv_zig_scrypt_log(workspace, workspace_len, passphrase,
                           passphrase_len, salt, salt_len, out, out_len, log_n,
                           r, p);
    cv_secret_arena_free(arena, workspace);
    return rc;
}

static void set_scrypt_err(char *err, size_t err_size)
{
    if (err != NULL && err_size > 0) {
        snprintf(err, err_size, "scrypt parameters are too large to allocate");
    }
}

int cv_be_chacha20_poly1305_encrypt(cv_secret_arena *arena,
                                    const unsigned char key[32],
                                    const unsigned char nonce[12],
                                    const unsigned char *aad, size_t aad_len,
                                    const unsigned char *plain,
                                    size_t plain_len, unsigned char *cipher,
                                    unsigned char tag[16], char *err,
                                    size_t err_size)
{
    unsigned char *scratch = NULL;
    int rc;

    if (arena == NULL) {
        return -1;
    }
    if (cv_secret_arena_alloc_locked(arena, CV_CHACHA_SCRATCH_SIZE,
                                     (void **)&scratch, err,
                                     err_size) != 0) {
        return -1;
    }
    rc = cv_zig_chacha20_poly1305_encrypt(scratch, key, nonce, aad, aad_len,
                                          plain, plain_len, cipher, tag);
    cv_secret_arena_free(arena, scratch);
    return rc;
}

static int chacha20_poly1305_decrypt_common(cv_secret_arena *arena,
                                            const unsigned char key[32],
                                            const unsigned char nonce[12],
                                            const unsigned char *aad,
                                            size_t aad_len,
                                            const unsigned char *cipher,
                                            size_t cipher_len,
                                            const unsigned char tag[16],
                                            unsigned char *plain,
                                            int require_locked, char *err,
                                            size_t err_size)
{
    unsigned char *scratch = NULL;
    int rc;

    if (arena == NULL) {
        return -1;
    }
    if ((require_locked
             ? cv_secret_arena_alloc_locked(arena, CV_CHACHA_SCRATCH_SIZE,
                                            (void **)&scratch, err, err_size)
             : cv_secret_arena_alloc(arena, CV_CHACHA_SCRATCH_SIZE,
                                     (void **)&scratch, err, err_size)) != 0) {
        return -1;
    }
    rc = cv_zig_chacha20_poly1305_decrypt(scratch, key, nonce, aad, aad_len,
                                          cipher, cipher_len, tag, plain);
    cv_secret_arena_free(arena, scratch);
    return rc;
}

int cv_be_chacha20_poly1305_decrypt(cv_secret_arena *arena,
                                    const unsigned char key[32],
                                    const unsigned char nonce[12],
                                    const unsigned char *aad, size_t aad_len,
                                    const unsigned char *cipher,
                                    size_t cipher_len,
                                    const unsigned char tag[16],
                                    unsigned char *plain, char *err,
                                    size_t err_size)
{
    return chacha20_poly1305_decrypt_common(arena, key, nonce, aad, aad_len,
                                            cipher, cipher_len, tag, plain, 0,
                                            err, err_size);
}

int cv_be_chacha20_poly1305_decrypt_locked(cv_secret_arena *arena,
                                           const unsigned char key[32],
                                           const unsigned char nonce[12],
                                           const unsigned char *aad,
                                           size_t aad_len,
                                           const unsigned char *cipher,
                                           size_t cipher_len,
                                           const unsigned char tag[16],
                                           unsigned char *plain, char *err,
                                           size_t err_size)
{
    return chacha20_poly1305_decrypt_common(arena, key, nonce, aad, aad_len,
                                            cipher, cipher_len, tag, plain, 1,
                                            err, err_size);
}

int cv_be_hmac_sha256(cv_secret_arena *arena, const unsigned char *key,
                      size_t key_len, const unsigned char *msg,
                      size_t msg_len, unsigned char out[32], char *err,
                      size_t err_size)
{
    unsigned char *scratch = NULL;
    int rc;

    if (arena == NULL || key == NULL || out == NULL ||
        (msg == NULL && msg_len > 0)) {
        return -1;
    }
    if (cv_secret_arena_alloc(arena, CV_HMAC_SCRATCH_SIZE, (void **)&scratch,
                              err, err_size) != 0) {
        cv_cleanse(out, 32);
        return -1;
    }
    rc = cv_zig_hmac_sha256(scratch, key, key_len, msg, msg_len, out);
    cv_secret_arena_free(arena, scratch);
    if (rc != 0) {
        cv_cleanse(out, 32);
    }
    return rc;
}

int cv_be_hkdf_sha256(cv_secret_arena *arena, const unsigned char *ikm,
                      size_t ikm_len, const unsigned char *salt,
                      size_t salt_len, const unsigned char *info,
                      size_t info_len, unsigned char out[32], char *err,
                      size_t err_size)
{
    unsigned char *scratch = NULL;
    int rc;

    if (arena == NULL || out == NULL ||
        (ikm == NULL && ikm_len > 0) || (salt == NULL && salt_len > 0) ||
        (info == NULL && info_len > 0)) {
        if (out != NULL) {
            cv_cleanse(out, 32);
        }
        return -1;
    }
    if (cv_secret_arena_alloc(arena, CV_HKDF_SCRATCH_SIZE, (void **)&scratch,
                              err, err_size) != 0) {
        cv_cleanse(out, 32);
        return -1;
    }
    rc = cv_zig_hkdf_sha256(scratch, ikm != NULL ? ikm : (const unsigned char *)"",
                            ikm_len, salt != NULL ? salt : (const unsigned char *)"",
                            salt_len, info != NULL ? info : (const unsigned char *)"",
                            info_len, out);
    cv_secret_arena_free(arena, scratch);
    if (rc != 0) {
        cv_cleanse(out, 32);
    }
    return rc;
}
