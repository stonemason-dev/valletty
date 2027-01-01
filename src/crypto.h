#ifndef CV_CRYPTO_H
#define CV_CRYPTO_H

#include <stddef.h>

#include "secure.h"

/* Result codes for vault decryption. */
#define CV_CRYPTO_OK 0
#define CV_CRYPTO_INTERNAL -1
#define CV_CRYPTO_FORMAT -2
#define CV_CRYPTO_AUTH -3

#define CV_CRYPTO_SALT_LEN 16
#define CV_CRYPTO_KEY_LEN 32
#define CV_CRYPTO_AUTH_KEY_LEN 32
#define CV_CRYPTO_NONCE_LEN 12
#define CV_CRYPTO_TAG_LEN 16
#define CV_CRYPTO_AUTH_TAG_LEN 32
#define CV_CRYPTO_V5_HEADER_LEN 56
#define CV_CRYPTO_V5_OVERHEAD 104

typedef struct {
    unsigned int version;
    unsigned int log_n;
    unsigned int r;
    unsigned int p;
    unsigned char *salt;     /* CV_CRYPTO_SALT_LEN arena bytes */
    unsigned char *key;      /* K_enc, arena bytes */
    unsigned char *auth_key; /* K_auth for passphrase decrypt, NULL for key */
} cv_crypto_info;

/* Derive version-5 split keys from the passphrase and stored scrypt
 * parameters. log_n is the scrypt log2 work factor. */
int cv_derive_v5_keys(cv_secret_arena *arena, const char *passphrase,
                      size_t passphrase_len,
                      const unsigned char salt[CV_CRYPTO_SALT_LEN],
                      unsigned int log_n, unsigned int r, unsigned int p,
                      unsigned char k_enc[CV_CRYPTO_KEY_LEN],
                      unsigned char k_auth[CV_CRYPTO_AUTH_KEY_LEN], char *err,
                      size_t err_size);

/* Generate fresh random salt bytes for a new vault write. */
int cv_generate_salt(unsigned char salt[CV_CRYPTO_SALT_LEN]);

/* Encrypt plaintext as version 5 with the split keys, stored salt, scrypt
 * parameters in the header, and a fresh ChaCha20-Poly1305 nonce. */
int cv_encrypt_v5(cv_secret_arena *arena,
                  const unsigned char k_enc[CV_CRYPTO_KEY_LEN],
                  const unsigned char k_auth[CV_CRYPTO_AUTH_KEY_LEN],
                  const unsigned char salt[CV_CRYPTO_SALT_LEN],
                  unsigned int log_n, unsigned int r, unsigned int p,
                  const unsigned char *plain, size_t plain_len,
                  unsigned char **out, size_t *out_len, char *err,
                  size_t err_size);

/* Decrypt a version-5 vault file with the passphrase. Version 5 uses
 * ChaCha20-Poly1305 and stores scrypt logN/r/p; any other format is rejected
 * as CV_CRYPTO_FORMAT. Clients verify K_auth_tag before decrypting and verify
 * enc_tag during decryption. The returned plaintext and key/salt copies are
 * allocated from the arena and wiped on release. */
int cv_decrypt(cv_secret_arena *arena, const char *passphrase,
               size_t passphrase_len, const unsigned char *in, size_t in_len,
               cv_crypto_info *info, unsigned char **plain, size_t *plain_len,
               char *err, size_t err_size);

/* Decrypt a version-5 vault file with K_enc only, as the agent does. The
 * header salt must match expected_salt; enc_tag is verified before any
 * plaintext is returned. info->auth_key is always NULL. Non-v5 formats are
 * rejected. */
int cv_decrypt_v5_key(cv_secret_arena *arena,
                      const unsigned char key[CV_CRYPTO_KEY_LEN],
                      const unsigned char expected_salt[CV_CRYPTO_SALT_LEN],
                      const unsigned char *in, size_t in_len,
                      cv_crypto_info *info, unsigned char **plain,
                      size_t *plain_len, char *err, size_t err_size);

/* HMAC-SHA256 using locked scratch memory from the arena. */
int cv_hmac_sha256(cv_secret_arena *arena, const unsigned char *key,
                   size_t key_len, const unsigned char *msg, size_t msg_len,
                   unsigned char out[32], char *err, size_t err_size);

/* HKDF-SHA256 (single 32-byte output block) using locked scratch memory. */
int cv_hkdf_sha256(cv_secret_arena *arena, const unsigned char *ikm,
                   size_t ikm_len, const unsigned char *salt, size_t salt_len,
                   const unsigned char *info, size_t info_len,
                   unsigned char out[32], char *err, size_t err_size);

/* Overwrite memory in a way the compiler must not elide. */
void cv_cleanse(void *ptr, size_t len);

#ifdef CV_TEST_HOOKS
int cv_test_crypto_decrypt_calls(void);
void cv_test_crypto_decrypt_reset(void);
#endif

#endif
