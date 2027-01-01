#ifndef CV_CRYPTO_BACKEND_H
#define CV_CRYPTO_BACKEND_H

#include <stddef.h>

#include "secure.h"

int cv_be_random(unsigned char *buf, size_t len);

int cv_be_scrypt_log(cv_secret_arena *arena, const char *passphrase,
                     size_t passphrase_len, const unsigned char *salt,
                     size_t salt_len, unsigned char *out, size_t out_len,
                     unsigned int log_n, unsigned int r, unsigned int p,
                     char *err, size_t err_size);

int cv_be_chacha20_poly1305_encrypt(cv_secret_arena *arena,
                                    const unsigned char key[32],
                                    const unsigned char nonce[12],
                                    const unsigned char *aad, size_t aad_len,
                                    const unsigned char *plain,
                                    size_t plain_len, unsigned char *cipher,
                                    unsigned char tag[16], char *err,
                                    size_t err_size);

int cv_be_chacha20_poly1305_decrypt(cv_secret_arena *arena,
                                    const unsigned char key[32],
                                    const unsigned char nonce[12],
                                    const unsigned char *aad, size_t aad_len,
                                    const unsigned char *cipher,
                                    size_t cipher_len,
                                    const unsigned char tag[16],
                                    unsigned char *plain, char *err,
                                    size_t err_size);

int cv_be_chacha20_poly1305_decrypt_locked(cv_secret_arena *arena,
                                           const unsigned char key[32],
                                           const unsigned char nonce[12],
                                           const unsigned char *aad,
                                           size_t aad_len,
                                           const unsigned char *cipher,
                                           size_t cipher_len,
                                           const unsigned char tag[16],
                                           unsigned char *plain, char *err,
                                           size_t err_size);

int cv_be_hmac_sha256(cv_secret_arena *arena, const unsigned char *key,
                      size_t key_len, const unsigned char *msg,
                      size_t msg_len, unsigned char out[32], char *err,
                      size_t err_size);

int cv_be_hkdf_sha256(cv_secret_arena *arena, const unsigned char *ikm,
                      size_t ikm_len, const unsigned char *salt,
                      size_t salt_len, const unsigned char *info,
                      size_t info_len, unsigned char out[32], char *err,
                      size_t err_size);

#endif
