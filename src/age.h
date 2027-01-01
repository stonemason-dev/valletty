#ifndef CV_AGE_H
#define CV_AGE_H

#include <stddef.h>

#include "secure.h"

#define CV_AGE_DEFAULT_LOG_N 18u

/* Encrypt plain as a standard age v1 binary file using only the scrypt
 * passphrase recipient (r=8, p=1). Output is allocated from arena as
 * ordinary (non-secret) memory and must be freed with cv_secret_arena_free. */
int cv_age_encrypt(cv_secret_arena *arena, const char *passphrase,
                   size_t passphrase_len, unsigned int log_n,
                   const unsigned char *plain, size_t plain_len,
                   unsigned char **out, size_t *out_len, char *err,
                   size_t err_size);

/* Decrypt a binary age v1 file with only an scrypt stanza. Plaintext is
 * allocated from arena and wiped on release; *log_n_out receives the header
 * work factor on success. */
int cv_age_decrypt(cv_secret_arena *arena, const char *passphrase,
                   size_t passphrase_len, const unsigned char *in,
                   size_t in_len, unsigned char **plain, size_t *plain_len,
                   unsigned int *log_n_out, char *err, size_t err_size);

#endif
