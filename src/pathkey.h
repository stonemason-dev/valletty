#ifndef CV_PATHKEY_H
#define CV_PATHKEY_H

#include <stddef.h>

/* Resolve an existing path to its canonical absolute form: POSIX realpath
 * or Windows final path with forward slashes and normalized drive case. */
int cv_canonical_path(const char *path, char *out, size_t out_size, char *err,
                      size_t err_size);

/* Encode a canonical absolute path into the vault protocol=file path key. */
int cv_file_path_encode(const char *canonical_path, char *out, size_t out_size,
                        char *err, size_t err_size);

/* Validate a vault protocol=file path key. Optionally return the decoded
 * absolute path. Return 0 when valid. */
int cv_file_path_validate(const char *encoded, char *decoded, size_t decoded_size,
                          char *err, size_t err_size);

/* Return 1 when encoded is a valid canonical protocol=file path key. */
int cv_file_path_key_valid(const char *encoded);

/* Return 1 when path ends with the .age suffix. */
int cv_has_age_suffix(const char *path);

#endif
