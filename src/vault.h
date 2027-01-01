#ifndef CV_VAULT_H
#define CV_VAULT_H

#include <stddef.h>

#include "credential.h"

/* Resolve the vault path: --vault, VALLETTY_VAULT, XDG, then ~/.config. */
int cv_vault_default_path(char *out, size_t out_size, char *err,
                          size_t err_size);

/* Create the parent directory (0700 for directories created) if missing. */
int cv_vault_prepare(const char *path, char *err, size_t err_size);

/* Acquire an exclusive lock for a read-modify-write sequence. */
int cv_vault_lock(const char *path, int *lock_fd, char *err, size_t err_size);
void cv_vault_unlock(int lock_fd);

/* Read only the magic/version header safely. Returns the format version (5)
 * or -1 on error. Any other format is rejected as an invalid vault file. */
int cv_vault_peek_version(const char *path, unsigned int *version, char *err,
                          size_t err_size);

/* Load and decrypt a version-5 vault with the passphrase. The client verifies
 * K_auth_tag before decrypting and then verifies enc_tag. Returns 0 on
 * success. Any other format is rejected as an invalid vault file. */
int cv_vault_load(const char *path, const char *passphrase,
                  size_t passphrase_len, cv_vault *vault, char *err,
                  size_t err_size);

/* Like cv_vault_load, but sets *wrong_passphrase to 1 when decryption
 * authentication failed (wrong passphrase or corrupt ciphertext) and 0
 * otherwise. */
int cv_vault_load_status(const char *path, const char *passphrase,
                         size_t passphrase_len, cv_vault *vault,
                         int *wrong_passphrase, char *err, size_t err_size);

/* Encrypt and atomically replace a vault file as version 5 with a fresh salt,
 * fresh nonce, and freshly derived K_enc/K_auth for the same passphrase.
 * Updates the handle's key material only after a successful save; failure
 * leaves the old file and handle keys unchanged. */
int cv_vault_save(const char *path, const char *passphrase,
                  size_t passphrase_len, cv_vault *vault, char *err,
                  size_t err_size);

/* Validate a version-5 vault with the passphrase and return its K_enc and
 * salt identity. key_out and salt_out must point to locked arena memory.
 * migrated_out is always set to 0. */
int cv_vault_unlock_key(const char *path, const char *passphrase,
                        size_t passphrase_len,
                        unsigned char key_out[CV_VAULT_KEY_LEN],
                        unsigned char salt_out[CV_VAULT_SALT_LEN],
                        int *migrated_out, char *err, size_t err_size);

/* Maximum plaintext vault size (also the minimum render buffer size). */
#define CV_VAULT_MAX_PLAIN (1024u * 1024u)

/* Render a loaded vault as canonical vault plaintext into buf. */
int cv_vault_serialize_plaintext(const cv_vault *vault, char *buf, size_t cap,
                                 size_t *out_len);

/* Parse canonical vault plaintext into vault (allocating its entries in the
 * vault arena). The input buffer is modified in place. */
int cv_vault_parse_plaintext(char *text, size_t text_len, cv_vault *vault,
                             char *err, size_t err_size);

/* Validate a version-5 vault passphrase and copy K_enc and salt to the outputs.
 * is_legacy is always set to 0; outputs must point to locked arena memory. */
int cv_vault_inspect_passphrase(const char *path, const char *passphrase,
                                size_t passphrase_len,
                                unsigned char key_out[CV_VAULT_KEY_LEN],
                                unsigned char salt_out[CV_VAULT_SALT_LEN],
                                int *is_legacy, char *err, size_t err_size);

/* Load and decrypt a v5 vault with the agent's K_enc and bound salt identity.
 * Fails if enc_tag does not verify, the stored salt differs, or the format is
 * not v5. */
int cv_vault_load_key(const char *path,
                      const unsigned char key[CV_VAULT_KEY_LEN],
                      const unsigned char salt[CV_VAULT_SALT_LEN],
                      cv_vault *vault, char *err, size_t err_size);

/* Select the unique longest-path match: 0 on selection, 1 on no match,
 * and -1 on an ambiguous tie. */
int cv_vault_select_match(const cv_vault *vault, const cv_entry *request,
                          long *index_out);

/* Find an entry with the exact key, or -1. */
long cv_vault_find(const cv_vault *vault, const cv_entry *key);

/* Insert or replace an entry. Returns 0 on success. */
int cv_vault_put(cv_vault *vault, const cv_entry *entry);

/* Remove the entry at index. */
void cv_vault_remove_at(cv_vault *vault, size_t index);

/* Clear secret material from memory. */
void cv_vault_clear(cv_vault *vault);

#endif
