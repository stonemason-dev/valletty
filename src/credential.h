#ifndef CV_CREDENTIAL_H
#define CV_CREDENTIAL_H

#include <stddef.h>

#include "secure.h"

#define CV_MAX_PROTOCOL 32
#define CV_MAX_HOST 256
#define CV_MAX_PATH 1024
#define CV_MAX_USERNAME 256
#define CV_MAX_PASSWORD 4096

typedef struct {
    char protocol[CV_MAX_PROTOCOL];
    char host[CV_MAX_HOST];
    char path[CV_MAX_PATH];
    char username[CV_MAX_USERNAME];
    char password[CV_MAX_PASSWORD];
} cv_entry;

#define CV_VAULT_SALT_LEN 16
#define CV_VAULT_KEY_LEN 32
#define CV_VAULT_AUTH_KEY_LEN 32
#define CV_VAULT_MAX_ENTRIES 128

/* The vault handle holds only metadata. Entries, salt, and derived keys live
 * in locked arena memory owned by the handle. key is K_enc; auth_key is K_auth
 * and is NULL for an agent-loaded vault. */
typedef struct {
    cv_entry *entries;
    size_t count;
    unsigned int format_version;
    unsigned int scrypt_log_n;
    unsigned int scrypt_r;
    unsigned int scrypt_p;
    unsigned char *salt;
    unsigned char *key;
    unsigned char *auth_key;
    cv_secret_arena arena;
} cv_vault;

/* Normalize a credential context component. Return 0 on success. */
int cv_normalize_protocol(const char *in, char *out, size_t out_size);
int cv_normalize_host(const char *in, char *out, size_t out_size);
int cv_normalize_path(const char *in, char *out, size_t out_size);

/* Length-delimited variants for protocol buffers without stack copies. */
int cv_normalize_protocol_span(const char *in, size_t in_len, char *out,
                               size_t out_size);
int cv_normalize_host_span(const char *in, size_t in_len, char *out,
                           size_t out_size);
int cv_normalize_path_span(const char *in, size_t in_len, char *out,
                           size_t out_size);

/* Parse an http(s)-style URL into protocol, host, and path. */
int cv_parse_url(const char *url, cv_entry *out, char *err, size_t err_size);

#define CV_HELPER_STATE_MAX 768
#define CV_HELPER_STATE_MAX_INPUT 32
#define CV_HELPER_STATE_DIGEST_LEN 32
#define CV_HELPER_STATE_SALT_LEN 16
#define CV_HELPER_STATE_VERIFIER_LEN 32

typedef struct {
    int state_capable;
    size_t state_count;
    char states[CV_HELPER_STATE_MAX_INPUT][CV_HELPER_STATE_MAX];
} cv_helper_state_input;

typedef struct {
    cv_entry entry;
    cv_helper_state_input helper;
} cv_git_input;

/* Read git credential input from fd or memory into an arena-backed entry. */
int cv_git_read_fd_arena(int fd, cv_secret_arena *arena, cv_entry **out,
                         char *err, size_t err_size);
int cv_git_read_mem_arena(const unsigned char *data, size_t len,
                          cv_secret_arena *arena, cv_entry **out, char *err,
                          size_t err_size);

/* Extended parser that also captures capability[]=state and state[] tokens. */
int cv_git_read_fd_arena_input(int fd, cv_secret_arena *arena,
                               cv_git_input **out, char *err,
                               size_t err_size);
int cv_git_read_mem_arena_input(const unsigned char *data, size_t len,
                                cv_secret_arena *arena, cv_git_input **out,
                                char *err, size_t err_size);

/* Format a bounded helper state token into an arena allocation. For matched
 * state username/password are the returned credential; for no-match state
 * only username (which may be empty) is recorded. */
int cv_helper_state_format(cv_secret_arena *arena, const cv_entry *request,
                           const char *username, int matched,
                           const char *password, char **token_out, char *err,
                           size_t err_size);

/* Return 1 when a captured state token proves the store request an exact
 * no-op, 0 when no valid matched token matches (fallback), and -1 on internal
 * error. */
int cv_helper_state_store_noop(cv_secret_arena *arena,
                               const cv_helper_state_input *states,
                               const cv_entry *request, char *err,
                               size_t err_size);

/* Return 1 when a captured no-match state token proves the erase request a
 * no-op, 0 when no valid token matches (fallback), and -1 on internal
 * error. */
int cv_helper_state_erase_noop(cv_secret_arena *arena,
                               const cv_helper_state_input *states,
                               const cv_entry *request, char *err,
                               size_t err_size);

/* Resolve a valid matched state token for erase to the exact entry whose
 * username and password verifier match the token, rather than re-selecting a
 * newer longer-path entry. Return 1 with *index_out set, 0 when no valid
 * matched token applies (use normal selection), and -1 on error or when the
 * token's selected credential no longer uniquely matches the vault. */
int cv_helper_state_erase_lookup(cv_secret_arena *arena,
                                 const cv_helper_state_input *states,
                                 const cv_entry *request,
                                 const cv_vault *vault, long *index_out,
                                 char *err, size_t err_size);

/* Whether an entry path covers a requested path at a segment boundary. */
int cv_path_matches(const char *entry_path, const char *request_path);

/* Exact identity of an entry: protocol, host, path, and username. */
int cv_same_key(const cv_entry *a, const cv_entry *b);

/* Return 1 when the entry can satisfy the request, 0 otherwise. */
int cv_entry_matches(const cv_entry *entry, const cv_entry *request);

/* Validate that a field contains no NUL, CR, or LF. */
int cv_field_clean(const char *value);

void cv_entry_clean(cv_entry *entry);

/* qsort comparator ordering entries by protocol, host, path, username. */
int cv_entry_ptr_compare(const void *a, const void *b);

#endif
