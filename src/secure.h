#ifndef CV_SECURE_H
#define CV_SECURE_H

#include <stddef.h>

#define CV_SECRET_ARENA_MAX_SLOTS 256
#define CV_SECRET_ARENA_DEFAULT_LIMIT (160u * 1024u * 1024u)
#define CV_SECRET_ARENA_MAX_LIMIT (256u * 1024u * 1024u)

typedef enum {
    CV_SECRET_SLOT_EMPTY = 0,
    CV_SECRET_SLOT_POOL = 1,
    CV_SECRET_SLOT_MAP = 2
} cv_secret_slot_kind;

typedef struct {
    void *data;
    size_t size;
    size_t map_size;
    int locked;
    cv_secret_slot_kind kind;
} cv_secret_slot;

typedef struct cv_secret_arena {
    cv_secret_slot slots[CV_SECRET_ARENA_MAX_SLOTS];
    size_t live;
    size_t used;
    size_t limit;
    void *pool;
    size_t pool_cap;
    size_t pool_locked;
    size_t pool_top;
    size_t pool_live;
    int degraded;
} cv_secret_arena;

/* Single locked buffer backed by the same locked mapping primitives. */
typedef struct {
    void *data;
    size_t size;
    size_t map_size;
    int locked;
} cv_secure_buf;

/* Allocate a zeroed page-rounded locked buffer; fail closed when locking
 * fails. */
int cv_secure_alloc(cv_secure_buf *buf, size_t size, char *err,
                    size_t err_size);

/* Same as cv_secure_alloc; explicit name for the agent key used to decrypt. */
int cv_secure_alloc_locked(cv_secure_buf *buf, size_t size, char *err,
                           size_t err_size);

/* Cleansed and unmapped, unlocking when the buffer was locked. */
void cv_secure_wipe_free(cv_secure_buf *buf);

void cv_secret_arena_init(cv_secret_arena *arena);
void cv_secret_arena_init_limit(cv_secret_arena *arena, size_t limit);
int cv_secret_arena_alloc_map(cv_secret_arena *arena, size_t size, void **out,
                              size_t *map_size_out, char *err,
                              size_t err_size);
/* Allocate a small secret from the one shared locked arena buffer; fail
 * closed when that buffer cannot be locked. */
int cv_secret_arena_alloc(cv_secret_arena *arena, size_t size, void **out,
                          char *err, size_t err_size);
/* Same strict locked allocation; explicit name for the agent key copy and
 * key-based decryption scratch. */
int cv_secret_arena_alloc_locked(cv_secret_arena *arena, size_t size,
                                 void **out, char *err, size_t err_size);
/* Allocate one of the large secret buffers that may fall back to an ordinary
 * mapping when locking fails; still wiped and released on every path. */
int cv_secret_arena_alloc_fallback(cv_secret_arena *arena, size_t size,
                                   void **out, char *err, size_t err_size);
/* Large wiped workspace (scrypt) whose size is limited by OS allocation, not
 * the arena's small-secret budget. */
int cv_secret_arena_alloc_fallback_unbounded(cv_secret_arena *arena,
                                             size_t size, void **out,
                                             char *err, size_t err_size);
/* Allocate non-secret ciphertext storage outside locked memory; still
 * unmapped on release. */
int cv_secret_arena_alloc_ordinary(cv_secret_arena *arena, size_t size,
                                   void **out, char *err, size_t err_size);
/* Return 0 when ptr was a live allocation and was wiped and released; return
 * -1 for an invalid or double free (fail closed outside test hooks). */
int cv_secret_arena_free(cv_secret_arena *arena, void *ptr);
void cv_secret_arena_release(cv_secret_arena *arena);
size_t cv_secret_arena_used(const cv_secret_arena *arena);
/* Nonzero when at least one large fallback buffer had to use unlocked
 * memory in this arena. */
int cv_secret_arena_degraded(const cv_secret_arena *arena);

/* Lock/unlock an already allocated inherited range (for example the POSIX
 * fork child inheriting K_enc) before it is copied and wiped. */
int cv_secure_lock_range(const void *ptr, size_t len, char *err,
                         size_t err_size);
void cv_secure_unlock_range(const void *ptr, size_t len);

#ifdef CV_TEST_HOOKS
typedef void (*cv_secret_arena_wipe_observer)(const void *ptr, size_t size,
                                              void *ctx);
void cv_secret_arena_set_wipe_observer(cv_secret_arena_wipe_observer fn,
                                       void *ctx);
/* Fail when the next allocation after successful_allocs allocations runs. */
void cv_secret_arena_fail_alloc_after(int successful_allocs);
int cv_secret_arena_invalid_free_count(void);
void cv_secret_arena_reset_invalid_free_count(void);
int cv_test_secure_lock_range_calls(void);
void cv_test_secure_lock_range_reset(void);
#endif

/* Disable core dumps (and make the process non-dumpable on Linux). */
int cv_secure_harden_process(char *err, size_t err_size);

/* Whether VALLETTY_PASSPHRASE is set to a non-empty value without
 * copying its contents. */
int cv_env_passphrase_explicit(void);

/* Copy VALLETTY_PASSPHRASE into out (which must be locked
 * memory), overwrite and unset the variable in this process immediately, and
 * reject CR/LF or overlong values. Returns 0 when copied, 1 when unset/empty,
 * and -1 on error (out wiped). */
int cv_env_take_passphrase(char *out, size_t out_size, char *err,
                           size_t err_size);

#endif
