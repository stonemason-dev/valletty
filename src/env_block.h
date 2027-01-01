#ifndef CV_ENV_BLOCK_H
#define CV_ENV_BLOCK_H

#include <stddef.h>
#ifdef _WIN32
#include <wchar.h>
#endif

/* Size of a NUL-separated environment block including its final terminator. */
size_t cv_env_block_size(const char *block);

/* Return 1 when a case-insensitive match for NAME= is present. */
int cv_env_block_has(const char *block, const char *name);

/* Required output size for cv_env_block_filter. */
size_t cv_env_block_filter_size(const char *block, const char *name);

/* Copy all entries except case-insensitive matches for NAME= into out.
 * Return 0 on success and -1 when out is too small. */
int cv_env_block_filter(const char *block, const char *name, char *out,
                        size_t out_size);

/* Non-elidable wipe of a full environment block before release. */
void cv_env_block_wipe(char *block);

#ifdef _WIN32
/* UTF-16 environment block helpers using Windows ordinal case-insensitive
 * name comparison. Never mutate an OS-owned block; only wipe owned copies. */
size_t cv_env_block_size_w(const wchar_t *block);
int cv_env_block_has_w(const wchar_t *block, const wchar_t *name);
size_t cv_env_block_filter_size_w(const wchar_t *block, const wchar_t *name);
int cv_env_block_filter_w(const wchar_t *block, const wchar_t *name,
                          wchar_t *out, size_t out_size);
void cv_env_block_wipe_w(wchar_t *block);
#endif

#endif
