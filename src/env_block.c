#include "env_block.h"

#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

static int env_name_matches(const char *entry, const char *name)
{
    size_t i = 0;

    while (entry[i] != '\0' && entry[i] != '=') {
        char e = entry[i];
        char n = name[i];
        if (n == '\0') {
            return 0;
        }
        if (e >= 'a' && e <= 'z') {
            e = (char)(e - 'a' + 'A');
        }
        if (n >= 'a' && n <= 'z') {
            n = (char)(n - 'a' + 'A');
        }
        if (e != n) {
            return 0;
        }
        i++;
    }
    return entry[i] == '=' && name[i] == '\0';
}

size_t cv_env_block_size(const char *block)
{
    const char *p = block;

    while (*p != '\0') {
        p += strlen(p) + 1;
    }
    return (size_t)(p - block) + 1;
}

int cv_env_block_has(const char *block, const char *name)
{
    const char *p;

    for (p = block; *p != '\0'; p += strlen(p) + 1) {
        if (env_name_matches(p, name)) {
            return 1;
        }
    }
    return 0;
}

size_t cv_env_block_filter_size(const char *block, const char *name)
{
    const char *p;
    size_t total = 0;

    for (p = block; *p != '\0'; p += strlen(p) + 1) {
        if (!env_name_matches(p, name)) {
            total += strlen(p) + 1;
        }
    }
    return total + 2;
}

int cv_env_block_filter(const char *block, const char *name, char *out,
                        size_t out_size)
{
    const char *p;
    char *dst = out;

    if (out == NULL || out_size < cv_env_block_filter_size(block, name)) {
        return -1;
    }
    for (p = block; *p != '\0'; p += strlen(p) + 1) {
        size_t len;
        if (env_name_matches(p, name)) {
            continue;
        }
        len = strlen(p);
        memcpy(dst, p, len + 1);
        dst += len + 1;
    }
    dst[0] = '\0';
    dst[1] = '\0';
    return 0;
}

void cv_env_block_wipe(char *block)
{
    volatile unsigned char *p = (volatile unsigned char *)block;
    size_t len;

    if (block == NULL) {
        return;
    }
    len = cv_env_block_size(block);
    while (len-- > 0) {
        *p++ = 0;
    }
}

#ifdef _WIN32
static int env_name_matches_w(const wchar_t *entry, const wchar_t *name)
{
    size_t entry_len = 0;
    size_t name_len = 0;

    while (entry[entry_len] != L'\0' && entry[entry_len] != L'=') {
        entry_len++;
    }
    while (name[name_len] != L'\0') {
        name_len++;
    }
    if (entry[entry_len] != L'=' || entry_len != name_len) {
        return 0;
    }
    return CompareStringOrdinal(entry, (int)entry_len, name, (int)name_len,
                                TRUE) == CSTR_EQUAL;
}

size_t cv_env_block_size_w(const wchar_t *block)
{
    const wchar_t *p = block;

    while (*p != L'\0') {
        p += wcslen(p) + 1;
    }
    return (size_t)(p - block) + 1;
}

int cv_env_block_has_w(const wchar_t *block, const wchar_t *name)
{
    const wchar_t *p;

    if (block == NULL || name == NULL) {
        return 0;
    }
    for (p = block; *p != L'\0'; p += wcslen(p) + 1) {
        if (env_name_matches_w(p, name)) {
            return 1;
        }
    }
    return 0;
}

size_t cv_env_block_filter_size_w(const wchar_t *block, const wchar_t *name)
{
    const wchar_t *p;
    size_t total = 0;

    if (block == NULL || name == NULL) {
        return 0;
    }
    for (p = block; *p != L'\0'; p += wcslen(p) + 1) {
        if (!env_name_matches_w(p, name)) {
            total += wcslen(p) + 1;
        }
    }
    return total + 2;
}

int cv_env_block_filter_w(const wchar_t *block, const wchar_t *name,
                          wchar_t *out, size_t out_size)
{
    const wchar_t *p;
    wchar_t *dst = out;
    size_t needed;

    if (block == NULL || name == NULL || out == NULL) {
        return -1;
    }
    needed = cv_env_block_filter_size_w(block, name);
    if (out_size < needed) {
        return -1;
    }
    for (p = block; *p != L'\0'; p += wcslen(p) + 1) {
        size_t len;
        if (env_name_matches_w(p, name)) {
            continue;
        }
        len = wcslen(p);
        memcpy(dst, p, (len + 1) * sizeof(wchar_t));
        dst += len + 1;
    }
    dst[0] = L'\0';
    dst[1] = L'\0';
    return 0;
}

void cv_env_block_wipe_w(wchar_t *block)
{
    volatile wchar_t *p = (volatile wchar_t *)block;
    size_t len;

    if (block == NULL) {
        return;
    }
    len = cv_env_block_size_w(block);
    while (len-- > 0) {
        *p++ = 0;
    }
}
#endif
