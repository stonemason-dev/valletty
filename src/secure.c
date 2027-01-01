#ifndef _WIN32
#define _DEFAULT_SOURCE
#endif
#include "secure.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <errno.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif
#endif

#ifdef CV_TEST_HOOKS
static cv_secret_arena_wipe_observer wipe_observer;
static void *wipe_observer_ctx;
static int alloc_fail_after = -1;
static int invalid_free_count;
static int test_lock_range_calls;

void cv_secret_arena_set_wipe_observer(cv_secret_arena_wipe_observer fn,
                                       void *ctx)
{
    wipe_observer = fn;
    wipe_observer_ctx = ctx;
}

void cv_secret_arena_fail_alloc_after(int successful_allocs)
{
    alloc_fail_after = successful_allocs;
}

int cv_secret_arena_invalid_free_count(void)
{
    return invalid_free_count;
}

void cv_secret_arena_reset_invalid_free_count(void)
{
    invalid_free_count = 0;
}

int cv_test_secure_lock_range_calls(void)
{
    return test_lock_range_calls;
}

void cv_test_secure_lock_range_reset(void)
{
    test_lock_range_calls = 0;
}
#endif

static void set_err(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;

    if (err == NULL || err_size == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static void notify_wipe(const void *ptr, size_t size)
{
#ifdef CV_TEST_HOOKS
    if (wipe_observer != NULL) {
        wipe_observer(ptr, size, wipe_observer_ctx);
    }
#else
    (void)ptr;
    (void)size;
#endif
}

#ifdef _WIN32

#define CV_WIN_WORKING_SET_OVERHEAD (1024u * 1024u)

static size_t win_locked_bytes;

static int ensure_working_set(size_t map_size, char *err, size_t err_size)
{
    SIZE_T min_size = 0;
    SIZE_T max_size = 0;
    SIZE_T desired;
    SIZE_T new_max;
    size_t required;

    if (win_locked_bytes > SIZE_MAX - map_size) {
        set_err(err, err_size,
                "cannot lock memory; working-set limit overflow");
        return -1;
    }
    required = win_locked_bytes + map_size;
    if (required > SIZE_MAX - CV_WIN_WORKING_SET_OVERHEAD) {
        set_err(err, err_size,
                "cannot lock memory; working-set limit overflow");
        return -1;
    }
    desired = (SIZE_T)(required + CV_WIN_WORKING_SET_OVERHEAD);
    if (!GetProcessWorkingSetSize(GetCurrentProcess(), &min_size, &max_size)) {
        DWORD saved = GetLastError();
        set_err(err, err_size,
                "cannot lock memory (GetProcessWorkingSetSize error %lu); "
                "raise the working-set limit",
                (unsigned long)saved);
        return -1;
    }
    if (min_size >= desired) {
        return 0;
    }
    new_max = max_size > desired ? max_size : desired;
    if (!SetProcessWorkingSetSize(GetCurrentProcess(), desired, new_max)) {
        DWORD saved = GetLastError();
        set_err(err, err_size,
                "cannot lock memory (SetProcessWorkingSetSize error %lu); "
                "raise the working-set limit",
                (unsigned long)saved);
        return -1;
    }
    return 0;
}

static int locked_map(size_t size, void **out, size_t *map_size_out,
                      int *lock_failed_out, char *err, size_t err_size)
{
    SYSTEM_INFO info;
    size_t page_size;
    size_t map_size;
    void *ptr;

    if (lock_failed_out != NULL) {
        *lock_failed_out = 0;
    }
    if (out == NULL || map_size_out == NULL || size == 0) {
        set_err(err, err_size, "invalid secure buffer request");
        return -1;
    }
    *out = NULL;
    *map_size_out = 0;
    GetSystemInfo(&info);
    page_size = (size_t)info.dwPageSize;
    if (page_size == 0) {
        set_err(err, err_size, "cannot determine page size");
        return -1;
    }
    if (size > SIZE_MAX - (page_size - 1)) {
        set_err(err, err_size, "secure buffer size is too large");
        return -1;
    }
    map_size = ((size + page_size - 1) / page_size) * page_size;
    ptr = VirtualAlloc(NULL, map_size, MEM_COMMIT | MEM_RESERVE,
                       PAGE_READWRITE);
    if (ptr == NULL) {
        set_err(err, err_size, "cannot allocate secure memory");
        return -1;
    }
    if (ensure_working_set(map_size, err, err_size) != 0) {
        cv_cleanse(ptr, map_size);
        (void)VirtualFree(ptr, 0, MEM_RELEASE);
        if (lock_failed_out != NULL) {
            *lock_failed_out = 1;
        }
        return -1;
    }
    if (!VirtualLock(ptr, map_size)) {
        DWORD saved = GetLastError();
        cv_cleanse(ptr, map_size);
        (void)VirtualFree(ptr, 0, MEM_RELEASE);
        if (lock_failed_out != NULL) {
            *lock_failed_out = 1;
        }
        set_err(err, err_size,
                "cannot lock memory (VirtualLock error %lu); raise the "
                "working-set limit",
                (unsigned long)saved);
        return -1;
    }
    win_locked_bytes += map_size;
    *out = ptr;
    *map_size_out = map_size;
    return 0;
}

static int ordinary_map(size_t size, void **out, size_t *map_size_out,
                        char *err, size_t err_size)
{
    SYSTEM_INFO info;
    size_t page_size;
    size_t map_size;
    void *ptr;

    if (out == NULL || map_size_out == NULL || size == 0) {
        set_err(err, err_size, "invalid secure buffer request");
        return -1;
    }
    *out = NULL;
    *map_size_out = 0;
    GetSystemInfo(&info);
    page_size = (size_t)info.dwPageSize;
    if (page_size == 0) {
        set_err(err, err_size, "cannot determine page size");
        return -1;
    }
    if (size > SIZE_MAX - (page_size - 1)) {
        set_err(err, err_size, "secure buffer size is too large");
        return -1;
    }
    map_size = ((size + page_size - 1) / page_size) * page_size;
    ptr = VirtualAlloc(NULL, map_size, MEM_COMMIT | MEM_RESERVE,
                       PAGE_READWRITE);
    if (ptr == NULL) {
        set_err(err, err_size, "cannot allocate secure memory");
        return -1;
    }
    *out = ptr;
    *map_size_out = map_size;
    return 0;
}

static void unmap_mapping(void *ptr, size_t map_size, int locked)
{
    if (ptr == NULL) {
        return;
    }
    cv_cleanse(ptr, map_size);
    notify_wipe(ptr, map_size);
    if (locked) {
        (void)VirtualUnlock(ptr, map_size);
        if (win_locked_bytes >= map_size) {
            win_locked_bytes -= map_size;
        } else {
            win_locked_bytes = 0;
        }
    }
    (void)VirtualFree(ptr, 0, MEM_RELEASE);
}

static size_t secure_page_size(void)
{
    SYSTEM_INFO info;

    GetSystemInfo(&info);
    return (size_t)info.dwPageSize;
}

static int pool_reserve(size_t cap, void **out, char *err, size_t err_size)
{
    void *ptr = VirtualAlloc(NULL, cap, MEM_RESERVE, PAGE_READWRITE);

    *out = NULL;
    if (ptr == NULL) {
        set_err(err, err_size, "cannot allocate secure arena: error %lu",
                (unsigned long)GetLastError());
        return -1;
    }
    *out = ptr;
    return 0;
}

static int pool_lock_range(void *base, size_t offset, size_t len, char *err,
                           size_t err_size)
{
    void *ptr;
    DWORD saved;

    if (len == 0) {
        return 0;
    }
    if (ensure_working_set(len, err, err_size) != 0) {
        return -1;
    }
    ptr = (unsigned char *)base + offset;
    if (VirtualAlloc(ptr, len, MEM_COMMIT, PAGE_READWRITE) == NULL) {
        saved = GetLastError();
        set_err(err, err_size,
                "cannot allocate secure arena page (error %lu)",
                (unsigned long)saved);
        return -1;
    }
    if (!VirtualLock(ptr, len)) {
        saved = GetLastError();
        (void)VirtualFree(ptr, len, MEM_DECOMMIT);
        set_err(err, err_size,
                "cannot lock memory (VirtualLock error %lu); raise the "
                "working-set limit",
                (unsigned long)saved);
        return -1;
    }
    win_locked_bytes += len;
    return 0;
}

static void pool_unlock_range(void *base, size_t offset, size_t len)
{
    void *ptr;

    if (len == 0) {
        return;
    }
    ptr = (unsigned char *)base + offset;
    (void)VirtualUnlock(ptr, len);
    (void)VirtualFree(ptr, len, MEM_DECOMMIT);
    if (win_locked_bytes >= len) {
        win_locked_bytes -= len;
    } else {
        win_locked_bytes = 0;
    }
}

static void pool_release(void *base, size_t cap)
{
    (void)cap;
    if (base != NULL) {
        (void)VirtualFree(base, 0, MEM_RELEASE);
    }
}

int cv_secure_harden_process(char *err, size_t err_size)
{
    (void)err;
    (void)err_size;
    (void)SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX |
                       SEM_NOOPENFILEERRORBOX);
    return 0;
}

#else

static int locked_map(size_t size, void **out, size_t *map_size_out,
                      int *lock_failed_out, char *err, size_t err_size)
{
    long page_size;
    size_t map_size;
    void *ptr;

    if (lock_failed_out != NULL) {
        *lock_failed_out = 0;
    }
    if (out == NULL || map_size_out == NULL || size == 0) {
        set_err(err, err_size, "invalid secure buffer request");
        return -1;
    }
    *out = NULL;
    *map_size_out = 0;
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        set_err(err, err_size, "cannot determine page size");
        return -1;
    }
    if (size > SIZE_MAX - ((size_t)page_size - 1)) {
        set_err(err, err_size, "secure buffer size is too large");
        return -1;
    }
    map_size = ((size + (size_t)page_size - 1) / (size_t)page_size) *
               (size_t)page_size;
    ptr = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) {
        set_err(err, err_size, "cannot allocate secure memory: %s",
                strerror(errno));
        return -1;
    }
    if (mlock(ptr, map_size) != 0) {
        int saved = errno;
        cv_cleanse(ptr, map_size);
        (void)munmap(ptr, map_size);
        if (lock_failed_out != NULL) {
            *lock_failed_out = 1;
        }
        if (saved == EPERM || saved == ENOMEM || saved == EAGAIN) {
            set_err(err, err_size,
                    "cannot lock memory (mlock): %s; raise RLIMIT_MEMLOCK "
                    "(ulimit -l)",
                    strerror(saved));
        } else {
            set_err(err, err_size, "cannot lock memory (mlock): %s",
                    strerror(saved));
        }
        return -1;
    }
#ifdef MADV_DONTDUMP
    (void)madvise(ptr, map_size, MADV_DONTDUMP);
#endif
    *out = ptr;
    *map_size_out = map_size;
    return 0;
}

static int ordinary_map(size_t size, void **out, size_t *map_size_out,
                        char *err, size_t err_size)
{
    long page_size;
    size_t map_size;
    void *ptr;

    if (out == NULL || map_size_out == NULL || size == 0) {
        set_err(err, err_size, "invalid secure buffer request");
        return -1;
    }
    *out = NULL;
    *map_size_out = 0;
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        set_err(err, err_size, "cannot determine page size");
        return -1;
    }
    if (size > SIZE_MAX - ((size_t)page_size - 1)) {
        set_err(err, err_size, "secure buffer size is too large");
        return -1;
    }
    map_size = ((size + (size_t)page_size - 1) / (size_t)page_size) *
               (size_t)page_size;
    ptr = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) {
        set_err(err, err_size, "cannot allocate secure memory: %s",
                strerror(errno));
        return -1;
    }
#ifdef MADV_DONTDUMP
    (void)madvise(ptr, map_size, MADV_DONTDUMP);
#endif
    *out = ptr;
    *map_size_out = map_size;
    return 0;
}

static void unmap_mapping(void *ptr, size_t map_size, int locked)
{
    if (ptr == NULL) {
        return;
    }
    cv_cleanse(ptr, map_size);
    notify_wipe(ptr, map_size);
    if (locked) {
        (void)munlock(ptr, map_size);
    }
    (void)munmap(ptr, map_size);
}

static size_t secure_page_size(void)
{
    long page_size = sysconf(_SC_PAGESIZE);

    return page_size > 0 ? (size_t)page_size : 0;
}

static int pool_reserve(size_t cap, void **out, char *err, size_t err_size)
{
    void *ptr = mmap(NULL, cap, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    *out = NULL;
    if (ptr == MAP_FAILED) {
        set_err(err, err_size, "cannot allocate secure arena: %s",
                strerror(errno));
        return -1;
    }
#ifdef MADV_DONTDUMP
    (void)madvise(ptr, cap, MADV_DONTDUMP);
#endif
    *out = ptr;
    return 0;
}

static int pool_lock_range(void *base, size_t offset, size_t len, char *err,
                           size_t err_size)
{
    void *ptr;
    int saved;

    if (len == 0) {
        return 0;
    }
    ptr = (unsigned char *)base + offset;
    if (mlock(ptr, len) != 0) {
        saved = errno;
        if (saved == EPERM || saved == ENOMEM || saved == EAGAIN) {
            set_err(err, err_size,
                    "cannot lock memory (mlock): %s; raise RLIMIT_MEMLOCK "
                    "(ulimit -l)",
                    strerror(saved));
        } else {
            set_err(err, err_size, "cannot lock memory (mlock): %s",
                    strerror(saved));
        }
        return -1;
    }
    return 0;
}

static void pool_unlock_range(void *base, size_t offset, size_t len)
{
    if (len != 0) {
        (void)munlock((unsigned char *)base + offset, len);
    }
}

static void pool_release(void *base, size_t cap)
{
    if (base != NULL) {
        (void)munmap(base, cap);
    }
}

int cv_secure_harden_process(char *err, size_t err_size)
{
    struct rlimit limit;

    limit.rlim_cur = 0;
    limit.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &limit) != 0) {
        int saved = errno;
        set_err(err, err_size, "cannot disable core dumps (RLIMIT_CORE): %s",
                strerror(saved));
        return -1;
    }
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        int saved = errno;
        set_err(err, err_size,
                "cannot disable core dumps (PR_SET_DUMPABLE): %s",
                strerror(saved));
        return -1;
    }
#endif
    return 0;
}

#endif

static int secure_alloc_common(cv_secure_buf *buf, size_t size,
                               int allow_unlocked_fallback, char *err,
                               size_t err_size)
{
    void *ptr = NULL;
    size_t map_size = 0;
    int locked = 1;

    if (buf == NULL) {
        set_err(err, err_size, "invalid secure buffer request");
        return -1;
    }
    memset(buf, 0, sizeof(*buf));
    if (allow_unlocked_fallback) {
        int lock_failed = 0;

        if (locked_map(size, &ptr, &map_size, &lock_failed, err,
                       err_size) != 0) {
            if (!lock_failed ||
                ordinary_map(size, &ptr, &map_size, err, err_size) != 0) {
                return -1;
            }
            locked = 0;
            if (err != NULL && err_size > 0) {
                err[0] = '\0';
            }
        }
    } else if (locked_map(size, &ptr, &map_size, NULL, err, err_size) != 0) {
        return -1;
    }
    buf->data = ptr;
    buf->size = size;
    buf->map_size = map_size;
    buf->locked = locked;
    return 0;
}

int cv_secure_alloc(cv_secure_buf *buf, size_t size, char *err,
                    size_t err_size)
{
    return secure_alloc_common(buf, size, 0, err, err_size);
}

int cv_secure_alloc_locked(cv_secure_buf *buf, size_t size, char *err,
                           size_t err_size)
{
    return secure_alloc_common(buf, size, 0, err, err_size);
}

void cv_secure_wipe_free(cv_secure_buf *buf)
{
    if (buf == NULL) {
        return;
    }
    if (buf->data != NULL) {
        unmap_mapping(buf->data, buf->map_size, buf->locked);
    }
    memset(buf, 0, sizeof(*buf));
}

#ifndef _WIN32
extern char **environ;
#endif

int cv_env_passphrase_explicit(void)
{
    static const char name[] = "VALLETTY_PASSPHRASE";
#ifdef _WIN32
    DWORD needed = GetEnvironmentVariableA(name, NULL, 0);
    if (needed == 0) {
        return 0;
    }
    return needed > 1 ? 1 : 0;
#else
    const char *env = getenv(name);
    return env != NULL && env[0] != '\0' ? 1 : 0;
#endif
}

int cv_env_take_passphrase(char *out, size_t out_size, char *err,
                           size_t err_size)
{
    static const char name[] = "VALLETTY_PASSPHRASE";
#ifdef _WIN32
    DWORD needed;
    DWORD got = 0;

    if (out == NULL || out_size == 0 || out_size > 0xffffffffUL) {
        set_err(err, err_size, "invalid passphrase environment buffer");
        return -1;
    }
    out[0] = '\0';
    needed = GetEnvironmentVariableA(name, NULL, 0);
    if (needed == 0) {
        if (GetLastError() == ERROR_ENVVAR_NOT_FOUND) {
            return 1;
        }
        set_err(err, err_size,
                "cannot read VALLETTY_PASSPHRASE from "
                "environment");
        return -1;
    }
    if (needed > 1) {
        if ((size_t)needed > out_size) {
            out[0] = '\0';
        } else {
            got = GetEnvironmentVariableA(name, out, (DWORD)out_size);
            if (got == 0 || got >= out_size) {
                cv_cleanse(out, out_size);
                set_err(err, err_size,
                        "cannot read VALLETTY_PASSPHRASE from "
                        "environment");
                return -1;
            }
        }
    }
    if (!SetEnvironmentVariableA(name, "") ||
        !SetEnvironmentVariableA(name, NULL) ||
        GetEnvironmentVariableA(name, NULL, 0) != 0) {
        cv_cleanse(out, out_size);
        set_err(err, err_size,
                "cannot remove VALLETTY_PASSPHRASE from "
                "environment");
        return -1;
    }
    if (needed <= 1) {
        return 1;
    }
    if ((size_t)needed > out_size) {
        cv_cleanse(out, out_size);
        set_err(err, err_size, "passphrase is too long");
        return -1;
    }
    {
        size_t len = strlen(out);
        for (size_t i = 0; i < len; i++) {
            if (out[i] == '\r' || out[i] == '\n') {
                cv_cleanse(out, out_size);
                set_err(err, err_size,
                        "invalid passphrase: contains CR or LF");
                return -1;
            }
        }
    }
    return 0;
#else
    const char *env;
    size_t len;
    size_t copy_len;
    int unset_rc;

    if (out == NULL || out_size == 0) {
        set_err(err, err_size, "invalid passphrase environment buffer");
        return -1;
    }
    out[0] = '\0';
    env = getenv(name);
    if (env == NULL || env[0] == '\0') {
        return 1;
    }
    len = strlen(env);
    copy_len = len < out_size - 1 ? len : out_size - 1;
    memcpy(out, env, copy_len);
    out[copy_len] = '\0';
    for (char **entry = environ; entry != NULL && *entry != NULL; entry++) {
        size_t name_len = sizeof(name) - 1;
        if (strncmp(*entry, name, name_len) == 0 && (*entry)[name_len] == '=') {
            char *value = *entry + name_len + 1;
            cv_cleanse(value, strlen(value));
        }
    }
    unset_rc = unsetenv(name);
    if (unset_rc != 0 || getenv(name) != NULL) {
        cv_cleanse(out, out_size);
        set_err(err, err_size,
                "cannot remove VALLETTY_PASSPHRASE from "
                "environment");
        return -1;
    }
    if (len >= out_size) {
        cv_cleanse(out, out_size);
        set_err(err, err_size, "passphrase is too long");
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        if (out[i] == '\r' || out[i] == '\n') {
            cv_cleanse(out, out_size);
            set_err(err, err_size,
                    "invalid passphrase: contains CR or LF");
            return -1;
        }
    }
    return 0;
#endif
}

int cv_secure_lock_range(const void *ptr, size_t len, char *err,
                         size_t err_size)
{
#ifdef _WIN32
    if (ptr == NULL || len == 0) {
        set_err(err, err_size, "invalid memory lock range");
        return -1;
    }
#ifdef CV_TEST_HOOKS
    test_lock_range_calls++;
#endif
    if (!VirtualLock((LPVOID)ptr, len)) {
        set_err(err, err_size,
                "cannot lock inherited memory (VirtualLock error %lu); raise "
                "the working-set limit",
                (unsigned long)GetLastError());
        return -1;
    }
    return 0;
#else
    long page_size;
    uintptr_t start;
    uintptr_t end;
    size_t range_len;
    int saved;

    if (ptr == NULL || len == 0) {
        set_err(err, err_size, "invalid memory lock range");
        return -1;
    }
    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        set_err(err, err_size, "cannot determine page size");
        return -1;
    }
    start = (uintptr_t)ptr & ~((uintptr_t)page_size - 1u);
    if ((uintptr_t)ptr > UINTPTR_MAX - len ||
        (uintptr_t)ptr + len > UINTPTR_MAX - ((size_t)page_size - 1u)) {
        set_err(err, err_size, "memory lock range is too large");
        return -1;
    }
    end = ((uintptr_t)ptr + len + (size_t)page_size - 1u) &
          ~((uintptr_t)page_size - 1u);
    range_len = (size_t)(end - start);
#ifdef CV_TEST_HOOKS
    test_lock_range_calls++;
#endif
    if (mlock((const void *)start, range_len) != 0) {
        saved = errno;
        if (saved == EPERM || saved == ENOMEM || saved == EAGAIN) {
            set_err(err, err_size,
                    "cannot lock inherited memory (mlock): %s; raise "
                    "RLIMIT_MEMLOCK (ulimit -l)",
                    strerror(saved));
        } else {
            set_err(err, err_size,
                    "cannot lock inherited memory (mlock): %s",
                    strerror(saved));
        }
        return -1;
    }
    return 0;
#endif
}

void cv_secure_unlock_range(const void *ptr, size_t len)
{
    if (ptr == NULL || len == 0) {
        return;
    }
#ifdef _WIN32
    (void)VirtualUnlock((LPVOID)ptr, len);
#else
    long page_size = sysconf(_SC_PAGESIZE);
    uintptr_t start;
    uintptr_t end;

    if (page_size <= 0) {
        return;
    }
    start = (uintptr_t)ptr & ~((uintptr_t)page_size - 1u);
    if ((uintptr_t)ptr > UINTPTR_MAX - len) {
        return;
    }
    end = ((uintptr_t)ptr + len + (size_t)page_size - 1u) &
          ~((uintptr_t)page_size - 1u);
    (void)munlock((const void *)start, (size_t)(end - start));
#endif
}

void cv_secret_arena_init(cv_secret_arena *arena)
{
    if (arena == NULL) {
        return;
    }
    memset(arena, 0, sizeof(*arena));
    arena->limit = CV_SECRET_ARENA_DEFAULT_LIMIT;
}

void cv_secret_arena_init_limit(cv_secret_arena *arena, size_t limit)
{
    if (arena == NULL) {
        return;
    }
    memset(arena, 0, sizeof(*arena));
    if (limit == 0 || limit > CV_SECRET_ARENA_MAX_LIMIT) {
        limit = CV_SECRET_ARENA_DEFAULT_LIMIT;
    }
    arena->limit = limit;
}

#define CV_SECRET_POOL_ALIGN 16u

static int align_up_checked(size_t value, size_t align, size_t *out)
{
    if (align == 0 || (align & (align - 1)) != 0) {
        return -1;
    }
    if (value > SIZE_MAX - (align - 1)) {
        return -1;
    }
    *out = (value + (align - 1)) & ~(align - 1);
    return 0;
}

static size_t find_empty_slot(const cv_secret_arena *arena)
{
    for (size_t i = 0; i < CV_SECRET_ARENA_MAX_SLOTS; i++) {
        if (arena->slots[i].kind == CV_SECRET_SLOT_EMPTY) {
            return i;
        }
    }
    return CV_SECRET_ARENA_MAX_SLOTS;
}

static int test_alloc_gate(char *err, size_t err_size)
{
#ifdef CV_TEST_HOOKS
    if (alloc_fail_after >= 0) {
        if (alloc_fail_after == 0) {
            alloc_fail_after = -1;
            set_err(err, err_size, "injected secret arena allocation failure");
            return -1;
        }
        alloc_fail_after--;
    }
#else
    (void)err;
    (void)err_size;
#endif
    return 0;
}

static void set_arena_limit_err(cv_secret_arena *arena, char *err,
                                size_t err_size)
{
    set_err(err, err_size,
            "secret arena limit exceeded (%zu bytes); cannot lock secrets "
            "(RLIMIT_MEMLOCK/working-set limit)",
            arena->limit);
}

static int pool_alloc(cv_secret_arena *arena, size_t size, void **out,
                      size_t *map_size_out, char *err, size_t err_size)
{
    size_t slot;
    size_t aligned;
    size_t page;
    size_t cap = 0;
    size_t off = 0;
    size_t end = 0;
    size_t new_locked;
    size_t delta;
    int found = 0;

    if (map_size_out != NULL) {
        *map_size_out = 0;
    }
    if (out == NULL) {
        set_err(err, err_size, "invalid secret arena allocation");
        return -1;
    }
    *out = NULL;
    if (arena == NULL || size == 0) {
        set_err(err, err_size, "invalid secret arena allocation");
        return -1;
    }
    if (arena->limit == 0) {
        arena->limit = CV_SECRET_ARENA_DEFAULT_LIMIT;
    }
    slot = find_empty_slot(arena);
    if (slot == CV_SECRET_ARENA_MAX_SLOTS) {
        set_err(err, err_size,
                "secret arena is full; too many secret allocations");
        return -1;
    }
    if (align_up_checked(size, CV_SECRET_POOL_ALIGN, &aligned) != 0) {
        set_err(err, err_size, "secure buffer size is too large");
        return -1;
    }
    if (test_alloc_gate(err, err_size) != 0) {
        return -1;
    }
    page = secure_page_size();
    if (page == 0) {
        set_err(err, err_size, "cannot determine page size");
        return -1;
    }

    if (arena->pool == NULL) {
        if (align_up_checked(arena->limit, page, &cap) != 0) {
            set_err(err, err_size, "secret arena limit is too large");
            return -1;
        }
        off = 0;
        end = aligned;
    } else {
        size_t cand = 0;

        while (cand <= arena->pool_top &&
               aligned <= arena->pool_top - cand) {
            size_t conflict_end = 0;

            for (size_t i = 0; i < CV_SECRET_ARENA_MAX_SLOTS; i++) {
                cv_secret_slot *s = &arena->slots[i];
                size_t s_off;
                size_t s_end;

                if (s->kind != CV_SECRET_SLOT_POOL) {
                    continue;
                }
                s_off = (size_t)((unsigned char *)s->data -
                                 (unsigned char *)arena->pool);
                s_end = s_off + s->size;
                if (s_off < cand + aligned && s_end > cand) {
                    if (s_end > conflict_end) {
                        conflict_end = s_end;
                    }
                }
            }
            if (conflict_end == 0) {
                off = cand;
                found = 1;
                break;
            }
            if (conflict_end <= cand) {
                break;
            }
            cand = conflict_end;
        }
        if (found) {
            end = off + aligned;
        } else {
            if (arena->pool_top > SIZE_MAX - aligned) {
                set_err(err, err_size, "secure buffer size is too large");
                return -1;
            }
            off = arena->pool_top;
            end = off + aligned;
        }
        cap = arena->pool_cap;
    }
    if (end > cap) {
        set_arena_limit_err(arena, err, err_size);
        return -1;
    }
    if (align_up_checked(end, page, &new_locked) != 0) {
        set_err(err, err_size, "secure buffer size is too large");
        return -1;
    }
    delta = new_locked > arena->pool_locked
                ? new_locked - arena->pool_locked
                : 0;
    if (new_locked > arena->limit || delta > arena->limit ||
        arena->used > arena->limit - delta) {
        set_arena_limit_err(arena, err, err_size);
        return -1;
    }
    if (arena->pool == NULL) {
        if (pool_reserve(cap, &arena->pool, err, err_size) != 0) {
            return -1;
        }
        arena->pool_cap = cap;
    }
    if (delta != 0) {
        if (pool_lock_range(arena->pool, arena->pool_locked, delta, err,
                            err_size) != 0) {
            if (arena->pool_live == 0 && arena->pool_locked == 0) {
                pool_release(arena->pool, arena->pool_cap);
                arena->pool = NULL;
                arena->pool_cap = 0;
            }
            return -1;
        }
        arena->pool_locked = new_locked;
        arena->used += delta;
    }
    arena->slots[slot].data = (unsigned char *)arena->pool + off;
    arena->slots[slot].size = aligned;
    arena->slots[slot].map_size = 0;
    arena->slots[slot].locked = 1;
    arena->slots[slot].kind = CV_SECRET_SLOT_POOL;
    if (end > arena->pool_top) {
        arena->pool_top = end;
    }
    arena->pool_live++;
    arena->live++;
    *out = arena->slots[slot].data;
    if (map_size_out != NULL) {
        *map_size_out = arena->pool_locked;
    }
    return 0;
}

static int map_alloc(cv_secret_arena *arena, size_t size, void **out,
                     size_t *map_size_out, int allow_fallback,
                     int try_locked_when_fallback, int ignore_limit, char *err,
                     size_t err_size)
{
    size_t map_size = 0;
    void *ptr = NULL;
    size_t slot;
    int locked = 0;

    if (map_size_out != NULL) {
        *map_size_out = 0;
    }
    if (out == NULL) {
        set_err(err, err_size, "invalid secret arena allocation");
        return -1;
    }
    *out = NULL;
    if (arena == NULL || size == 0) {
        set_err(err, err_size, "invalid secret arena allocation");
        return -1;
    }
    if (arena->limit == 0) {
        arena->limit = CV_SECRET_ARENA_DEFAULT_LIMIT;
    }
    slot = find_empty_slot(arena);
    if (slot == CV_SECRET_ARENA_MAX_SLOTS) {
        set_err(err, err_size,
                "secret arena is full; too many secret allocations");
        return -1;
    }
    if (!ignore_limit &&
        (size > arena->limit || arena->used > arena->limit - size)) {
        set_arena_limit_err(arena, err, err_size);
        return -1;
    }
    if (test_alloc_gate(err, err_size) != 0) {
        return -1;
    }
    if (!allow_fallback) {
        if (ordinary_map(size, &ptr, &map_size, err, err_size) != 0) {
            return -1;
        }
    } else if (try_locked_when_fallback) {
        int lock_failed = 0;

        if (locked_map(size, &ptr, &map_size, &lock_failed, err,
                       err_size) != 0) {
            if (!lock_failed ||
                ordinary_map(size, &ptr, &map_size, err, err_size) != 0) {
                return -1;
            }
            locked = 0;
            arena->degraded = 1;
            if (err != NULL && err_size > 0) {
                err[0] = '\0';
            }
        } else {
            locked = 1;
        }
    } else {
        if (ordinary_map(size, &ptr, &map_size, err, err_size) != 0) {
            return -1;
        }
    }
    if (!ignore_limit &&
        (map_size > arena->limit || arena->used > arena->limit - map_size)) {
        /* The page-rounded size crossed the configured arena bound. */
        unmap_mapping(ptr, map_size, locked);
        set_arena_limit_err(arena, err, err_size);
        return -1;
    }
    if (arena->used > SIZE_MAX - map_size) {
        unmap_mapping(ptr, map_size, locked);
        set_err(err, err_size, "secret arena accounting overflow");
        return -1;
    }
    arena->slots[slot].data = ptr;
    arena->slots[slot].size = size;
    arena->slots[slot].map_size = map_size;
    arena->slots[slot].locked = locked;
    arena->slots[slot].kind = CV_SECRET_SLOT_MAP;
    arena->live++;
    arena->used += map_size;
    *out = ptr;
    if (map_size_out != NULL) {
        *map_size_out = map_size;
    }
    return 0;
}

int cv_secret_arena_alloc_map(cv_secret_arena *arena, size_t size, void **out,
                              size_t *map_size_out, char *err,
                              size_t err_size)
{
    return pool_alloc(arena, size, out, map_size_out, err, err_size);
}

int cv_secret_arena_alloc(cv_secret_arena *arena, size_t size, void **out,
                          char *err, size_t err_size)
{
    return pool_alloc(arena, size, out, NULL, err, err_size);
}

int cv_secret_arena_alloc_locked(cv_secret_arena *arena, size_t size,
                                 void **out, char *err, size_t err_size)
{
    return pool_alloc(arena, size, out, NULL, err, err_size);
}

int cv_secret_arena_alloc_fallback(cv_secret_arena *arena, size_t size,
                                   void **out, char *err, size_t err_size)
{
    return map_alloc(arena, size, out, NULL, 1, 1, 0, err, err_size);
}

int cv_secret_arena_alloc_ordinary(cv_secret_arena *arena, size_t size,
                                   void **out, char *err, size_t err_size)
{
    return map_alloc(arena, size, out, NULL, 0, 0, 0, err, err_size);
}

int cv_secret_arena_alloc_fallback_unbounded(cv_secret_arena *arena,
                                             size_t size, void **out,
                                             char *err, size_t err_size)
{
    return map_alloc(arena, size, out, NULL, 1, 1, 1, err, err_size);
}

static void invalid_secret_free(void)
{
#ifdef CV_TEST_HOOKS
    invalid_free_count++;
#else
    abort();
#endif
}

static void pool_trim(cv_secret_arena *arena)
{
    size_t max_end = 0;
    size_t page;
    size_t new_locked;

    for (size_t i = 0; i < CV_SECRET_ARENA_MAX_SLOTS; i++) {
        cv_secret_slot *s = &arena->slots[i];
        if (s->kind == CV_SECRET_SLOT_POOL) {
            size_t off = (size_t)((unsigned char *)s->data -
                                  (unsigned char *)arena->pool);
            if (off + s->size > max_end) {
                max_end = off + s->size;
            }
        }
    }
    arena->pool_top = max_end;
    if (arena->pool == NULL) {
        return;
    }
    if (arena->pool_live == 0) {
        if (arena->pool_locked != 0) {
            cv_cleanse(arena->pool, arena->pool_locked);
            notify_wipe(arena->pool, arena->pool_locked);
            pool_unlock_range(arena->pool, 0, arena->pool_locked);
            if (arena->used >= arena->pool_locked) {
                arena->used -= arena->pool_locked;
            } else {
                arena->used = 0;
            }
        }
        pool_release(arena->pool, arena->pool_cap);
        arena->pool = NULL;
        arena->pool_cap = 0;
        arena->pool_locked = 0;
        arena->pool_top = 0;
        return;
    }
    page = secure_page_size();
    if (page == 0 || align_up_checked(max_end, page, &new_locked) != 0) {
        return;
    }
    if (new_locked < arena->pool_locked) {
        size_t drop = arena->pool_locked - new_locked;

        cv_cleanse((unsigned char *)arena->pool + new_locked, drop);
        notify_wipe((unsigned char *)arena->pool + new_locked, drop);
        pool_unlock_range(arena->pool, new_locked, drop);
        arena->pool_locked = new_locked;
        if (arena->used >= drop) {
            arena->used -= drop;
        } else {
            arena->used = 0;
        }
    }
}

int cv_secret_arena_free(cv_secret_arena *arena, void *ptr)
{
    if (arena == NULL || ptr == NULL) {
        invalid_secret_free();
        return -1;
    }
    for (size_t i = 0; i < CV_SECRET_ARENA_MAX_SLOTS; i++) {
        cv_secret_slot *slot = &arena->slots[i];
        if (slot->kind == CV_SECRET_SLOT_EMPTY || slot->data != ptr) {
            continue;
        }
        if (slot->kind == CV_SECRET_SLOT_POOL) {
            cv_cleanse(slot->data, slot->size);
            notify_wipe(slot->data, slot->size);
            memset(slot, 0, sizeof(*slot));
            if (arena->live > 0) {
                arena->live--;
            }
            if (arena->pool_live > 0) {
                arena->pool_live--;
            }
            pool_trim(arena);
            return 0;
        }
        {
            size_t map_size = slot->map_size;

            unmap_mapping(slot->data, map_size, slot->locked);
            memset(slot, 0, sizeof(*slot));
            if (arena->live > 0) {
                arena->live--;
            }
            if (arena->used >= map_size) {
                arena->used -= map_size;
            } else {
                arena->used = 0;
            }
            return 0;
        }
    }
    invalid_secret_free();
    return -1;
}

void cv_secret_arena_release(cv_secret_arena *arena)
{
    if (arena == NULL) {
        return;
    }
    for (size_t i = 0; i < CV_SECRET_ARENA_MAX_SLOTS; i++) {
        cv_secret_slot *slot = &arena->slots[i];
        if (slot->kind == CV_SECRET_SLOT_MAP) {
            unmap_mapping(slot->data, slot->map_size, slot->locked);
        }
        memset(slot, 0, sizeof(*slot));
    }
    if (arena->pool != NULL) {
        if (arena->pool_locked != 0) {
            cv_cleanse(arena->pool, arena->pool_locked);
            notify_wipe(arena->pool, arena->pool_locked);
            pool_unlock_range(arena->pool, 0, arena->pool_locked);
        }
        pool_release(arena->pool, arena->pool_cap);
    }
    arena->pool = NULL;
    arena->pool_cap = 0;
    arena->pool_locked = 0;
    arena->pool_top = 0;
    arena->pool_live = 0;
    arena->live = 0;
    arena->used = 0;
    arena->degraded = 0;
}

size_t cv_secret_arena_used(const cv_secret_arena *arena)
{
    return arena == NULL ? 0 : arena->used;
}

int cv_secret_arena_degraded(const cv_secret_arena *arena)
{
    return arena != NULL && arena->degraded;
}
