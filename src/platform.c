#include "platform.h"

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "envfile.h"
#include "secure.h"
#include "agent_core.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <aclapi.h>
#include <accctrl.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#if defined(__FreeBSD__)
#include <sys/sysctl.h>
#endif
#if defined(__linux__)
#include <sys/random.h>
#include <sys/xattr.h>
#endif
#include <termios.h>
#include <unistd.h>
#include <sys/wait.h>
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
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

#ifdef CV_TEST_HOOKS
static char test_remove_fail_path[4096];

void cv_test_remove_set_fail_path(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        test_remove_fail_path[0] = '\0';
        return;
    }
    snprintf(test_remove_fail_path, sizeof(test_remove_fail_path), "%s", path);
}
#endif

typedef int (*cv_prompt_write_fn)(void *ctx, const char *data, size_t len);
/* Return 0 on success, -1 on error, -2 on signal/cancel, -3 on NUL,
 * -4 when the value exceeds the destination capacity. */
typedef int (*cv_prompt_read_fn)(void *ctx, char *out, size_t out_size);

/* Validate one byte read for a prompt. Return 1 when appended, 0 when the
 * line ends, -3 on NUL, and -4 when the value exceeds the buffer capacity. */
static int prompt_byte_take(char c, char *out, size_t out_size, size_t *len)
{
    if (c == '\0') {
        return -3;
    }
    if (c == '\r' || c == '\n') {
        return 0;
    }
    if (*len + 1 >= out_size) {
        return -4;
    }
    out[(*len)++] = c;
    return 1;
}

static int prompt_collect(cv_prompt_write_fn write_fn,
                          cv_prompt_read_fn read_fn, void *ctx,
                          const char *eol, const char *write_error,
                          const char *read_error, const char *prompt,
                          const char *confirm_prompt, int allow_empty,
                          char *out, size_t out_size, char *err,
                          size_t err_size)
{
    cv_secure_buf second = {0};
    int rc = -1;
    int read_rc;

    if (confirm_prompt != NULL &&
        cv_secure_alloc(&second, 1024, err, err_size) != 0) {
        goto done;
    }
    if (write_fn(ctx, prompt, strlen(prompt)) != 0) {
        set_err(err, err_size, "%s", write_error);
        goto done;
    }
    read_rc = read_fn(ctx, out, out_size);
    if (read_rc == -3) {
        set_err(err, err_size, "input contains a NUL byte");
        goto done;
    }
    if (read_rc == -4) {
        set_err(err, err_size, "value is too long");
        goto done;
    }
    if (read_rc == -2) {
        goto done;
    }
    if (read_rc != 0) {
        if (read_rc == -5 && allow_empty) {
            out[0] = '\0';
        } else {
            set_err(err, err_size, "%s", read_error);
            goto done;
        }
    }
    if (write_fn(ctx, eol, strlen(eol)) != 0) {
        set_err(err, err_size, "%s", write_error);
        goto done;
    }
    if (confirm_prompt != NULL && !(allow_empty && out[0] == '\0')) {
        if (write_fn(ctx, confirm_prompt, strlen(confirm_prompt)) != 0) {
            set_err(err, err_size, "%s", write_error);
            goto done;
        }
        read_rc = read_fn(ctx, (char *)second.data, 1024);
        if (read_rc == -3) {
            set_err(err, err_size, "input contains a NUL byte");
            goto done;
        }
        if (read_rc == -4) {
            set_err(err, err_size, "value is too long");
            goto done;
        }
        if (read_rc == -2) {
            goto done;
        }
        if (read_rc == -5 && allow_empty) {
            ((char *)second.data)[0] = '\0';
            out[0] = '\0';
            read_rc = 0;
        }
        if (read_rc != 0) {
            set_err(err, err_size, "cannot read passphrase confirmation");
            goto done;
        }
        if (write_fn(ctx, eol, strlen(eol)) != 0) {
            set_err(err, err_size, "%s", write_error);
            goto done;
        }
        if (strcmp(out, (const char *)second.data) != 0) {
            set_err(err, err_size, "passphrases do not match");
            goto done;
        }
    }
    rc = 0;

done:
    if (second.data != NULL) {
        cv_secure_wipe_free(&second);
    }
    return rc;
}

char *cv_strdup(const char *text)
{
    size_t len;
    char *copy;

    if (text == NULL) {
        return NULL;
    }
    len = strlen(text);
    copy = malloc(len + 1);
    if (copy != NULL) {
        memcpy(copy, text, len + 1);
    }
    return copy;
}

char *cv_strndup(const char *text, size_t len)
{
    char *copy;

    if (text == NULL) {
        return NULL;
    }
    copy = malloc(len + 1);
    if (copy != NULL) {
        memcpy(copy, text, len);
        copy[len] = '\0';
    }
    return copy;
}

void cv_path_forward_slashes(char *path)
{
#ifdef _WIN32
    if (path == NULL) {
        return;
    }
    for (; *path != '\0'; path++) {
        if (*path == '\\') {
            *path = '/';
        }
    }
#else
    (void)path;
#endif
}

#ifdef _WIN32

void cv_platform_init(void)
{
    (void)_setmode(_fileno(stdin), _O_BINARY);
    (void)_setmode(_fileno(stdout), _O_BINARY);
    (void)_setmode(_fileno(stderr), _O_BINARY);
}

int cv_getpid(void)
{
    return (int)_getpid();
}

int cv_self_path(char *out, size_t out_size, char *err, size_t err_size)
{
    DWORD n;

    if (out == NULL || out_size == 0 || out_size > 0xffffffffUL) {
        set_err(err, err_size, "invalid self path request");
        return -1;
    }
    n = GetModuleFileNameA(NULL, out, (DWORD)out_size);
    if (n == 0 || (size_t)n >= out_size) {
        if (out_size > 0) {
            out[0] = '\0';
        }
        set_err(err, err_size, "cannot determine executable path");
        return -1;
    }
    cv_path_forward_slashes(out);
    return 0;
}

int cv_random_bytes(unsigned char *buf, size_t len)
{
    NTSTATUS status = BCryptGenRandom(NULL, buf, (ULONG)len,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return status == 0 ? 0 : -1;
}

static ULONGLONG win_filetime_u64(const FILETIME *ft)
{
    return ((ULONGLONG)ft->dwHighDateTime << 32) |
           (ULONGLONG)ft->dwLowDateTime;
}

static int win_process_snapshot(HANDLE proc, unsigned long long *created_out,
                                int *alive_out)
{
    FILETIME creation;
    FILETIME exit_time;
    FILETIME kernel_time;
    FILETIME user_time;
    DWORD exit_code = 0;

    if (proc == NULL || created_out == NULL || alive_out == NULL) {
        return -1;
    }
    if (!GetProcessTimes(proc, &creation, &exit_time, &kernel_time,
                         &user_time) ||
        !GetExitCodeProcess(proc, &exit_code)) {
        return -1;
    }
    *created_out = (unsigned long long)win_filetime_u64(&creation);
    /* A terminated process can still be opened briefly. Reject both an exit
     * time and a non-active exit code instead of trusting open success. */
    *alive_out = win_filetime_u64(&exit_time) == 0 &&
                         exit_code == STILL_ACTIVE
                     ? 1
                     : 0;
    return 0;
}

#if defined(CV_TEST_HOOKS)
static int test_win_process_token_fail;
static int test_win_process_open_count;

void cv_test_win_process_fail_token(int fail)
{
    test_win_process_token_fail = fail;
}

int cv_test_win_process_open_count(void)
{
    return test_win_process_open_count;
}

void cv_test_win_process_open_reset(void)
{
    test_win_process_open_count = 0;
}
#endif

static HANDLE win_open_process_query(unsigned long pid)
{
    HANDLE proc;

    if (pid == 0 || pid > 0xffffffffUL) {
        return NULL;
    }
#if defined(CV_TEST_HOOKS)
    test_win_process_open_count++;
#endif
    proc = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE,
                       (DWORD)pid);
    if (proc == NULL) {
        proc = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                           FALSE, (DWORD)pid);
    }
    if (proc == NULL) {
        proc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, (DWORD)pid);
    }
    return proc;
}

int cv_win_process_times(unsigned long pid, unsigned long long *created_out,
                         int *alive_out)
{
    HANDLE proc;
    int rc;

    if (created_out != NULL) {
        *created_out = 0;
    }
    if (alive_out != NULL) {
        *alive_out = 0;
    }
    if (created_out == NULL || alive_out == NULL) {
        return -1;
    }
    proc = win_open_process_query(pid);
    if (proc == NULL) {
        return -1;
    }
    rc = win_process_snapshot(proc, created_out, alive_out);
    CloseHandle(proc);
    if (rc != 0) {
        *created_out = 0;
        *alive_out = 0;
    }
    return rc;
}

int cv_win_process_alive_identity(unsigned long long pid,
                                  unsigned long long expected_created)
{
    unsigned long long created = 0;
    int alive = 0;

    if (pid == 0 || pid > 0xffffffffULL || expected_created == 0) {
        return 0;
    }
    if (cv_win_process_times((unsigned long)pid, &created, &alive) != 0) {
        return 0;
    }
    return alive && created == expected_created;
}

static int win_token_identity(HANDLE tok, cv_win_identity *out)
{
    DWORD needed = 0;
    TOKEN_USER *tu = NULL;
    LPSTR sid_text = NULL;
    DWORD session = 0;
    DWORD sz = 0;
    TOKEN_MANDATORY_LABEL *tml = NULL;
    DWORD rid = 0;
    int rc = -1;

    if (tok == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (GetTokenInformation(tok, TokenUser, NULL, 0, &needed) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0) {
        return -1;
    }
    tu = (TOKEN_USER *)malloc(needed);
    if (tu == NULL) {
        return -1;
    }
    if (!GetTokenInformation(tok, TokenUser, tu, needed, &needed) ||
        tu->User.Sid == NULL ||
        !ConvertSidToStringSidA(tu->User.Sid, &sid_text) ||
        sid_text == NULL) {
        goto done;
    }
    if (strlen(sid_text) + 1 > sizeof(out->sid)) {
        goto done;
    }
    snprintf(out->sid, sizeof(out->sid), "%s", sid_text);
    LocalFree(sid_text);
    sid_text = NULL;

    sz = (DWORD)sizeof(session);
    if (!GetTokenInformation(tok, TokenSessionId, &session, sz, &sz)) {
        goto done;
    }

    needed = 0;
    if (GetTokenInformation(tok, TokenIntegrityLevel, NULL, 0, &needed) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0) {
        goto done;
    }
    tml = (TOKEN_MANDATORY_LABEL *)malloc(needed);
    if (tml == NULL) {
        goto done;
    }
    if (!GetTokenInformation(tok, TokenIntegrityLevel, tml, needed,
                             &needed) ||
        tml->Label.Sid == NULL) {
        goto done;
    }
    {
        UCHAR count = *GetSidSubAuthorityCount(tml->Label.Sid);
        if (count == 0) {
            goto done;
        }
        rid = *GetSidSubAuthority(tml->Label.Sid, (DWORD)(count - 1));
    }
    out->session = (unsigned long)session;
    out->integrity = (unsigned long)rid;
    rc = 0;

done:
    if (sid_text != NULL) {
        LocalFree(sid_text);
    }
    free(tml);
    free(tu);
    if (rc != 0) {
        memset(out, 0, sizeof(*out));
    }
    return rc;
}

int cv_win_current_identity(cv_win_identity *identity, char *err,
                            size_t err_size)
{
    HANDLE tok = NULL;
    int rc = -1;

    if (identity == NULL) {
        return -1;
    }
    memset(identity, 0, sizeof(*identity));
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        rc = win_token_identity(tok, identity);
        CloseHandle(tok);
    }
    if (rc != 0) {
        set_err(err, err_size, "cannot read current user identity");
    }
    return rc;
}

int cv_win_open_process_identity(unsigned long pid, void **handle_out,
                                 unsigned long long *created_out,
                                 cv_win_identity *identity, int *alive_out)
{
    HANDLE proc = NULL;
    HANDLE tok = NULL;
    unsigned long long created = 0;
    int alive = 0;
    int rc = -1;

    if (handle_out != NULL) {
        *handle_out = NULL;
    }
    if (created_out != NULL) {
        *created_out = 0;
    }
    if (identity != NULL) {
        memset(identity, 0, sizeof(*identity));
    }
    if (alive_out != NULL) {
        *alive_out = 0;
    }
    if (pid == 0 || pid > 0xffffffffUL || created_out == NULL ||
        identity == NULL || alive_out == NULL) {
        return -1;
    }
    proc = win_open_process_query(pid);
    if (proc == NULL) {
        return -1;
    }
#if defined(CV_TEST_HOOKS)
    if (test_win_process_token_fail) {
        goto done;
    }
#endif
    if (win_process_snapshot(proc, &created, &alive) != 0 ||
        !OpenProcessToken(proc, TOKEN_QUERY, &tok) ||
        win_token_identity(tok, identity) != 0) {
        goto done;
    }
    *created_out = created;
    *alive_out = alive;
    if (handle_out != NULL) {
        *handle_out = proc;
        proc = NULL;
    }
    rc = 0;

done:
    if (tok != NULL) {
        CloseHandle(tok);
    }
    if (proc != NULL) {
        CloseHandle(proc);
    }
    if (rc != 0) {
        *created_out = 0;
        *alive_out = 0;
        memset(identity, 0, sizeof(*identity));
    }
    return rc;
}

int cv_win_process_identity(unsigned long pid, unsigned long long *created_out,
                            cv_win_identity *identity, int *alive_out)
{
    return cv_win_open_process_identity(pid, NULL, created_out, identity,
                                        alive_out);
}

int cv_win_snapshot_add(cv_win_snapshot *snap, unsigned long pid,
                        unsigned long ppid, unsigned long long created,
                        const char *image)
{
    if (snap->count == snap->cap) {
        size_t next_cap = snap->cap == 0 ? 64 : snap->cap * 2;
        cv_win_proc_entry *next;
        if (next_cap < snap->cap ||
            next_cap > SIZE_MAX / sizeof(*next)) {
            return -1;
        }
        next = realloc(snap->items, next_cap * sizeof(*next));
        if (next == NULL) {
            return -1;
        }
        snap->items = next;
        snap->cap = next_cap;
    }
    snap->items[snap->count].pid = pid;
    snap->items[snap->count].ppid = ppid;
    snap->items[snap->count].created = created;
    snap->items[snap->count].image[0] = '\0';
    if (image != NULL) {
        size_t len = strlen(image);
        if (len >= sizeof(snap->items[snap->count].image)) {
            len = sizeof(snap->items[snap->count].image) - 1;
        }
        memcpy(snap->items[snap->count].image, image, len);
        snap->items[snap->count].image[len] = '\0';
    }
    snap->count++;
    return 0;
}

void cv_win_snapshot_free(cv_win_snapshot *snap)
{
    if (snap == NULL) {
        return;
    }
    free(snap->items);
    memset(snap, 0, sizeof(*snap));
}

int cv_win_snapshot_load(cv_win_snapshot *snap)
{
    HANDLE h;
    PROCESSENTRY32 pe;

    if (snap == NULL) {
        return -1;
    }
    memset(snap, 0, sizeof(*snap));
    h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (h == INVALID_HANDLE_VALUE) {
        return -1;
    }
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (!Process32First(h, &pe)) {
        DWORD last = GetLastError();
        CloseHandle(h);
        cv_win_snapshot_free(snap);
        return last == ERROR_NO_MORE_FILES ? 0 : -1;
    }
    for (;;) {
        if (pe.th32ProcessID != 0) {
            unsigned long long created = 0;
            int alive = 0;
            if (cv_win_process_times(pe.th32ProcessID, &created, &alive) !=
                    0 ||
                !alive) {
                created = 0;
            }
            if (cv_win_snapshot_add(snap, pe.th32ProcessID,
                                 pe.th32ParentProcessID, created,
                                 pe.szExeFile) != 0) {
                CloseHandle(h);
                cv_win_snapshot_free(snap);
                return -1;
            }
        }
        if (!Process32Next(h, &pe)) {
            DWORD last = GetLastError();
            if (last != ERROR_NO_MORE_FILES) {
                CloseHandle(h);
                cv_win_snapshot_free(snap);
                return -1;
            }
            break;
        }
    }
    CloseHandle(h);
    return 0;
}

int cv_win_snapshot_find(const cv_win_snapshot *snap, unsigned long pid,
                         cv_win_proc_entry *out)
{
    if (snap == NULL) {
        return 0;
    }
    for (size_t i = 0; i < snap->count; i++) {
        if (snap->items[i].pid == pid) {
            if (out != NULL) {
                *out = snap->items[i];
            }
            return 1;
        }
    }
    return 0;
}

int cv_win_pipe_name(char *out, size_t out_size, char *err,
                     size_t err_size)
{
    cv_win_identity identity;
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    unsigned char digest[32];
    size_t written = 0;
    NTSTATUS status;
    int rc = -1;

    if (out == NULL || out_size == 0) {
        set_err(err, err_size, "invalid agent pipe name buffer");
        return -1;
    }
    out[0] = '\0';
    if (cv_win_current_identity(&identity, err, err_size) != 0) {
        return -1;
    }
    status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL,
                                         0);
    if (status != 0) {
        set_err(err, err_size, "cannot open SHA-256 provider");
        goto done;
    }
    status = BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0);
    if (status != 0) {
        set_err(err, err_size, "cannot create SHA-256 hash");
        goto done;
    }
    status = BCryptHashData(hash, (PUCHAR)identity.sid,
                            (ULONG)strlen(identity.sid), 0);
    if (status == 0) {
        status = BCryptFinishHash(hash, digest, (ULONG)sizeof(digest), 0);
    }
    if (status != 0) {
        set_err(err, err_size, "cannot hash user SID");
        goto done;
    }
    {
        static const char prefix[] = "\\\\.\\pipe\\valletty-";
        static const char hex[] = "0123456789abcdef";

        if (sizeof(prefix) - 1 + 64 + 1 > out_size) {
            set_err(err, err_size, "agent pipe name is too long");
            goto done;
        }
        memcpy(out, prefix, sizeof(prefix) - 1);
        written = sizeof(prefix) - 1;
        for (size_t i = 0; i < sizeof(digest); i++) {
            out[written++] = hex[digest[i] >> 4];
            out[written++] = hex[digest[i] & 0x0f];
        }
        out[written] = '\0';
    }
    rc = 0;

done:
    if (hash != NULL) {
        BCryptDestroyHash(hash);
    }
    if (alg != NULL) {
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    if (rc != 0) {
        out[0] = '\0';
    }
    return rc;
}

#if defined(CV_TEST_HOOKS)
int cv_test_win_current_identity(cv_win_identity *identity)
{
    char err[128];

    return cv_win_current_identity(identity, err, sizeof(err));
}

int cv_test_win_process_identity(unsigned long pid,
                                 unsigned long long *created_out,
                                 cv_win_identity *identity, int *alive)
{
    return cv_win_process_identity(pid, created_out, identity, alive);
}

int cv_test_win_pipe_sddl(void *handle, char *out, size_t out_size)
{
    PSID owner = NULL;
    PSID group = NULL;
    PACL dacl = NULL;
    PACL sacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    LPSTR text = NULL;
    DWORD rc;

    if (handle == NULL || out == NULL || out_size == 0) {
        return -1;
    }
    out[0] = '\0';
    rc = GetSecurityInfo((HANDLE)handle, SE_KERNEL_OBJECT,
                         OWNER_SECURITY_INFORMATION |
                             DACL_SECURITY_INFORMATION,
                         &owner, &group, &dacl, &sacl, &sd);
    if (rc != ERROR_SUCCESS || sd == NULL) {
        return -1;
    }
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorA(
            sd, SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text,
            NULL) ||
        text == NULL) {
        LocalFree(sd);
        return -1;
    }
    if (strlen(text) + 1 > out_size) {
        LocalFree(text);
        LocalFree(sd);
        return -1;
    }
    snprintf(out, out_size, "%s", text);
    LocalFree(text);
    LocalFree(sd);
    return 0;
}

int cv_test_win_process_times(unsigned long pid,
                              unsigned long long *created_out,
                              int *alive_out)
{
    return cv_win_process_times(pid, created_out, alive_out);
}

int cv_test_win_process_alive_identity(unsigned long long pid,
                                       unsigned long long expected_created)
{
    return cv_win_process_alive_identity(pid, expected_created);
}

static void test_win_terminate_descendants(const cv_win_snapshot *snap,
                                           unsigned long pid, int depth)
{
    if (depth > CV_AGENT_ANCESTOR_MAX) {
        return;
    }
    for (size_t i = 0; i < snap->count; i++) {
        if (snap->items[i].ppid == pid && snap->items[i].pid != pid) {
            HANDLE h;
            test_win_terminate_descendants(snap, snap->items[i].pid,
                                           depth + 1);
            h = OpenProcess(PROCESS_TERMINATE, FALSE, snap->items[i].pid);
            if (h != NULL) {
                (void)TerminateProcess(h, 1);
                CloseHandle(h);
            }
        }
    }
}

void cv_test_win_terminate_tree(unsigned long pid)
{
    cv_win_snapshot snap;
    HANDLE h;

    if (pid == 0) {
        return;
    }
    if (cv_win_snapshot_load(&snap) == 0) {
        test_win_terminate_descendants(&snap, pid, 0);
        cv_win_snapshot_free(&snap);
    }
    h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (h != NULL) {
        (void)TerminateProcess(h, 1);
        CloseHandle(h);
    }
}
#endif

static int write_all_handle(HANDLE handle, const char *data, size_t len)
{
    size_t off = 0;

    while (off < len) {
        DWORD written = 0;
        if (!WriteFile(handle, data + off, (DWORD)(len - off), &written,
                       NULL) ||
            written == 0) {
            return -1;
        }
        off += written;
    }
    return 0;
}

#define WIN_PROMPT_CRLF_WAIT_MS 100

typedef struct {
    void *ctx;
    int (*write)(void *ctx, const char *data, size_t len);
    int (*read_byte)(void *ctx, char *out, int *got);
    int (*wait_readable)(void *ctx, DWORD timeout_ms);
    void (*flush_input)(void *ctx);
    int (*set_mode)(void *ctx, DWORD mode);
    int (*set_ctrl_handler)(void *ctx, int install);
    void (*sleep_yield)(void *ctx);
} win_console_ops;

typedef struct {
    const win_console_ops *ops;
    volatile LONG active;
    volatile LONG in_handler;
    DWORD saved_mode;
} win_prompt_ctrl_state;

static win_prompt_ctrl_state prompt_ctrl_state;

static BOOL WINAPI prompt_console_ctrl_handler(DWORD ctrl_type)
{
    switch (ctrl_type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        InterlockedIncrement(&prompt_ctrl_state.in_handler);
        if (InterlockedCompareExchange(&prompt_ctrl_state.active, 1, 1) != 0) {
            const win_console_ops *ops = prompt_ctrl_state.ops;
            if (ops != NULL && ops->set_mode != NULL) {
                (void)ops->set_mode(ops->ctx, prompt_ctrl_state.saved_mode);
            }
        }
        InterlockedDecrement(&prompt_ctrl_state.in_handler);
        return FALSE;
    default:
        return FALSE;
    }
}

typedef struct {
    HANDLE in;
    HANDLE out;
} win_console_handles;

static int win_console_write(void *ctx, const char *data, size_t len)
{
    win_console_handles *handles = (win_console_handles *)ctx;
    return write_all_handle(handles->out, data, len);
}

static int win_console_read_byte(void *ctx, char *out, int *got)
{
    win_console_handles *handles = (win_console_handles *)ctx;
    DWORD n = 0;

    *got = 0;
    if (!ReadFile(handles->in, out, 1, &n, NULL) || n == 0) {
        return -1;
    }
    *got = 1;
    return 0;
}

static int win_console_wait_readable(void *ctx, DWORD timeout_ms)
{
    win_console_handles *handles = (win_console_handles *)ctx;
    return WaitForSingleObject(handles->in, timeout_ms) == WAIT_OBJECT_0;
}

static void win_console_flush_input(void *ctx)
{
    win_console_handles *handles = (win_console_handles *)ctx;
    (void)FlushConsoleInputBuffer(handles->in);
}

static int win_console_set_mode(void *ctx, DWORD mode)
{
    win_console_handles *handles = (win_console_handles *)ctx;
    return SetConsoleMode(handles->in, mode) ? 0 : -1;
}

static int win_console_set_ctrl_handler(void *ctx, int install)
{
    (void)ctx;
    return SetConsoleCtrlHandler(prompt_console_ctrl_handler,
                                 install ? TRUE : FALSE)
               ? 0
               : -1;
}

static void win_console_sleep_yield(void *ctx)
{
    (void)ctx;
    Sleep(0);
}

typedef struct {
    const win_console_ops *ops;
    int line_input;
    int has_pending;
    unsigned char *pending;
    cv_secure_buf pending_buf;
} win_prompt_ctx;

static void win_prompt_clear_pending(win_prompt_ctx *ctx)
{
    ctx->has_pending = 0;
    if (ctx->pending != NULL) {
        cv_cleanse(ctx->pending, 1);
    }
}

static int read_secret_console(win_prompt_ctx *ctx, char *out,
                               size_t out_size)
{
    size_t len = 0;
    int rc = -1;

    if (out_size == 0) {
        win_prompt_clear_pending(ctx);
        return -1;
    }
    for (;;) {
        int got = 0;
        int take;
        if (ctx->has_pending) {
            out[len] = (char)*ctx->pending;
            win_prompt_clear_pending(ctx);
        } else if (ctx->ops->read_byte(ctx->ops->ctx, out + len, &got) != 0 ||
                   got == 0) {
            win_prompt_clear_pending(ctx);
            cv_cleanse(out, out_size);
            return -1;
        }
        take = prompt_byte_take(out[len], out, out_size, &len);
        if (take == 0) {
            if (out[len] == '\r') {
                int next_got = 0;
                int have_next =
                    ctx->line_input ||
                    ctx->ops->wait_readable(ctx->ops->ctx,
                                            WIN_PROMPT_CRLF_WAIT_MS) != 0;
                if (have_next &&
                    ctx->ops->read_byte(ctx->ops->ctx, out + len,
                                        &next_got) == 0 &&
                    next_got == 1 && out[len] != '\n' &&
                    ctx->pending != NULL) {
                    *ctx->pending = (unsigned char)out[len];
                    ctx->has_pending = 1;
                }
                cv_cleanse(out + len, 1);
            }
            break;
        }
        if (take < 0) {
            if (take == -4) {
                ctx->ops->flush_input(ctx->ops->ctx);
                win_prompt_clear_pending(ctx);
            }
            cv_cleanse(out, out_size);
            rc = take;
            goto done;
        }
    }
    out[len] = '\0';
    rc = len > 0 ? 0 : -5;
    if (rc != 0) {
        cv_cleanse(out, out_size);
    }

done:
    return rc;
}

static int win_prompt_write(void *ctx, const char *data, size_t len)
{
    win_prompt_ctx *win = (win_prompt_ctx *)ctx;
    return win->ops->write(win->ops->ctx, data, len);
}

static int win_prompt_read(void *ctx, char *out, size_t out_size)
{
    win_prompt_ctx *win = (win_prompt_ctx *)ctx;
    return read_secret_console(win, out, out_size);
}

static int win_prompt_run(const win_console_ops *ops, DWORD old_mode,
                          const char *prompt, const char *confirm_prompt,
                          int allow_empty, int hide_echo,
                          const char *read_error, char *out, size_t out_size,
                          char *err, size_t err_size)
{
    int have_mode = 0;
    int have_handler = 0;
    int rc = -1;
    win_prompt_ctx ctx = {0};

    if (cv_secure_alloc(&ctx.pending_buf, 1, err, err_size) != 0) {
        goto done;
    }
    ctx.pending = (unsigned char *)ctx.pending_buf.data;
    prompt_ctrl_state.ops = ops;
    prompt_ctrl_state.saved_mode = old_mode;
    (void)InterlockedExchange(&prompt_ctrl_state.in_handler, 0);
    (void)InterlockedExchange(&prompt_ctrl_state.active, 1);
    if (ops->set_ctrl_handler(ops->ctx, 1) != 0) {
        (void)InterlockedExchange(&prompt_ctrl_state.active, 0);
        prompt_ctrl_state.ops = NULL;
        set_err(err, err_size, "cannot install console control handler");
        goto done;
    }
    have_handler = 1;
    if (hide_echo) {
        if (ops->set_mode(ops->ctx,
                          old_mode & ~(DWORD)ENABLE_ECHO_INPUT) != 0) {
            set_err(err, err_size, "cannot disable console echo");
            goto done;
        }
        have_mode = 1;
    }
    ctx.ops = ops;
    ctx.line_input = (old_mode & ENABLE_LINE_INPUT) != 0;
    /* In line-input mode the console echoes the Enter key as CRLF even with
     * echo input disabled. Writing another CRLF produces an extra blank
     * line. Raw console input does not echo the terminator. */
    rc = prompt_collect(win_prompt_write, win_prompt_read, &ctx,
                        ctx.line_input ? "" : "\r\n",
                        "cannot write console", read_error, prompt,
                        confirm_prompt, allow_empty, out, out_size, err,
                        err_size);

done:
    if (have_mode) {
        (void)ops->set_mode(ops->ctx, old_mode);
    }
    if (have_handler) {
        (void)InterlockedExchange(&prompt_ctrl_state.active, 0);
        (void)ops->set_ctrl_handler(ops->ctx, 0);
        while (InterlockedCompareExchange(&prompt_ctrl_state.in_handler, 0,
                                          0) != 0) {
            ops->sleep_yield(ops->ctx);
        }
    }
    prompt_ctrl_state.ops = NULL;
    cv_secure_wipe_free(&ctx.pending_buf);
    ctx.pending = NULL;
    cv_cleanse(&ctx, sizeof(ctx));
    return rc;
}

static int win_prompt_impl(const char *prompt, const char *confirm_prompt,
                           int allow_empty, int hide_echo,
                           const char *no_console_error,
                           const char *read_error, char *out, size_t out_size,
                           char *err, size_t err_size)
{
    HANDLE in;
    HANDLE out_handle;
    DWORD old_mode = 0;
    win_console_handles handles = {0};
    win_console_ops ops = {0};
    int rc = -1;

    in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                     FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                     OPEN_EXISTING, 0, NULL);
    out_handle = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                             OPEN_EXISTING, 0, NULL);
    if (in == INVALID_HANDLE_VALUE || out_handle == INVALID_HANDLE_VALUE) {
        set_err(err, err_size, "%s", no_console_error);
        goto done;
    }
    if (!GetConsoleMode(in, &old_mode)) {
        set_err(err, err_size, "cannot read console settings");
        goto done;
    }
    handles.in = in;
    handles.out = out_handle;
    ops.ctx = &handles;
    ops.write = win_console_write;
    ops.read_byte = win_console_read_byte;
    ops.wait_readable = win_console_wait_readable;
    ops.flush_input = win_console_flush_input;
    ops.set_mode = win_console_set_mode;
    ops.set_ctrl_handler = win_console_set_ctrl_handler;
    ops.sleep_yield = win_console_sleep_yield;
    rc = win_prompt_run(&ops, old_mode, prompt, confirm_prompt, allow_empty,
                        hide_echo, read_error, out, out_size, err, err_size);

done:
    if (in != INVALID_HANDLE_VALUE) {
        CloseHandle(in);
    }
    if (out_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(out_handle);
    }
    return rc;
}

int cv_prompt_secret(const char *prompt, const char *confirm_prompt,
                     char *out, size_t out_size, char *err,
                     size_t err_size)
{
    return win_prompt_impl(prompt, confirm_prompt, 0, 1,
                           "no console for passphrase; set "
                           "VALLETTY_PASSPHRASE or use --passphrase-file",
                           "cannot read passphrase", out, out_size, err,
                           err_size);
}

int cv_prompt_secret_allow_empty(const char *prompt, char *out,
                                 size_t out_size, char *err, size_t err_size)
{
    return win_prompt_impl(prompt, NULL, 1, 1,
                           "no console for vault passphrase; use an active "
                           "agent grant or run in a terminal",
                           "cannot read passphrase", out, out_size, err,
                           err_size);
}

int cv_prompt_secret_allow_empty_confirm(const char *prompt,
                                         const char *confirm_prompt,
                                         char *out, size_t out_size, char *err,
                                         size_t err_size)
{
    return win_prompt_impl(prompt, confirm_prompt, 1, 1,
                           "no console for passphrase; set "
                           "VALLETTY_PASSPHRASE or use --passphrase-file",
                           "cannot read passphrase", out, out_size, err,
                           err_size);
}

int cv_prompt_line(const char *prompt, char *out, size_t out_size, char *err,
                   size_t err_size)
{
    return win_prompt_impl(prompt, NULL, 1, 0, "no console for response",
                           "cannot read response", out, out_size, err,
                           err_size);
}

#ifdef CV_TEST_HOOKS
struct cv_test_win_console {
    win_console_ops ops;
    DWORD mode;
    DWORD mode_during_ctrl;
    unsigned char input[8192];
    size_t input_len;
    size_t input_pos;
    unsigned char delayed[64];
    size_t delayed_len;
    int handler_installed;
    unsigned long install_count;
    unsigned long uninstall_count;
    unsigned long flush_count;
    unsigned long wait_count;
    unsigned long wait_timeout_ms;
    int interrupt_on_read;
    DWORD interrupt_type;
    char output[2048];
    size_t output_len;
};

static int test_console_write(void *ctx, const char *data, size_t len)
{
    cv_test_win_console *console = (cv_test_win_console *)ctx;

    if (len > sizeof(console->output) - 1 - console->output_len) {
        return -1;
    }
    memcpy(console->output + console->output_len, data, len);
    console->output_len += len;
    console->output[console->output_len] = '\0';
    return 0;
}

static int test_console_read_byte(void *ctx, char *out, int *got)
{
    cv_test_win_console *console = (cv_test_win_console *)ctx;

    *got = 0;
    if (console->interrupt_on_read) {
        console->interrupt_on_read = 0;
        (void)prompt_console_ctrl_handler(console->interrupt_type);
        console->mode_during_ctrl = console->mode;
        return -1;
    }
    if (console->input_pos >= console->input_len) {
        return -1;
    }
    *out = (char)console->input[console->input_pos++];
    *got = 1;
    return 0;
}

static int test_console_wait_readable(void *ctx, DWORD timeout_ms)
{
    cv_test_win_console *console = (cv_test_win_console *)ctx;

    console->wait_count++;
    console->wait_timeout_ms = timeout_ms;
    if (console->input_pos >= console->input_len &&
        console->delayed_len > 0) {
        console->input_pos = 0;
        console->input_len = console->delayed_len;
        memcpy(console->input, console->delayed, console->delayed_len);
        console->delayed_len = 0;
    }
    return console->input_pos < console->input_len;
}

static void test_console_flush_input(void *ctx)
{
    cv_test_win_console *console = (cv_test_win_console *)ctx;

    console->flush_count++;
    console->input_pos = console->input_len;
}

static int test_console_set_mode(void *ctx, DWORD mode)
{
    cv_test_win_console *console = (cv_test_win_console *)ctx;

    console->mode = mode;
    return 0;
}

static int test_console_set_ctrl_handler(void *ctx, int install)
{
    cv_test_win_console *console = (cv_test_win_console *)ctx;

    console->handler_installed = install ? 1 : 0;
    if (install) {
        console->install_count++;
    } else {
        console->uninstall_count++;
    }
    return 0;
}

static void test_console_sleep_yield(void *ctx)
{
    (void)ctx;
}

cv_test_win_console *cv_test_win_console_new(unsigned long initial_mode)
{
    cv_test_win_console *console = calloc(1, sizeof(*console));

    if (console == NULL) {
        return NULL;
    }
    console->mode = (DWORD)initial_mode;
    console->mode_during_ctrl = (DWORD)initial_mode;
    console->ops.ctx = console;
    console->ops.write = test_console_write;
    console->ops.read_byte = test_console_read_byte;
    console->ops.wait_readable = test_console_wait_readable;
    console->ops.flush_input = test_console_flush_input;
    console->ops.set_mode = test_console_set_mode;
    console->ops.set_ctrl_handler = test_console_set_ctrl_handler;
    console->ops.sleep_yield = test_console_sleep_yield;
    return console;
}

void cv_test_win_console_free(cv_test_win_console *console)
{
    free(console);
}

int cv_test_win_console_feed(cv_test_win_console *console, const char *data,
                             size_t len)
{
    if (console == NULL || data == NULL) {
        return -1;
    }
    if (console->input_pos == console->input_len) {
        console->input_pos = 0;
        console->input_len = 0;
    }
    if (len > sizeof(console->input) - console->input_len) {
        return -1;
    }
    memcpy(console->input + console->input_len, data, len);
    console->input_len += len;
    return 0;
}

int cv_test_win_console_feed_delayed(cv_test_win_console *console,
                                     const char *data, size_t len)
{
    if (console == NULL || data == NULL) {
        return -1;
    }
    if (len > sizeof(console->delayed) - console->delayed_len) {
        return -1;
    }
    memcpy(console->delayed + console->delayed_len, data, len);
    console->delayed_len += len;
    return 0;
}

int cv_test_win_prompt(cv_test_win_console *console, const char *prompt,
                       const char *confirm_prompt, char *out,
                       size_t out_size, char *err, size_t err_size)
{
    if (console == NULL) {
        return -1;
    }
    console->output_len = 0;
    console->output[0] = '\0';
    return win_prompt_run(&console->ops, console->mode, prompt, confirm_prompt,
                          0, 1, "cannot read passphrase", out, out_size, err,
                          err_size);
}

void cv_test_win_console_interrupt_on_read(cv_test_win_console *console,
                                           unsigned long ctrl_type)
{
    if (console == NULL) {
        return;
    }
    console->interrupt_on_read = 1;
    console->interrupt_type = (DWORD)ctrl_type;
}

unsigned long cv_test_win_console_mode(const cv_test_win_console *console)
{
    return console == NULL ? 0 : (unsigned long)console->mode;
}

unsigned long cv_test_win_console_mode_during_ctrl(
    const cv_test_win_console *console)
{
    return console == NULL ? 0 : (unsigned long)console->mode_during_ctrl;
}

int cv_test_win_console_handler_installed(const cv_test_win_console *console)
{
    return console == NULL ? 0 : console->handler_installed;
}

unsigned long cv_test_win_console_install_count(
    const cv_test_win_console *console)
{
    return console == NULL ? 0 : console->install_count;
}

unsigned long cv_test_win_console_uninstall_count(
    const cv_test_win_console *console)
{
    return console == NULL ? 0 : console->uninstall_count;
}

unsigned long cv_test_win_console_flush_count(
    const cv_test_win_console *console)
{
    return console == NULL ? 0 : console->flush_count;
}

unsigned long cv_test_win_console_wait_count(
    const cv_test_win_console *console)
{
    return console == NULL ? 0 : console->wait_count;
}

unsigned long cv_test_win_console_wait_timeout_ms(
    const cv_test_win_console *console)
{
    return console == NULL ? 0 : console->wait_timeout_ms;
}

size_t cv_test_win_console_pending(const cv_test_win_console *console)
{
    if (console == NULL || console->input_pos >= console->input_len) {
        return 0;
    }
    return console->input_len - console->input_pos;
}

const char *cv_test_win_console_output(const cv_test_win_console *console,
                                       size_t *len_out)
{
    if (len_out != NULL) {
        *len_out = console == NULL ? 0 : console->output_len;
    }
    return console == NULL ? "" : console->output;
}
#endif

/* Existing parent directories may be junctions or directory symlinks
 * (for example a redirected profile); follow them while creating missing
 * directories. Callers that require a non-reparse final directory validate
 * it separately. */
static int mkdir_p_is_dir(const char *path)
{
    DWORD attrs = GetFileAttributesA(path);

    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

int cv_write_stdout_direct(const char *data, size_t len)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);

    if (data == NULL && len > 0) {
        return -1;
    }
    if (out == INVALID_HANDLE_VALUE || out == NULL) {
        return -1;
    }
    return write_all_handle(out, data, len);
}

static int win_private_security_attributes(SECURITY_ATTRIBUTES *sa,
                                           PSECURITY_DESCRIPTOR *sd_out,
                                           char *err, size_t err_size)
{
    cv_win_identity own;
    char sddl[256];
    PSECURITY_DESCRIPTOR sd = NULL;

    if (sa == NULL || sd_out == NULL) {
        return -1;
    }
    *sd_out = NULL;
    if (cv_win_current_identity(&own, err, err_size) != 0) {
        return -1;
    }
    if (snprintf(sddl, sizeof(sddl), "O:%sD:P(A;;FA;;;%s)", own.sid, own.sid) >=
            (int)sizeof(sddl) ||
        !ConvertStringSecurityDescriptorToSecurityDescriptorA(
            sddl, SDDL_REVISION_1, &sd, NULL)) {
        set_err(err, err_size, "cannot build private file security policy");
        return -1;
    }
    memset(sa, 0, sizeof(*sa));
    sa->nLength = sizeof(*sa);
    sa->lpSecurityDescriptor = sd;
    sa->bInheritHandle = FALSE;
    *sd_out = sd;
    return 0;
}

static int win_handle_is_regular(HANDLE h)
{
    BY_HANDLE_FILE_INFORMATION info;
    FILE_ATTRIBUTE_TAG_INFO tag;

    if (h == NULL || h == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandle(h, &info) ||
        !GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag,
                                      sizeof(tag))) {
        return 0;
    }
    if (tag.ReparseTag != 0) {
        return 0;
    }
    return (info.dwFileAttributes &
            (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

int cv_mkdir_p(const char *dir, char *err, size_t err_size)
{
    char *copy = cv_strdup(dir);
    size_t len;
    int rc = 0;

    if (copy == NULL) {
        set_err(err, err_size, "out of memory");
        return -1;
    }
    len = strlen(copy);
    while (len > 1 && (copy[len - 1] == '/' || copy[len - 1] == '\\')) {
        copy[--len] = '\0';
    }
    for (char *p = copy + ((copy[0] == '/' || copy[0] == '\\') ? 1 : 0);;
         p++) {
        if (*p == '/' || *p == '\\' || *p == '\0') {
            char saved = *p;
            *p = '\0';
            if (copy[0] != '\0' && copy[strlen(copy) - 1] != ':') {
                if (!mkdir_p_is_dir(copy)) {
                    SECURITY_ATTRIBUTES sa;
                    PSECURITY_DESCRIPTOR sd = NULL;
                    if (win_private_security_attributes(&sa, &sd, err,
                                                        err_size) != 0) {
                        rc = -1;
                        free(copy);
                        return rc;
                    }
                    if (!CreateDirectoryA(copy, &sa)) {
                        DWORD de = GetLastError();
                        LocalFree(sd);
                        if (de != ERROR_ALREADY_EXISTS) {
                            set_err(err, err_size,
                                    "cannot create %s: error %lu", copy,
                                    (unsigned long)de);
                            rc = -1;
                            break;
                        }
                    } else {
                        LocalFree(sd);
                    }
                }
                if (!mkdir_p_is_dir(copy)) {
                    set_err(err, err_size, "%s is not a directory", copy);
                    rc = -1;
                    break;
                }
            }
            *p = saved;
            if (saved == '\0') {
                break;
            }
        }
    }
    free(copy);
    return rc;
}

int cv_path_exists(const char *path)
{
    DWORD attrs = GetFileAttributesA(path);

    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return 1;
    }
    if (GetLastError() == ERROR_FILE_NOT_FOUND ||
        GetLastError() == ERROR_PATH_NOT_FOUND) {
        return 0;
    }
    return -1;
}

int cv_is_dir(const char *path)
{
    DWORD attrs = GetFileAttributesA(path);

    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

int cv_is_regular(const char *path)
{
    DWORD attrs = GetFileAttributesA(path);

    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

int cv_is_symlink_path(const char *path)
{
    DWORD attrs = GetFileAttributesA(path);

    if (attrs == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return 0;
        }
        return -1;
    }
    return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ? 1 : 0;
}

int cv_is_socket_path(const char *path)
{
    return cv_is_regular(path);
}

int cv_remove_file(const char *path)
{
#ifdef CV_TEST_HOOKS
    if (test_remove_fail_path[0] != '\0' &&
        strcmp(test_remove_fail_path, path) == 0) {
        errno = EACCES;
        return -1;
    }
#endif
    if (DeleteFileA(path)) {
        return 0;
    }
    {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            errno = EACCES;
        } else if (err == ERROR_FILE_NOT_FOUND ||
                   err == ERROR_PATH_NOT_FOUND) {
            errno = ENOENT;
        } else if (err == ERROR_SHARING_VIOLATION ||
                   err == ERROR_LOCK_VIOLATION) {
            errno = EBUSY;
        } else {
            errno = EIO;
        }
    }
    return -1;
}

int cv_rename_replace(const char *from, const char *to)
{
    if (MoveFileExA(from, to,
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return 0;
    }
    return -1;
}

int cv_open_read_safe(const char *path)
{
    HANDLE h;
    int fd;

    h = CreateFileA(path, GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        errno = ENOENT;
        return -1;
    }
    if (!win_handle_is_regular(h)) {
        CloseHandle(h);
        errno = EINVAL;
        return -1;
    }
    fd = _open_osfhandle((intptr_t)h, _O_RDONLY | _O_BINARY);
    if (fd < 0) {
        CloseHandle(h);
        return -1;
    }
    return fd;
}

int cv_open_private_lock(const char *path)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    HANDLE h;
    int fd;

    if (win_private_security_attributes(&sa, &sd, NULL, 0) != 0) {
        errno = EACCES;
        return -1;
    }
    h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_ALWAYS,
                    FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) {
        errno = EACCES;
        return -1;
    }
    if (!win_handle_is_regular(h)) {
        CloseHandle(h);
        errno = EINVAL;
        return -1;
    }
    fd = _open_osfhandle((intptr_t)h, _O_RDWR | _O_BINARY);
    if (fd >= 0) {
        int is_private = 0;
        if (cv_fd_mode_private(fd, &is_private) != 0 || !is_private) {
            close(fd);
            fd = -1;
            errno = EACCES;
        } else {
            (void)_chmod(path, _S_IREAD | _S_IWRITE);
        }
    } else {
        CloseHandle(h);
    }
    return fd;
}

int cv_lock_exclusive(int fd)
{
    HANDLE handle = (HANDLE)_get_osfhandle(fd);
    OVERLAPPED overlapped;

    if (handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    memset(&overlapped, 0, sizeof(overlapped));
    if (!LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD,
                    &overlapped)) {
        return -1;
    }
    return 0;
}

int cv_fsync(int fd)
{
    return _commit(fd);
}

int cv_fsync_parent(const char *path)
{
    (void)path;
    return 0;
}

int cv_fd_is_regular(int fd)
{
    struct _stat64 st;

    return _fstat64(fd, &st) == 0 && (st.st_mode & _S_IFREG) != 0;
}

int cv_fd_mode_private(int fd, int *is_private)
{
    HANDLE h = (HANDLE)_get_osfhandle(fd);

    if (is_private == NULL || h == INVALID_HANDLE_VALUE || h == NULL) {
        return -1;
    }
    /* Windows files use ACLs rather than POSIX owner/group/other mode bits;
     * accept the file as opened after the regular/non-reparse checks. */
    *is_private = 1;
    return 0;
}

int cv_validate_parent_dir(const char *path, char *err, size_t err_size)
{
    (void)path;
    (void)err;
    (void)err_size;
    return 0;
}

int cv_validate_private_dir(const char *path, char *err, size_t err_size)
{
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    FILE_ATTRIBUTE_TAG_INFO tag;
    int is_private = 0;
    PSID owner = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD rc;

    if (path == NULL || path[0] == '\0') {
        set_err(err, err_size, "invalid directory path");
        return -1;
    }
    h = CreateFileA(path, READ_CONTROL | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    if (h == INVALID_HANDLE_VALUE) {
        set_err(err, err_size, "cannot open directory %s", path);
        return -1;
    }
    if (!GetFileInformationByHandle(h, &info) ||
        !GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag,
                                      sizeof(tag)) ||
        tag.ReparseTag != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        CloseHandle(h);
        set_err(err, err_size, "directory %s is not a private directory", path);
        return -1;
    }
    rc = GetSecurityInfo(h, SE_FILE_OBJECT,
                         OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                         &owner, NULL, &dacl, NULL, &sd);
    if (rc == ERROR_SUCCESS && owner != NULL && dacl != NULL) {
        cv_win_identity own;
        LPSTR owner_text = NULL;
        if (cv_win_current_identity(&own, NULL, 0) == 0 &&
            ConvertSidToStringSidA(owner, &owner_text)) {
            int ok = strcmp(owner_text, own.sid) == 0;
            LocalFree(owner_text);
            if (ok) {
                ACL_SIZE_INFORMATION acl_info;
                if (GetAclInformation(dacl, &acl_info, sizeof(acl_info),
                                      AclSizeInformation)) {
                    int saw_owner = 0;
                    int allowed = 1;
                    for (DWORD i = 0; i < acl_info.AceCount; i++) {
                        LPVOID ace = NULL;
                        ACE_HEADER *hdr;
                        if (!GetAce(dacl, i, &ace) || ace == NULL) {
                            allowed = 0;
                            break;
                        }
                        hdr = (ACE_HEADER *)ace;
                        if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                            PSID sid = (PSID)&((ACCESS_ALLOWED_ACE *)ace)
                                           ->SidStart;
                            if (IsValidSid(sid) && EqualSid(sid, owner)) {
                                saw_owner = 1;
                            } else if (IsValidSid(sid) &&
                                       IsWellKnownSid(sid, WinLocalSystemSid)) {
                                /* Wine derives directory DACLs from POSIX
                                 * modes and always includes Local System. */
                            } else {
                                allowed = 0;
                                break;
                            }
                        }
                    }
                    is_private = saw_owner && allowed;
                }
            }
        }
    }
    if (sd != NULL) {
        LocalFree(sd);
    }
    CloseHandle(h);
    if (!is_private) {
        set_err(err, err_size,
                "directory %s is not owned with a current-user-only DACL",
                path);
        return -1;
    }
    return 0;
}

int cv_fd_size(int fd, long long *size)
{
    struct _stat64 st;

    if (_fstat64(fd, &st) != 0) {
        return -1;
    }
    *size = (long long)st.st_size;
    return 0;
}

int cv_open_temp(const char *path, char **tmp_path_out)
{
    unsigned char noise[8];
    int fd = -1;

    for (int attempt = 0; attempt < 32; attempt++) {
        char *tmp = malloc(strlen(path) + 48);
        SECURITY_ATTRIBUTES sa;
        PSECURITY_DESCRIPTOR sd = NULL;
        HANDLE h;

        if (tmp == NULL) {
            return -1;
        }
        if (cv_random_bytes(noise, sizeof(noise)) != 0) {
            free(tmp);
            return -1;
        }
        snprintf(tmp, strlen(path) + 48, "%s.tmp.%d.%02x%02x%02x%02x",
                 path, cv_getpid(), noise[0], noise[1], noise[2], noise[3]);
        if (win_private_security_attributes(&sa, &sd, NULL, 0) != 0) {
            free(tmp);
            return -1;
        }
        h = CreateFileA(tmp, GENERIC_READ | GENERIC_WRITE, 0, &sa,
                        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        LocalFree(sd);
        if (h != INVALID_HANDLE_VALUE) {
            if (!win_handle_is_regular(h)) {
                CloseHandle(h);
                free(tmp);
                return -1;
            }
            fd = _open_osfhandle((intptr_t)h, _O_RDWR | _O_BINARY);
            if (fd >= 0) {
                *tmp_path_out = tmp;
                return fd;
            }
            CloseHandle(h);
            free(tmp);
            return -1;
        }
        {
            DWORD de = GetLastError();
            free(tmp);
            if (de != ERROR_FILE_EXISTS && de != ERROR_ALREADY_EXISTS) {
                return -1;
            }
        }
    }
    return -1;
}

#else

void cv_platform_init(void)
{
}

int cv_getpid(void)
{
    return (int)getpid();
}

int cv_self_path(char *out, size_t out_size, char *err, size_t err_size)
{
    if (out == NULL || out_size < 2) {
        set_err(err, err_size, "invalid self path request");
        return -1;
    }
#if defined(__linux__)
    {
        ssize_t n = readlink("/proc/self/exe", out, out_size - 1);
        if (n <= 0 || (size_t)n >= out_size) {
            set_err(err, err_size, "cannot determine executable path: %s",
                    strerror(errno));
            return -1;
        }
        out[n] = '\0';
        return 0;
    }
#elif defined(__FreeBSD__)
    {
        int mib[4];
        size_t len = out_size - 1;

        mib[0] = CTL_KERN;
        mib[1] = KERN_PROC;
        mib[2] = KERN_PROC_PATHNAME;
        mib[3] = -1;
        if (sysctl(mib, 4, out, &len, NULL, 0) != 0 || len == 0 ||
            len >= out_size) {
            set_err(err, err_size, "cannot determine executable path: %s",
                    strerror(errno));
            return -1;
        }
        out[len] = '\0';
        return 0;
    }
#else
    (void)out;
    set_err(err, err_size, "cannot determine executable path");
    return -1;
#endif
}

#ifdef CV_TEST_HOOKS
static int test_random_mode;

void cv_test_random_set_mode(int mode)
{
    test_random_mode = mode;
}
#endif

int cv_random_bytes(unsigned char *buf, size_t len)
{
#if defined(__FreeBSD__)
    if (buf == NULL && len != 0) {
        return -1;
    }
    arc4random_buf(buf, len);
    return 0;
#else
    size_t off = 0;

#if defined(__linux__)
#ifdef CV_TEST_HOOKS
    if (test_random_mode == 2) {
        return -1;
    }
    if (test_random_mode != 1)
#endif
    while (off < len) {
        ssize_t n = getrandom(buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ENOSYS) {
                break;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    if (off == len) {
        return 0;
    }
#endif
    {
        int fd = open("/dev/urandom", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            return -1;
        }
        while (off < len) {
            ssize_t n = read(fd, buf + off, len - off);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                close(fd);
                return -1;
            }
            if (n == 0) {
                close(fd);
                return -1;
            }
            off += (size_t)n;
        }
        close(fd);
    }
    return 0;
#endif
}

static volatile sig_atomic_t prompt_signal = 0;

static void prompt_signal_handler(int sig)
{
    prompt_signal = (sig_atomic_t)sig;
}

static int write_all_fd(int fd, const char *data, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n;
        if (prompt_signal != 0) {
            return -1;
        }
        n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Return 0 on success, -1 on error/empty, -2 on signal, -3 on NUL,
 * -4 when the value exceeds the destination capacity. */
static int read_secret_fd(int fd, unsigned char erase, unsigned char kill,
                          int report_eof, char *out, size_t out_size)
{
    size_t len = 0;
    int eof = 0;

    if (out_size == 0) {
        return -1;
    }
    for (;;) {
        ssize_t n;
        int rc;
        if (prompt_signal != 0) {
            cv_cleanse(out, len);
            return -2;
        }
        n = read(fd, out + len, 1);
        if (n < 0) {
            if (errno == EINTR) {
                if (prompt_signal != 0) {
                    cv_cleanse(out, len);
                    return -2;
                }
                continue;
            }
            cv_cleanse(out, len);
            return -1;
        }
        if (n == 0) {
            eof = 1;
            break;
        }
        if (erase != 0 && (unsigned char)out[len] == erase) {
            if (len > 0) {
                out[--len] = '\0';
            } else {
                out[0] = '\0';
            }
            continue;
        }
        if (kill != 0 && (unsigned char)out[len] == kill) {
            cv_cleanse(out, out_size);
            len = 0;
            continue;
        }
        rc = prompt_byte_take(out[len], out, out_size, &len);
        if (rc == 0) {
            break;
        }
        if (rc < 0) {
            cv_cleanse(out, out_size);
            return rc;
        }
    }
    if (prompt_signal != 0) {
        cv_cleanse(out, out_size);
        return -2;
    }
    if (eof && len == 0 && report_eof) {
        out[0] = '\0';
        return -6;
    }
    out[len] = '\0';
    return len > 0 ? 0 : -5;
}

typedef struct {
    int fd;
    unsigned char erase;
    unsigned char kill;
    int report_eof;
} posix_prompt_ctx;

static int posix_prompt_write(void *ctx, const char *data, size_t len)
{
    posix_prompt_ctx *posix = (posix_prompt_ctx *)ctx;
    return write_all_fd(posix->fd, data, len);
}

static int posix_prompt_read(void *ctx, char *out, size_t out_size)
{
    posix_prompt_ctx *posix = (posix_prompt_ctx *)ctx;
    return read_secret_fd(posix->fd, posix->erase, posix->kill,
                          posix->report_eof, out, out_size);
}

static int posix_prompt_impl(const char *prompt, const char *confirm_prompt,
                             int allow_empty, int hide_echo,
                             const char *no_terminal_error,
                             const char *read_error, char *out,
                             size_t out_size, char *err, size_t err_size)
{
    int tty = -1;
    struct termios old_term;
    struct termios new_term;
    int have_term = 0;
    static const int signals[3] = {SIGINT, SIGTERM, SIGHUP};
    struct sigaction old_actions[3];
    int installed = 0;
    struct sigaction action;
    int sig = 0;
    int rc = -1;
    posix_prompt_ctx ctx;

    tty = open("/dev/tty", O_RDWR | O_NOCTTY);
    if (tty < 0) {
        set_err(err, err_size, "%s", no_terminal_error);
        return -1;
    }
    prompt_signal = 0;
    memset(&action, 0, sizeof(action));
    action.sa_handler = prompt_signal_handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    for (int i = 0; i < 3; i++) {
        if (sigaction(signals[i], &action, &old_actions[i]) != 0) {
            set_err(err, err_size, "cannot install signal handler: %s",
                    strerror(errno));
            goto done;
        }
        installed++;
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.fd = tty;
    ctx.report_eof = !hide_echo;
    if (hide_echo) {
        if (tcgetattr(tty, &old_term) != 0) {
            set_err(err, err_size, "cannot read terminal settings: %s",
                    strerror(errno));
            goto done;
        }
        new_term = old_term;
        new_term.c_lflag &= (tcflag_t)~(ECHO | ICANON);
        new_term.c_cc[VMIN] = 1;
        new_term.c_cc[VTIME] = 0;
        if (tcsetattr(tty, TCSAFLUSH, &new_term) != 0) {
            set_err(err, err_size, "cannot disable terminal echo: %s",
                    strerror(errno));
            goto done;
        }
        have_term = 1;
        ctx.erase = (unsigned char)new_term.c_cc[VERASE];
        ctx.kill = (unsigned char)new_term.c_cc[VKILL];
    }
    if (prompt_signal != 0) {
        goto done;
    }
    rc = prompt_collect(posix_prompt_write, posix_prompt_read, &ctx,
                        hide_echo ? "\n" : "", "cannot write terminal",
                        read_error, prompt, hide_echo ? confirm_prompt : NULL,
                        hide_echo ? allow_empty : 1, out, out_size, err,
                        err_size);
    if (prompt_signal != 0) {
        goto done;
    }

done:
    if (have_term) {
        (void)tcsetattr(tty, TCSAFLUSH, &old_term);
    }
    sig = (int)prompt_signal;
    for (int i = 0; i < installed; i++) {
        (void)sigaction(signals[i], &old_actions[i], NULL);
    }
    if (sig == 0) {
        sig = (int)prompt_signal;
    }
    prompt_signal = 0;
    close(tty);
    if (sig != 0) {
        struct sigaction default_action;
        memset(&default_action, 0, sizeof(default_action));
        default_action.sa_handler = SIG_DFL;
        sigemptyset(&default_action.sa_mask);
        (void)sigaction(sig, &default_action, NULL);
        raise(sig);
        _exit(128 + sig);
    }
    return rc;
}

int cv_prompt_secret(const char *prompt, const char *confirm_prompt,
                     char *out, size_t out_size, char *err,
                     size_t err_size)
{
    return posix_prompt_impl(prompt, confirm_prompt, 0, 1,
                             "no terminal for passphrase; set "
                             "VALLETTY_PASSPHRASE or use --passphrase-file",
                             "cannot read passphrase", out, out_size, err,
                             err_size);
}

int cv_prompt_secret_allow_empty(const char *prompt, char *out,
                                 size_t out_size, char *err, size_t err_size)
{
    return posix_prompt_impl(prompt, NULL, 1, 1,
                             "no terminal for vault passphrase; use an "
                             "active agent grant or run in a terminal",
                             "cannot read passphrase", out, out_size, err,
                             err_size);
}

int cv_prompt_secret_allow_empty_confirm(const char *prompt,
                                         const char *confirm_prompt,
                                         char *out, size_t out_size, char *err,
                                         size_t err_size)
{
    return posix_prompt_impl(prompt, confirm_prompt, 1, 1,
                             "no terminal for passphrase; set "
                             "VALLETTY_PASSPHRASE or use --passphrase-file",
                             "cannot read passphrase", out, out_size, err,
                             err_size);
}

int cv_prompt_line(const char *prompt, char *out, size_t out_size, char *err,
                   size_t err_size)
{
    return posix_prompt_impl(prompt, NULL, 1, 0, "no terminal for response",
                             "cannot read response", out, out_size, err,
                             err_size);
}

/* Existing parent directories may be symlinks (for example a symlinked home
 * or temporary directory); follow them while creating missing directories.
 * Callers that require a non-symlink final directory validate it separately. */
static int mkdir_p_is_dir(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

int cv_write_stdout_direct(const char *data, size_t len)
{
    size_t off = 0;
    struct sigaction old_action;
    struct sigaction ignore;
    int changed = 0;
    int rc = 0;

    if (data == NULL && len > 0) {
        return -1;
    }
    if (sigaction(SIGPIPE, NULL, &old_action) == 0 &&
        old_action.sa_handler != SIG_IGN) {
        memset(&ignore, 0, sizeof(ignore));
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        if (sigaction(SIGPIPE, &ignore, NULL) == 0) {
            changed = 1;
        }
    }
    while (off < len) {
        ssize_t n = write(STDOUT_FILENO, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -1;
            break;
        }
        if (n == 0) {
            rc = -1;
            break;
        }
        off += (size_t)n;
    }
    if (changed) {
        (void)sigaction(SIGPIPE, &old_action, NULL);
    }
    return rc;
}

int cv_mkdir_p(const char *dir, char *err, size_t err_size)
{
    char *copy = cv_strdup(dir);
    size_t len;
    int rc = 0;

    if (copy == NULL) {
        set_err(err, err_size, "out of memory");
        return -1;
    }
    len = strlen(copy);
    while (len > 1 && copy[len - 1] == '/') {
        copy[--len] = '\0';
    }
    for (char *p = copy + (copy[0] == '/' ? 1 : 0);; p++) {
        if (*p == '/' || *p == '\0') {
            char saved = *p;
            int existed;
            *p = '\0';
            if (copy[0] != '\0') {
                existed = (mkdir(copy, 0700) == 0);
                if (!existed && errno != EEXIST) {
                    set_err(err, err_size, "cannot create %s: %s", copy,
                            strerror(errno));
                    rc = -1;
                    break;
                }
                if (!mkdir_p_is_dir(copy)) {
                    set_err(err, err_size, "%s is not a directory", copy);
                    rc = -1;
                    break;
                }
            }
            *p = saved;
            if (saved == '\0') {
                break;
            }
        }
    }
    free(copy);
    return rc;
}

int cv_path_exists(const char *path)
{
    struct stat st;

    if (lstat(path, &st) == 0) {
        return 1;
    }
    if (errno == ENOENT) {
        return 0;
    }
    return -1;
}

int cv_is_dir(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

int cv_is_regular(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

int cv_is_symlink_path(const char *path)
{
    struct stat st;

    if (lstat(path, &st) == 0) {
        return S_ISLNK(st.st_mode) ? 1 : 0;
    }
    if (errno == ENOENT) {
        return 0;
    }
    return -1;
}

int cv_is_socket_path(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0 && S_ISSOCK(st.st_mode);
}

int cv_remove_file(const char *path)
{
#ifdef CV_TEST_HOOKS
    if (test_remove_fail_path[0] != '\0' &&
        strcmp(test_remove_fail_path, path) == 0) {
        errno = EACCES;
        return -1;
    }
#endif
    return unlink(path);
}

int cv_rename_replace(const char *from, const char *to)
{
    return rename(from, to);
}

int cv_open_read_safe(const char *path)
{
    return open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
}

int cv_open_private_lock(const char *path)
{
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);

    if (fd >= 0) {
        (void)fchmod(fd, 0600);
    }
    return fd;
}

int cv_lock_exclusive(int fd)
{
    struct flock lock;

    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    lock.l_start = 0;
    lock.l_len = 0;
    while (fcntl(fd, F_SETLKW, &lock) != 0) {
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
    return 0;
}

int cv_fsync(int fd)
{
    return fsync(fd);
}

int cv_fsync_parent(const char *path)
{
    char *copy;
    char *slash;
    const char *dir;
    int fd;
    int rc;
    int saved;

    if (path == NULL) {
        errno = EINVAL;
        return -1;
    }
    copy = strdup(path);
    if (copy == NULL) {
        return -1;
    }
    slash = strrchr(copy, '/');
    if (slash == NULL) {
        dir = ".";
    } else if (slash == copy) {
        slash[1] = '\0';
        dir = copy;
    } else {
        *slash = '\0';
        dir = copy;
    }
#ifdef O_DIRECTORY
    fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
#else
    fd = open(dir, O_RDONLY | O_CLOEXEC);
#endif
    if (fd < 0) {
        saved = errno;
        free(copy);
        errno = saved;
        return -1;
    }
    rc = fsync(fd);
    saved = errno;
    close(fd);
    free(copy);
    if (rc != 0 && saved != EINVAL && saved != ENOTSUP && saved != EROFS) {
        errno = saved;
        return -1;
    }
    return 0;
}

int cv_fd_is_regular(int fd)
{
    struct stat st;

    return fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
}

#if defined(__linux__)
static int posix_fd_acl_permissive(int fd)
{
    unsigned char *buf = NULL;
    ssize_t size;
    size_t off;
    int permissive = 0;

    size = fgetxattr(fd, "system.posix_acl_access", NULL, 0);
    if (size < 0) {
        if (errno == ENODATA || errno == ENOTSUP || errno == EOPNOTSUPP) {
            return 0;
        }
        return 1;
    }
    if (size == 0 || size > 65536 || (size_t)size < 4) {
        return size == 0 ? 0 : 1;
    }
    buf = malloc((size_t)size);
    if (buf == NULL) {
        return 1;
    }
    size = fgetxattr(fd, "system.posix_acl_access", buf, (size_t)size);
    if (size < 0) {
        free(buf);
        return 1;
    }
    for (off = 4; off + 8 <= (size_t)size; off += 8) {
        uint16_t tag;
        uint16_t perm;
        memcpy(&tag, buf + off, 2);
        memcpy(&perm, buf + off + 2, 2);
        if (tag == 0x01) {
            continue; /* ACL_USER_OBJ */
        }
        if (perm != 0) {
            permissive = 1;
            break;
        }
    }
    free(buf);
    return permissive;
}
#else
static int posix_fd_acl_permissive(int fd)
{
    (void)fd;
    return 0;
}
#endif

int cv_fd_mode_private(int fd, int *is_private)
{
    struct stat st;

    if (is_private == NULL || fstat(fd, &st) != 0) {
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        *is_private = 0;
        return -1;
    }
    *is_private = st.st_uid == geteuid() && (st.st_mode & 077) == 0 &&
                  !posix_fd_acl_permissive(fd);
    return 0;
}

int cv_validate_parent_dir(const char *path, char *err, size_t err_size)
{
    char *copy;
    char *slash;
    const char *dir;
    struct stat st;
    int fd;
    int fd_flags;
    int permissive = 0;

    if (path == NULL || path[0] == '\0') {
        set_err(err, err_size, "invalid file path");
        return -1;
    }
    copy = strdup(path);
    if (copy == NULL) {
        set_err(err, err_size, "out of memory");
        return -1;
    }
    slash = strrchr(copy, '/');
    if (slash == NULL) {
        dir = ".";
    } else if (slash == copy) {
        slash[1] = '\0';
        dir = copy;
    } else {
        *slash = '\0';
        dir = copy;
    }
    if (lstat(dir, &st) != 0) {
        set_err(err, err_size, "cannot inspect parent directory %s: %s", dir,
                strerror(errno));
        free(copy);
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        set_err(err, err_size, "parent directory %s is a symlink", dir);
        free(copy);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        set_err(err, err_size, "%s is not a directory", dir);
        free(copy);
        return -1;
    }
    if (st.st_uid != geteuid()) {
        set_err(err, err_size, "parent directory %s is not owned by you", dir);
        free(copy);
        return -1;
    }
    if ((st.st_mode & 022) != 0) {
        set_err(err, err_size,
                "parent directory %s is group or world writable", dir);
        free(copy);
        return -1;
    }
#ifdef O_DIRECTORY
    fd_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#else
    fd_flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
#endif
    fd = open(dir, fd_flags);
    if (fd < 0) {
        set_err(err, err_size, "cannot open parent directory %s: %s", dir,
                strerror(errno));
        free(copy);
        return -1;
    }
#ifdef __linux__
    permissive = posix_fd_acl_permissive(fd);
#endif
    close(fd);
    free(copy);
    if (permissive) {
        set_err(err, err_size,
                "parent directory has a permissive extended ACL");
        return -1;
    }
    return 0;
}

int cv_validate_private_dir(const char *path, char *err, size_t err_size)
{
    struct stat st;

    if (path == NULL || path[0] == '\0') {
        set_err(err, err_size, "invalid directory path");
        return -1;
    }
    if (lstat(path, &st) != 0) {
        set_err(err, err_size, "cannot inspect directory %s: %s", path,
                strerror(errno));
        return -1;
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        set_err(err, err_size, "directory %s is not a private directory", path);
        return -1;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        set_err(err, err_size,
                "directory %s has unsafe ownership or permissions", path);
        return -1;
    }
    return 0;
}

int cv_fd_size(int fd, long long *size)
{
    struct stat st;

    if (fstat(fd, &st) != 0) {
        return -1;
    }
    *size = (long long)st.st_size;
    return 0;
}

int cv_open_temp(const char *path, char **tmp_path_out)
{
    char *tmp = malloc(strlen(path) + 16);
    int fd;

    if (tmp == NULL) {
        return -1;
    }
    sprintf(tmp, "%s.tmp.XXXXXX", path);
    fd = mkstemp(tmp);
    if (fd < 0) {
        free(tmp);
        return -1;
    }
    (void)fchmod(fd, 0600);
    *tmp_path_out = tmp;
    return fd;
}

#endif

#ifdef _WIN32
static int win_env_name_eq(const char *entry, const char *name)
{
    size_t i = 0;

    while (entry[i] != '\0' && entry[i] != '=') {
        char e = entry[i];
        char n = name[i];
        if (n == '\0') return 0;
        if (e >= 'A' && e <= 'Z') e = (char)(e - 'A' + 'a');
        if (n >= 'A' && n <= 'Z') n = (char)(n - 'A' + 'a');
        if (e != n) return 0;
        i++;
    }
    return entry[i] == '=' && name[i] == '\0';
}

static int win_env_entry_compare(const void *a, const void *b)
{
    const char *ea = *(const char *const *)a;
    const char *eb = *(const char *const *)b;
    size_t ia = 0;
    size_t ib = 0;

    while (ea[ia] != '\0' && ea[ia] != '=' && eb[ib] != '\0' &&
           eb[ib] != '=') {
        unsigned char ca = (unsigned char)ea[ia];
        unsigned char cb = (unsigned char)eb[ib];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return ca < cb ? -1 : 1;
        ia++;
        ib++;
    }
    if ((ea[ia] == '=' || ea[ia] == '\0') &&
        (eb[ib] == '=' || eb[ib] == '\0')) {
        return 0;
    }
    if (ea[ia] == '=' || ea[ia] == '\0') return -1;
    return 1;
}

static int win_append_cmdline(char **buf, size_t *len, size_t *cap,
                              const char *arg)
{
    size_t need = strlen(arg) * 2 + 4;
    int quote = strchr(arg, ' ') != NULL || strchr(arg, '\t') != NULL ||
                strchr(arg, '"') != NULL || *arg == '\0';

    while (*len + need + 1 > *cap) {
        size_t ncap = *cap == 0 ? 256 : *cap * 2;
        char *nb = realloc(*buf, ncap);
        if (nb == NULL) return -1;
        *buf = nb;
        *cap = ncap;
    }
    if (*len > 0) (*buf)[(*len)++] = ' ';
    if (!quote) {
        size_t l = strlen(arg);
        memcpy(*buf + *len, arg, l);
        *len += l;
    } else {
        size_t slashes = 0;
        (*buf)[(*len)++] = '"';
        for (const char *p = arg;; p++) {
            if (*p == '\\') {
                slashes++;
            } else if (*p == '"') {
                for (size_t i = 0; i < slashes * 2 + 1; i++)
                    (*buf)[(*len)++] = '\\';
                (*buf)[(*len)++] = '"';
                slashes = 0;
            } else if (*p == '\0') {
                for (size_t i = 0; i < slashes * 2; i++)
                    (*buf)[(*len)++] = '\\';
                break;
            } else {
                for (size_t i = 0; i < slashes; i++)
                    (*buf)[(*len)++] = '\\';
                slashes = 0;
                (*buf)[(*len)++] = *p;
            }
        }
        (*buf)[(*len)++] = '"';
    }
    (*buf)[*len] = '\0';
    return 0;
}

int cv_run_editor(const char *editor, const char *path, char *err,
                  size_t err_size)
{
    char *path_arg = NULL;
    size_t plen = 0;
    size_t pcap = 0;
    char *cmd = NULL;
    size_t elen;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD exit_code = 1;

    if (editor == NULL || path == NULL) {
        set_err(err, err_size, "no editor configured");
        return -1;
    }
    while (*editor != '\0' && (*editor == ' ' || *editor == '\t')) editor++;
    if (*editor == '\0') {
        set_err(err, err_size, "no editor configured");
        return -1;
    }
    if (win_append_cmdline(&path_arg, &plen, &pcap, path) != 0) {
        free(path_arg);
        set_err(err, err_size, "out of memory");
        return -1;
    }
    elen = strlen(editor);
    cmd = malloc(elen + 1 + strlen(path_arg) + 1);
    if (cmd == NULL) {
        free(path_arg);
        set_err(err, err_size, "out of memory");
        return -1;
    }
    memcpy(cmd, editor, elen);
    cmd[elen] = ' ';
    strcpy(cmd + elen + 1, path_arg);
    free(path_arg);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si,
                        &pi)) {
        free(cmd);
        set_err(err, err_size, "cannot start editor");
        return -1;
    }
    free(cmd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code != 0) {
        set_err(err, err_size, "editor failed");
        return -1;
    }
    return 0;
}

int cv_exec_command_with_env(char *const argv[], const struct cv_env_var *vars,
                             size_t count, char *err, size_t err_size)
{
    char *env_block_orig = NULL;
    char **entries = NULL;
    size_t entry_count = 0;
    size_t entry_cap = 0;
    cv_secret_arena work;
    char *block = NULL;
    size_t block_len = 0;
    char *cmdline = NULL;
    size_t cmd_len = 0;
    size_t cmd_cap = 0;
    size_t total = 0;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD exit_code = 1;
    int rc = -1;

    if (argv == NULL || argv[0] == NULL) {
        set_err(err, err_size, "missing command");
        return -1;
    }
    cv_secret_arena_init(&work);
    env_block_orig = GetEnvironmentStringsA();
    if (env_block_orig == NULL) {
        set_err(err, err_size, "cannot read environment");
        goto done;
    }
    for (char *p = env_block_orig; *p != '\0'; p += strlen(p) + 1) {
        int overridden = 0;
        const char *eq = strchr(p, '=');
        if (eq == NULL || eq == p) continue;
        for (size_t j = 0; j < count; j++) {
            if (vars[j].name != NULL && win_env_name_eq(p, vars[j].name)) {
                overridden = 1;
                break;
            }
        }
        if (overridden) continue;
        if (entry_count == entry_cap) {
            size_t ncap = entry_cap == 0 ? 64 : entry_cap * 2;
            char **ne = realloc(entries, ncap * sizeof(*ne));
            if (ne == NULL) {
                set_err(err, err_size, "out of memory");
                goto done;
            }
            entries = ne;
            entry_cap = ncap;
        }
        entries[entry_count++] = p;
    }
    for (size_t j = 0; j < count; j++) {
        size_t need;
        char *s;
        if (vars[j].name == NULL || vars[j].value == NULL) continue;
        need = strlen(vars[j].name) + 1 + strlen(vars[j].value) + 1;
        if (cv_secret_arena_alloc(&work, need, (void **)&s, err,
                                  err_size) != 0) {
            goto done;
        }
        snprintf(s, need, "%s=%s", vars[j].name, vars[j].value);
        if (entry_count == entry_cap) {
            size_t ncap = entry_cap == 0 ? 64 : entry_cap * 2;
            char **ne = realloc(entries, ncap * sizeof(*ne));
            if (ne == NULL) {
                set_err(err, err_size, "out of memory");
                goto done;
            }
            entries = ne;
            entry_cap = ncap;
        }
        entries[entry_count++] = s;
    }
    qsort(entries, entry_count, sizeof(*entries), win_env_entry_compare);
    for (size_t i = 0; i < entry_count; i++) total += strlen(entries[i]) + 1;
    total += 2;
    if (cv_secret_arena_alloc(&work, total, (void **)&block, err,
                              err_size) != 0) {
        goto done;
    }
    for (size_t i = 0; i < entry_count; i++) {
        size_t l = strlen(entries[i]);
        memcpy(block + block_len, entries[i], l + 1);
        block_len += l + 1;
    }
    block[block_len++] = '\0';
    for (size_t i = 0; argv[i] != NULL; i++) {
        if (win_append_cmdline(&cmdline, &cmd_len, &cmd_cap, argv[i]) != 0) {
            set_err(err, err_size, "out of memory");
            goto done;
        }
    }
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, 0, block, NULL,
                        &si, &pi)) {
        set_err(err, err_size, "cannot start command");
        goto done;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    rc = (int)exit_code;

done:
    if (env_block_orig != NULL) FreeEnvironmentStringsA(env_block_orig);
    free(entries);
    free(cmdline);
    cv_secret_arena_release(&work);
    return rc;
}
#else
int cv_run_editor(const char *editor, const char *path, char *err,
                  size_t err_size)
{
    char *copy;
    char *argv[64];
    size_t argc = 0;
    char *p;
    pid_t pid;
    int status = 0;

    if (editor == NULL || path == NULL) {
        set_err(err, err_size, "no editor configured");
        return -1;
    }
    copy = cv_strdup(editor);
    if (copy == NULL) {
        set_err(err, err_size, "out of memory");
        return -1;
    }
    p = copy;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t') *p++ = '\0';
        if (*p == '\0') break;
        if (argc + 2 >= sizeof(argv) / sizeof(argv[0])) {
            free(copy);
            set_err(err, err_size, "editor command is too long");
            return -1;
        }
        argv[argc++] = p;
        while (*p != '\0' && *p != ' ' && *p != '\t') p++;
    }
    if (argc == 0) {
        free(copy);
        set_err(err, err_size, "no editor configured");
        return -1;
    }
    argv[argc++] = (char *)path;
    argv[argc] = NULL;
    pid = fork();
    if (pid < 0) {
        free(copy);
        set_err(err, err_size, "cannot start editor: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    free(copy);
    for (;;) {
        pid_t w = waitpid(pid, &status, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            set_err(err, err_size, "cannot wait for editor: %s",
                    strerror(errno));
            return -1;
        }
        break;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        set_err(err, err_size, "editor failed");
        return -1;
    }
    return 0;
}

extern char **environ;

int cv_exec_command_with_env(char *const argv[], const struct cv_env_var *vars,
                             size_t count, char *err, size_t err_size)
{
    size_t env_count = 0;
    size_t total;
    char **envp = NULL;
    size_t out = 0;
    char **saved_environ;
    cv_secret_arena work;
    int saved_errno;

    if (argv == NULL || argv[0] == NULL) {
        set_err(err, err_size, "missing command");
        return -1;
    }
    cv_secret_arena_init(&work);
    for (char **p = environ; p != NULL && *p != NULL; p++) env_count++;
    if (env_count > SIZE_MAX - count - 1) {
        set_err(err, err_size, "environment is too large");
        return -1;
    }
    total = env_count + count + 1;
    envp = calloc(total, sizeof(*envp));
    if (envp == NULL) {
        set_err(err, err_size, "out of memory");
        return -1;
    }
    for (char **p = environ; p != NULL && *p != NULL; p++) {
        const char *eq = strchr(*p, '=');
        size_t name_len = eq == NULL ? 0 : (size_t)(eq - *p);
        int overridden = 0;
        if (eq != NULL && name_len > 0) {
            for (size_t j = 0; j < count; j++) {
                if (vars[j].name != NULL &&
                    strlen(vars[j].name) == name_len &&
                    memcmp(vars[j].name, *p, name_len) == 0) {
                    overridden = 1;
                    break;
                }
            }
        }
        if (!overridden && out < total - 1) envp[out++] = *p;
    }
    for (size_t j = 0; j < count; j++) {
        size_t need;
        char *s;
        if (vars[j].name == NULL || vars[j].value == NULL) continue;
        need = strlen(vars[j].name) + 1 + strlen(vars[j].value) + 1;
        if (cv_secret_arena_alloc(&work, need, (void **)&s, err,
                                  err_size) != 0) {
            free(envp);
            cv_secret_arena_release(&work);
            return -1;
        }
        snprintf(s, need, "%s=%s", vars[j].name, vars[j].value);
        if (out < total - 1) envp[out++] = s;
    }
    envp[out] = NULL;
    saved_environ = environ;
    environ = envp;
    execvp(argv[0], argv);
    saved_errno = errno;
    environ = saved_environ;
    free(envp);
    cv_secret_arena_release(&work);
    set_err(err, err_size, "cannot start %s: %s", argv[0],
            strerror(saved_errno));
    errno = saved_errno;
    return -1;
}
#endif

#ifdef _WIN32
int cv_getcwd(char *out, size_t out_size)
{
    if (out == NULL || out_size == 0 || out_size > 0xffffffffUL) return -1;
    if (_getcwd(out, (int)out_size) == NULL) return -1;
    cv_path_forward_slashes(out);
    return 0;
}

int cv_wipe_and_remove_file(const char *path, size_t len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    char zeros[4096];
    size_t done = 0;

    memset(zeros, 0, sizeof(zeros));
    if (h != INVALID_HANDLE_VALUE) {
        while (done < len) {
            size_t chunk = len - done > sizeof(zeros) ? sizeof(zeros) : len - done;
            DWORD written = 0;
            if (!WriteFile(h, zeros, (DWORD)chunk, &written, NULL) || written == 0)
                break;
            done += written;
        }
        (void)FlushFileBuffers(h);
        CloseHandle(h);
    }
    return DeleteFileA(path) ? 0 : -1;
}
#else
int cv_getcwd(char *out, size_t out_size)
{
    if (out == NULL || out_size == 0) return -1;
    if (getcwd(out, out_size) == NULL) return -1;
    return 0;
}

int cv_wipe_and_remove_file(const char *path, size_t len)
{
    int fd = open(path, O_WRONLY);
    static const unsigned char zeros[4096] = {0};
    size_t done = 0;

    if (fd >= 0) {
        while (done < len) {
            size_t chunk = len - done > sizeof(zeros) ? sizeof(zeros) : len - done;
            ssize_t n = write(fd, zeros, chunk);
            if (n <= 0) break;
            done += (size_t)n;
        }
        (void)fsync(fd);
        close(fd);
    }
    return unlink(path) == 0 ? 0 : -1;
}
#endif
