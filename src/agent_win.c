#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <accctrl.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <errno.h>
#include <io.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"
#include "agent_core.h"
#include "crypto.h"
#include "env_block.h"
#include "platform.h"
#include "secure.h"
#include "vault.h"

#ifndef CV_BUILD_VERSION
#define CV_BUILD_VERSION "unknown"
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif
#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif
#ifndef ERROR_PIPE_CONNECTED
#define ERROR_PIPE_CONNECTED 535
#endif

#define CV_WIN_PIPE_BUF 4096u

#if defined(CV_TEST_HOOKS)
static int test_win_cancel_calls;
static int test_win_cancel_waits;
#endif

static void win_cancel_overlapped(HANDLE pipe, OVERLAPPED *ov)
{
    DWORD ignored = 0;

    if (pipe == INVALID_HANDLE_VALUE || pipe == NULL || ov == NULL) {
        return;
    }
#if defined(CV_TEST_HOOKS)
    test_win_cancel_calls++;
#endif
    if (!CancelIoEx(pipe, ov)) {
        DWORD e = GetLastError();
        if (e != ERROR_NOT_FOUND) {
            /* The operation still completes or is already completing; wait
             * below so buffers/OVERLAPPED are never freed while in use. */
        }
    }
    (void)GetOverlappedResult(pipe, ov, &ignored, TRUE);
#if defined(CV_TEST_HOOKS)
    test_win_cancel_waits++;
#endif
}

#if defined(CV_TEST_HOOKS)
/* Test-only identity injection for the real pipe acceptance, server
 * verification, and shell authorization decision paths. Modes are always zero
 * in production builds, which never define CV_TEST_HOOKS. */
static int test_win_peer_mode;
static int test_win_peer_alive;
static cv_win_identity test_win_peer_identity;
static int test_win_server_mode;
static cv_win_identity test_win_server_identity;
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

static const wchar_t passphrase_env_name_w[] =
    L"VALLETTY_PASSPHRASE";
static const wchar_t old_passphrase_env_name_w[] =
    L"GIT_CREDENTIAL_VAULT_PASSPHRASE";

static int env_passphrase_state(void)
{
    wchar_t *src = GetEnvironmentStringsW();
    int found;

    if (src == NULL) {
        return -1;
    }
    found = cv_env_block_has_w(src, passphrase_env_name_w);
    if (!found) {
        found = cv_env_block_has_w(src, old_passphrase_env_name_w);
    }
    FreeEnvironmentStringsW(src);
    return found;
}

/* Filter a caller-owned wide environment block into owned ANSI storage.
 * The source block is only read and never wiped. Both the filtered wide block
 * and the ANSI copy are owned and wiped before release. */
static char *win_filter_env_block_w(const wchar_t *src, size_t *out_len,
                                    char *err, size_t err_size)
{
    wchar_t *filtered = NULL;
    size_t wsize;
    size_t ansi_cap = 0;
    char *out = NULL;
    char *dst;
    const wchar_t *p;

    if (src == NULL) {
        set_err(err, err_size, "cannot read environment for agent startup");
        return NULL;
    }
    {
        wchar_t *first = NULL;
        size_t first_size =
            cv_env_block_filter_size_w(src, passphrase_env_name_w);

        if (first_size == 0 || first_size > SIZE_MAX / sizeof(wchar_t)) {
            set_err(err, err_size, "cannot build agent environment");
            return NULL;
        }
        first = malloc(first_size * sizeof(wchar_t));
        if (first == NULL) {
            set_err(err, err_size, "out of memory");
            return NULL;
        }
        if (cv_env_block_filter_w(src, passphrase_env_name_w, first,
                                  first_size) != 0) {
            cv_env_block_wipe_w(first);
            free(first);
            set_err(err, err_size, "cannot build agent environment");
            return NULL;
        }
        wsize = cv_env_block_filter_size_w(first, old_passphrase_env_name_w);
        if (wsize == 0 || wsize > SIZE_MAX / sizeof(wchar_t)) {
            cv_env_block_wipe_w(first);
            free(first);
            set_err(err, err_size, "cannot build agent environment");
            return NULL;
        }
        filtered = malloc(wsize * sizeof(wchar_t));
        if (filtered == NULL) {
            cv_env_block_wipe_w(first);
            free(first);
            set_err(err, err_size, "out of memory");
            return NULL;
        }
        if (cv_env_block_filter_w(first, old_passphrase_env_name_w,
                                  filtered, wsize) != 0) {
            cv_env_block_wipe_w(first);
            free(first);
            cv_env_block_wipe_w(filtered);
            free(filtered);
            set_err(err, err_size, "cannot build agent environment");
            return NULL;
        }
        cv_env_block_wipe_w(first);
        free(first);
    }
    for (p = filtered; *p != L'\0'; p += wcslen(p) + 1) {
        int n = WideCharToMultiByte(CP_ACP, 0, p, -1, NULL, 0, NULL, NULL);
        if (n <= 0 || (size_t)n > SIZE_MAX - ansi_cap) {
            cv_env_block_wipe_w(filtered);
            free(filtered);
            set_err(err, err_size, "cannot convert agent environment");
            return NULL;
        }
        ansi_cap += (size_t)n;
    }
    if (ansi_cap > SIZE_MAX - 2) {
        cv_env_block_wipe_w(filtered);
        free(filtered);
        set_err(err, err_size, "cannot build agent environment");
        return NULL;
    }
    ansi_cap += 2;
    out = malloc(ansi_cap);
    if (out == NULL) {
        cv_env_block_wipe_w(filtered);
        free(filtered);
        set_err(err, err_size, "out of memory");
        return NULL;
    }
    dst = out;
    for (p = filtered; *p != L'\0'; p += wcslen(p) + 1) {
        int n = WideCharToMultiByte(CP_ACP, 0, p, -1, dst,
                                    (int)(out + ansi_cap - dst), NULL, NULL);
        if (n <= 0) {
            cv_env_block_wipe_w(filtered);
            free(filtered);
            memset(out, 0, ansi_cap);
            free(out);
            set_err(err, err_size, "cannot convert agent environment");
            return NULL;
        }
        dst += n;
    }
    dst[0] = '\0';
    dst[1] = '\0';
    if (out_len != NULL) {
        *out_len = (size_t)(dst - out) + 2;
    }
    cv_env_block_wipe_w(filtered);
    free(filtered);
    return out;
}

static char *build_agent_env_block(char *err, size_t err_size)
{
    wchar_t *src = GetEnvironmentStringsW();
    char *block;

    if (src == NULL) {
        set_err(err, err_size, "cannot read environment for agent startup");
        return NULL;
    }
    block = win_filter_env_block_w(src, NULL, err, err_size);
    FreeEnvironmentStringsW(src);
    return block;
}

static int agent_dir_path(char *out, size_t out_size, char *err,
                          size_t err_size)
{
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    const char *local = getenv("LOCALAPPDATA");
    const char *app = getenv("APPDATA");
    const char *home = getenv("USERPROFILE");
    int n;

    if (xdg != NULL && xdg[0] != '\0') {
        n = snprintf(out, out_size, "%s/valletty", xdg);
    } else if (local != NULL && local[0] != '\0') {
        n = snprintf(out, out_size, "%s/valletty", local);
    } else if (app != NULL && app[0] != '\0') {
        n = snprintf(out, out_size, "%s/valletty", app);
    } else if (home != NULL && home[0] != '\0') {
        n = snprintf(out, out_size, "%s/.cache/valletty", home);
    } else {
        set_err(err, err_size,
                "cannot locate agent directory: set LOCALAPPDATA or "
                "USERPROFILE");
        return -1;
    }
    if (n < 0 || (size_t)n >= out_size) {
        set_err(err, err_size, "agent directory path is too long");
        return -1;
    }
    cv_path_forward_slashes(out);
    return 0;
}

static int agent_lock_path(char *out, size_t out_size, char *err,
                           size_t err_size)
{
    char dir[4096];
    int n;

    if (agent_dir_path(dir, sizeof(dir), err, err_size) != 0) {
        return -1;
    }
    n = snprintf(out, out_size, "%s/agent.lock", dir);
    if (n < 0 || (size_t)n >= out_size) {
        set_err(err, err_size, "agent lock path is too long");
        return -1;
    }
    return 0;
}

int cv_agent_socket_path(char *out, size_t out_size, char *err,
                         size_t err_size)
{
    return cv_win_pipe_name(out, out_size, err, err_size);
}

static int write_status(const char *status)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;

    if (out == INVALID_HANDLE_VALUE || out == NULL) {
        return -1;
    }
    return WriteFile(out, status, (DWORD)strlen(status), &written, NULL)
               ? 0
               : -1;
}

static int parse_u64_decimal(const char *text, ULONGLONG *out)
{
    ULONGLONG value = 0;

    if (text == NULL || text[0] == '\0') {
        return -1;
    }
    for (; *text != '\0'; text++) {
        unsigned int digit;
        if (*text < '0' || *text > '9') {
            return -1;
        }
        digit = (unsigned int)(*text - '0');
        if (value > (ULLONG_MAX - digit) / 10ULL) {
            return -1;
        }
        value = value * 10ULL + digit;
    }
    *out = value;
    return 0;
}

static int win_peer_identity_ok(const cv_win_identity *peer,
                                 const cv_win_identity *daemon,
                                 int shell_grant)
{
    if (peer == NULL || daemon == NULL || peer->sid[0] == '\0' ||
        daemon->sid[0] == '\0') {
        return 0;
    }
    if (strcmp(peer->sid, daemon->sid) != 0) {
        return 0;
    }
    if (peer->integrity < daemon->integrity) {
        return 0;
    }
    if (shell_grant && peer->session != daemon->session) {
        return 0;
    }
    return 1;
}

static int win_shell_chain_matches(const cv_win_snapshot *snap,
                                   unsigned long long anchor_pid,
                                   unsigned long long anchor_start,
                                   unsigned long client_pid)
{
    unsigned long current;
    cv_win_proc_entry current_proc;

    if (snap == NULL || anchor_pid == 0 || anchor_pid > 0xffffffffULL ||
        anchor_start == 0 || client_pid == 0) {
        return 0;
    }
    current = client_pid;
    if (!cv_win_snapshot_find(snap, current, &current_proc) ||
        current_proc.created == 0) {
        return 0;
    }
    for (int depth = 0; depth <= CV_AGENT_ANCESTOR_MAX; depth++) {
        if ((unsigned long long)current == anchor_pid) {
            return current_proc.created == anchor_start ? 1 : 0;
        }
        if (current_proc.ppid == 0 || current_proc.ppid == current) {
            return 0;
        }
        if (depth == CV_AGENT_ANCESTOR_MAX) {
            return 0;
        }
        {
            cv_win_proc_entry parent_proc;
            if (!cv_win_snapshot_find(snap, current_proc.ppid,
                                      &parent_proc) ||
                parent_proc.created == 0) {
                return 0;
            }
            if (!cv_process_start_not_after(parent_proc.created,
                                            current_proc.created)) {
                return 0;
            }
            current = current_proc.ppid;
            current_proc = parent_proc;
        }
    }
    return 0;
}

static int win_image_equals_ci(const char *image, const char *name)
{
    if (image == NULL || name == NULL) {
        return 0;
    }
    while (*image != '\0' && *name != '\0') {
        char a = *image;
        char b = *name;
        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (char)(b - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
        image++;
        name++;
    }
    return *image == '\0' && *name == '\0';
}

/* Git Bash/MSYS2 runs native Windows programs under a short-lived fork proxy
 * shell that exits when the command returns. That proxy is not the user's
 * shell, so skip consecutive MSYS shell ancestors to reach the persistent
 * shell that launched the command. */
static int win_image_is_msys_shell(const char *image)
{
    return win_image_equals_ci(image, "bash.exe") ||
           win_image_equals_ci(image, "sh.exe") ||
           win_image_equals_ci(image, "dash.exe") ||
           win_image_equals_ci(image, "zsh.exe");
}

static int win_select_anchor_proc(const cv_win_snapshot *snap,
                                  unsigned long client_pid,
                                  cv_win_proc_entry *anchor_out)
{
    cv_win_proc_entry client_proc;
    cv_win_proc_entry parent_proc;
    unsigned long seen[CV_AGENT_ANCESTOR_MAX + 2];
    size_t seen_count = 0;
    int depth = 1;

    if (snap == NULL || anchor_out == NULL || client_pid == 0) {
        return -1;
    }
    if (!cv_win_snapshot_find(snap, client_pid, &client_proc) ||
        client_proc.created == 0) {
        return -1;
    }
    if (client_proc.ppid == 0 || client_proc.ppid == client_pid) {
        return -1;
    }
    if (!cv_win_snapshot_find(snap, client_proc.ppid, &parent_proc) ||
        parent_proc.created == 0) {
        return -1;
    }
    if (!cv_process_start_not_after(parent_proc.created,
                                    client_proc.created)) {
        return -1;
    }
    seen[seen_count++] = client_proc.pid;
    seen[seen_count++] = parent_proc.pid;
    while (win_image_is_msys_shell(parent_proc.image)) {
        cv_win_proc_entry next_proc;

        if (depth >= CV_AGENT_ANCESTOR_MAX) {
            return -1;
        }
        if (parent_proc.ppid == 0 || parent_proc.ppid == parent_proc.pid) {
            return -1;
        }
        for (size_t i = 0; i < seen_count; i++) {
            if (seen[i] == parent_proc.ppid) {
                return -1;
            }
        }
        if (!cv_win_snapshot_find(snap, parent_proc.ppid, &next_proc) ||
            next_proc.created == 0) {
            return -1;
        }
        if (!cv_process_start_not_after(next_proc.created,
                                        parent_proc.created)) {
            return -1;
        }
        depth++;
        if (seen_count >= sizeof(seen) / sizeof(seen[0])) {
            return -1;
        }
        seen[seen_count++] = next_proc.pid;
        if (!win_image_is_msys_shell(next_proc.image)) {
            break;
        }
        parent_proc = next_proc;
    }
    *anchor_out = parent_proc;
    return 0;
}

static int win_resolve_anchor(unsigned long client_pid,
                              cv_process_identity *anchor_out)
{
    cv_win_snapshot snap;
    cv_win_proc_entry client_proc;
    cv_win_proc_entry anchor_proc;
    unsigned long long created = 0;
    int alive = 0;
    int rc = -1;

    if (anchor_out == NULL) {
        return -1;
    }
    anchor_out->pid = 0;
    anchor_out->start = 0;
    if (client_pid == 0) {
        return -1;
    }
    if (cv_win_snapshot_load(&snap) != 0) {
        return -1;
    }
    if (!cv_win_snapshot_find(&snap, client_pid, &client_proc) ||
        client_proc.created == 0) {
        goto done;
    }
    if (cv_win_process_times(client_pid, &created, &alive) != 0 || !alive ||
        created != client_proc.created) {
        goto done;
    }
    if (win_select_anchor_proc(&snap, client_pid, &anchor_proc) != 0) {
        goto done;
    }
    if (cv_win_process_times(anchor_proc.pid, &created, &alive) != 0 ||
        !alive || created != anchor_proc.created || created == 0) {
        goto done;
    }
    anchor_out->pid = (unsigned long long)anchor_proc.pid;
    anchor_out->start = created;
    rc = 0;

done:
    cv_win_snapshot_free(&snap);
    return rc;
}

static int win_anchor_identity_ok(const cv_process_identity *anchor,
                                  const cv_win_identity *expected)
{
    cv_win_identity actual;
    unsigned long long created = 0;
    int alive = 0;

    if (anchor == NULL || expected == NULL || expected->sid[0] == '\0') {
        return 0;
    }
    if (anchor->pid == 0 || anchor->pid > 0xffffffffULL ||
        anchor->start == 0) {
        return 0;
    }
    if (cv_win_process_identity((unsigned long)anchor->pid, &created,
                                &actual, &alive) != 0 ||
        !alive || created != anchor->start || actual.sid[0] == '\0') {
        return 0;
    }
    (void)actual.integrity;
    return strcmp(actual.sid, expected->sid) == 0 &&
           actual.session == expected->session;
}

static int win_validate_local_anchor(const cv_process_identity *anchor,
                                     char *err, size_t err_size)
{
    cv_win_identity own;

    if (anchor == NULL ||
        cv_win_current_identity(&own, err, err_size) != 0 ||
        !win_anchor_identity_ok(anchor, &own)) {
        set_err(err, err_size,
                "cannot determine shell anchor; use --allow-all "
                "for a global grant");
        return -1;
    }
    return 0;
}

static int win_anchor_alive(const cv_process_identity *anchor, void *ctx)
{
    (void)ctx;
    return cv_win_process_alive_identity(anchor->pid, anchor->start);
}

static int win_client_process_identity(DWORD pid,
                                       unsigned long long *created_out,
                                       cv_win_identity *identity,
                                       int *alive_out)
{
#if defined(CV_TEST_HOOKS)
    if (test_win_peer_mode == 1) {
        return -1;
    }
    if (test_win_peer_mode == 2) {
        *created_out = 1;
        *identity = test_win_peer_identity;
        *alive_out = test_win_peer_alive;
        return 0;
    }
#endif
    return cv_win_process_identity((unsigned long)pid, created_out, identity,
                                   alive_out);
}

#if defined(CV_TEST_HOOKS)
static int win_server_process_identity(DWORD pid,
                                       unsigned long long *created_out,
                                       cv_win_identity *identity,
                                       int *alive_out)
{
    if (test_win_server_mode == 1) {
        return -1;
    }
    if (test_win_server_mode == 2 || test_win_server_mode == 3) {
        *created_out = 1;
        *identity = test_win_server_identity;
        *alive_out = test_win_server_mode == 2 ? 1 : 0;
        return 0;
    }
    return cv_win_process_identity((unsigned long)pid, created_out, identity,
                                   alive_out);
}
#endif

static int read_key_stdin(cv_secure_buf *secret, size_t *len_out)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    unsigned char header[4];
    DWORD got = 0;
    uint32_t len;

    if (in == INVALID_HANDLE_VALUE || in == NULL) {
        return -1;
    }
    if (!ReadFile(in, header, 4, &got, NULL) || got != 4) {
        return -1;
    }
    len = (uint32_t)header[0] | ((uint32_t)header[1] << 8) |
          ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);
    if (len < CV_VAULT_KEY_LEN + CV_VAULT_SALT_LEN + 1 ||
        len > CV_VAULT_KEY_LEN + CV_VAULT_SALT_LEN +
                  CV_AGENT_VAULT_PATH_MAX) {
        return -1;
    }
    if (cv_secure_alloc_locked(secret, (size_t)len, NULL, 0) != 0) {
        return -1;
    }
    got = 0;
    while (got < len) {
        DWORD n = 0;
        if (!ReadFile(in, (unsigned char *)secret->data + got, len - got, &n,
                      NULL) ||
            n == 0) {
            return -1;
        }
        got += n;
    }
    {
        const unsigned char *path = (const unsigned char *)secret->data +
                                    CV_VAULT_KEY_LEN + CV_VAULT_SALT_LEN;
        size_t path_limit = (size_t)len - CV_VAULT_KEY_LEN -
                            CV_VAULT_SALT_LEN;
        if (path[path_limit - 1] != '\0' ||
            memchr(path, '\0', path_limit - 1) != NULL) {
            return -1;
        }
    }
    *len_out = len;
    CloseHandle(in);
    return 0;
}

/* ------------------------------------------------------------ pipe I/O */

typedef struct {
    HANDLE pipe;
    HANDLE event;
    OVERLAPPED ov;
    int pending;
} cv_win_client_pipe;

static int win_pipe_write_until(HANDLE pipe, HANDLE event, OVERLAPPED *ov,
                                int *pending, const void *data, size_t len,
                                ULONGLONG deadline)
{
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0;

    if (pending != NULL) {
        *pending = 0;
    }
    while (off < len) {
        DWORD written = 0;
        BOOL ok;
        DWORD wlen = (DWORD)(len - off);

        memset(ov, 0, sizeof(*ov));
        ov->hEvent = event;
        ResetEvent(event);
        ok = WriteFile(pipe, p + off, wlen, &written, ov);
        if (!ok) {
            DWORD err = GetLastError();
            ULONGLONG now;
            if (err != ERROR_IO_PENDING) {
                return -1;
            }
            if (pending != NULL) {
                *pending = 1;
            }
            now = GetTickCount64();
            if (now >= deadline) {
                win_cancel_overlapped(pipe, ov);
                if (pending != NULL) {
                    *pending = 0;
                }
                return -1;
            }
            if (WaitForSingleObject(event, (DWORD)(deadline - now)) !=
                WAIT_OBJECT_0) {
                win_cancel_overlapped(pipe, ov);
                if (pending != NULL) {
                    *pending = 0;
                }
                return -1;
            }
            if (!GetOverlappedResult(pipe, ov, &written, FALSE)) {
                if (pending != NULL) {
                    *pending = 0;
                }
                return -1;
            }
            if (pending != NULL) {
                *pending = 0;
            }
        }
        if (written == 0) {
            return -1;
        }
        off += written;
    }
    return 0;
}

static int win_pipe_read_until(HANDLE pipe, HANDLE event, OVERLAPPED *ov,
                               int *pending, void *out, size_t len,
                               ULONGLONG deadline, int *closed_out)
{
    unsigned char *p = (unsigned char *)out;
    size_t off = 0;

    if (closed_out != NULL) {
        *closed_out = 0;
    }
    if (pending != NULL) {
        *pending = 0;
    }
    while (off < len) {
        DWORD got = 0;
        BOOL ok;
        DWORD rlen = (DWORD)(len - off);

        memset(ov, 0, sizeof(*ov));
        ov->hEvent = event;
        ResetEvent(event);
        ok = ReadFile(pipe, p + off, rlen, &got, ov);
        if (!ok) {
            DWORD err = GetLastError();
            ULONGLONG now;
            if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED ||
                err == ERROR_NO_DATA) {
                if (closed_out != NULL) {
                    *closed_out = 1;
                }
                return -1;
            }
            if (err != ERROR_IO_PENDING) {
                return -1;
            }
            if (pending != NULL) {
                *pending = 1;
            }
            now = GetTickCount64();
            if (now >= deadline) {
                win_cancel_overlapped(pipe, ov);
                if (pending != NULL) {
                    *pending = 0;
                }
                return -1;
            }
            if (WaitForSingleObject(event, (DWORD)(deadline - now)) !=
                WAIT_OBJECT_0) {
                win_cancel_overlapped(pipe, ov);
                if (pending != NULL) {
                    *pending = 0;
                }
                return -1;
            }
            if (!GetOverlappedResult(pipe, ov, &got, FALSE)) {
                DWORD e2 = GetLastError();
                if (pending != NULL) {
                    *pending = 0;
                }
                if (e2 == ERROR_BROKEN_PIPE ||
                    e2 == ERROR_PIPE_NOT_CONNECTED ||
                    e2 == ERROR_NO_DATA) {
                    if (closed_out != NULL) {
                        *closed_out = 1;
                    }
                }
                return -1;
            }
            if (pending != NULL) {
                *pending = 0;
            }
        }
        if (got == 0) {
            if (closed_out != NULL) {
                *closed_out = 1;
            }
            return -1;
        }
        off += got;
    }
    return 0;
}

static void win_client_pipe_close(cv_win_client_pipe *cp)
{
    if (cp->pipe != INVALID_HANDLE_VALUE && cp->pipe != NULL) {
        if (cp->pending) {
            win_cancel_overlapped(cp->pipe, &cp->ov);
            cp->pending = 0;
        } else {
            (void)CancelIoEx(cp->pipe, NULL);
        }
        CloseHandle(cp->pipe);
        cp->pipe = INVALID_HANDLE_VALUE;
    }
    if (cp->event != INVALID_HANDLE_VALUE && cp->event != NULL) {
        CloseHandle(cp->event);
        cp->event = INVALID_HANDLE_VALUE;
    }
}

/* Connect to the current user's agent pipe within deadline. Return 0 when
 * connected, 1 when the pipe does not exist, and -1 on error. */
static int win_pipe_connect(const char *name, ULONGLONG deadline,
                            cv_win_client_pipe *cp, char *err,
                            size_t err_size)
{
    memset(cp, 0, sizeof(*cp));
    cp->pipe = INVALID_HANDLE_VALUE;
    cp->event = INVALID_HANDLE_VALUE;
    for (;;) {
        HANDLE h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                               OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
                                   SECURITY_IDENTIFICATION,
                               NULL);
        if (h != INVALID_HANDLE_VALUE) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (ev == NULL) {
                CloseHandle(h);
                set_err(err, err_size, "cannot create agent I/O event");
                return -1;
            }
            cp->pipe = h;
            cp->event = ev;
            return 0;
        }
        {
            DWORD e = GetLastError();
            if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
                return 1;
            }
            if (e == ERROR_PIPE_BUSY) {
                ULONGLONG now = GetTickCount64();
                DWORD wait_ms;
                if (now >= deadline) {
                    set_err(err, err_size, "agent pipe is busy");
                    return -1;
                }
                wait_ms = (DWORD)(deadline - now);
                if (wait_ms > 50) {
                    wait_ms = 50;
                }
                if (WaitNamedPipeA(name, wait_ms)) {
                    continue;
                }
                {
                    DWORD e2 = GetLastError();
                    if (e2 == ERROR_FILE_NOT_FOUND ||
                        e2 == ERROR_PATH_NOT_FOUND) {
                        return 1;
                    }
                }
                continue;
            }
            if (e == ERROR_ACCESS_DENIED) {
                set_err(err, err_size, "agent pipe access denied");
                return -1;
            }
            set_err(err, err_size, "cannot connect to agent pipe: %lu",
                    (unsigned long)e);
            return -1;
        }
    }
}

static int win_verify_pipe_server_ex(HANDLE pipe, DWORD *server_pid_out,
                                     unsigned long long *server_created_out,
                                     HANDLE *process_handle_out,
                                     int require_session, char *err,
                                     size_t err_size)
{
    DWORD server_pid = 0;
    cv_win_identity server;
    cv_win_identity own;
    unsigned long long created = 0;
    int alive = 0;
    HANDLE proc = NULL;
    int rc = -1;

    if (process_handle_out != NULL) {
        *process_handle_out = NULL;
    }
#if defined(CV_TEST_HOOKS)
    if (test_win_server_mode == 4) {
        set_err(err, err_size, "cannot determine agent server process");
        return -1;
    }
#endif
    if (!GetNamedPipeServerProcessId(pipe, &server_pid) ||
        server_pid == 0) {
        set_err(err, err_size, "cannot determine agent server process");
        return -1;
    }
#if defined(CV_TEST_HOOKS)
    if (test_win_server_mode != 0) {
        if (win_server_process_identity(server_pid, &created, &server,
                                        &alive) != 0 || server.sid[0] == '\0' ||
            !alive || created == 0) {
            set_err(err, err_size, "cannot verify agent server identity");
            return -1;
        }
    } else
#endif
    {
        if (cv_win_open_process_identity(server_pid, (void **)&proc,
                                         &created, &server, &alive) != 0 ||
            server.sid[0] == '\0' || !alive || created == 0) {
            if (proc != NULL) {
                CloseHandle(proc);
            }
            set_err(err, err_size, "cannot verify agent server identity");
            return -1;
        }
    }
    if (cv_win_current_identity(&own, err, err_size) != 0) {
        goto done;
    }
    if (strcmp(server.sid, own.sid) != 0) {
        set_err(err, err_size, "agent server is not owned by current user");
        goto done;
    }
    if (server.integrity < own.integrity) {
        set_err(err, err_size, "agent server integrity is lower than client");
        goto done;
    }
    if (require_session && server.session != own.session) {
        set_err(err, err_size, "agent server session does not match client");
        goto done;
    }
    if (server_pid_out != NULL) {
        *server_pid_out = server_pid;
    }
    if (server_created_out != NULL) {
        *server_created_out = created;
    }
    if (process_handle_out != NULL) {
        *process_handle_out = proc;
        proc = NULL;
    }
    rc = 0;

done:
    if (proc != NULL) {
        CloseHandle(proc);
    }
    return rc;
}

#if defined(CV_TEST_HOOKS)
static int win_verify_pipe_server(HANDLE pipe, DWORD *server_pid_out,
                                  unsigned long long *server_created_out,
                                  char *err, size_t err_size)
{
    return win_verify_pipe_server_ex(pipe, server_pid_out,
                                     server_created_out, NULL, 1, err,
                                     err_size);
}
#endif

static int win_pipe_read_frame(cv_win_client_pipe *cp, cv_agent_buffer *out,
                               cv_secret_arena *arena, ULONGLONG deadline)
{
    unsigned char header[4];
    unsigned char *chunk = NULL;
    uint32_t frame_len;
    size_t remaining;
    int closed = 0;
    int rc = -1;

    cv_agent_buffer_clear(out);
    cv_agent_buffer_init_arena(out, CV_AGENT_REPLY_MAX, arena);
    if (win_pipe_read_until(cp->pipe, cp->event, &cp->ov, &cp->pending,
                            header, sizeof(header), deadline, &closed) != 0) {
        goto done;
    }
    frame_len = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16) |
                ((uint32_t)header[2] << 8) | (uint32_t)header[3];
    if (frame_len < CV_AGENT_FRAME_MIN || frame_len > CV_AGENT_FRAME_MAX ||
        cv_agent_buffer_append(out, (const char *)header, sizeof(header)) !=
            0) {
        goto done;
    }
    if (cv_secret_arena_alloc(arena, 4096, (void **)&chunk, NULL, 0) != 0) {
        goto done;
    }
    remaining = frame_len;
    while (remaining > 0) {
        size_t want = remaining > 4096 ? 4096 : remaining;
        if (win_pipe_read_until(cp->pipe, cp->event, &cp->ov, &cp->pending,
                                chunk, want, deadline, &closed) != 0 ||
            cv_agent_buffer_append(out, (const char *)chunk, want) != 0) {
            goto done;
        }
        remaining -= want;
    }
    rc = 0;

done:
    if (chunk != NULL) {
        cv_secret_arena_free(arena, chunk);
    }
    if (rc != 0) {
        cv_agent_buffer_clear(out);
    }
    return rc;
}

static int win_client_connect_verify(const char *pipe_name, ULONGLONG deadline,
                                     cv_win_client_pipe *cp,
                                     DWORD *server_pid_out,
                                     unsigned long long *server_created_out,
                                     HANDLE *process_handle_out,
                                     int require_session, char *err,
                                     size_t err_size)
{
    int conn_rc = win_pipe_connect(pipe_name, deadline, cp, err, err_size);

    if (conn_rc != 0) {
        return conn_rc;
    }
    if (win_verify_pipe_server_ex(cp->pipe, server_pid_out,
                                  server_created_out, process_handle_out,
                                  require_session, err, err_size) != 0) {
        win_client_pipe_close(cp);
        return -1;
    }
    return 0;
}

static int win_client_exchange(cv_win_client_pipe *cp,
                               const cv_agent_buffer *request,
                               cv_agent_buffer *reply,
                               cv_secret_arena *arena, ULONGLONG deadline,
                               char *err, size_t err_size,
                               const char *failure)
{
    if (win_pipe_write_until(cp->pipe, cp->event, &cp->ov, &cp->pending,
                             request->data, request->len, deadline) != 0 ||
        win_pipe_read_frame(cp, reply, arena, deadline) != 0) {
        if (err != NULL && err_size > 0 && failure != NULL) {
            set_err(err, err_size, "%s", failure);
        }
        return -1;
    }
    return 0;
}

/* --------------------------------------------------- protocol handlers */

typedef struct cv_win_server_ctx cv_win_server_ctx;
typedef struct cv_win_conn cv_win_conn;

struct cv_win_server_ctx {
    cv_agent_server server;
    cv_win_identity daemon;
};

enum cv_win_conn_state {
    CV_WIN_CONN_IDLE = 0,
    CV_WIN_CONN_READ = 1,
    CV_WIN_CONN_WRITE = 2
};

struct cv_win_conn {
    HANDLE pipe;
    HANDLE event;
    OVERLAPPED ov;
    enum cv_win_conn_state state;
    cv_agent_protocol proto;
    unsigned char *read_chunk;
    int read_pending;
    int write_pending;
    ULONGLONG deadline;
    DWORD client_pid;
    unsigned long long client_created;
    cv_win_identity client;
};

typedef struct {
    const cv_win_snapshot *snap;
    DWORD client_pid;
} win_shell_match_ctx;

static int win_now_ms(void *ctx, unsigned long long *now_out)
{
    (void)ctx;
    if (now_out == NULL) {
        return -1;
    }
    *now_out = (unsigned long long)GetTickCount64();
    return 0;
}

static int win_shell_chain_grant_match(const cv_shell_grant *grant,
                                       void *ctx)
{
    const win_shell_match_ctx *match = (const win_shell_match_ctx *)ctx;

    return win_shell_chain_matches(match->snap, grant->anchor.pid,
                                   grant->anchor.start,
                                   match->client_pid);
}

static int win_shell_grant_authorized(void *ctx, void *owner,
                                      const cv_grant_state *state)
{
    cv_win_server_ctx *sctx = (cv_win_server_ctx *)ctx;
    cv_win_conn *conn = (cv_win_conn *)owner;
    cv_win_snapshot snap;
    cv_win_proc_entry client_entry;
    win_shell_match_ctx match;
    int ok;

    if (!win_peer_identity_ok(&conn->client, &sctx->daemon, 1) ||
        conn->client_created == 0) {
        return 0;
    }
    if (cv_win_snapshot_load(&snap) != 0) {
        return 0;
    }
    if (!cv_win_snapshot_find(&snap, conn->client_pid, &client_entry) ||
        client_entry.created == 0 ||
        client_entry.created != conn->client_created) {
        cv_win_snapshot_free(&snap);
        return 0;
    }
    match.snap = &snap;
    match.client_pid = conn->client_pid;
    ok = cv_grant_state_authorizes_shell(state, win_shell_chain_grant_match,
                                         &match);
    cv_win_snapshot_free(&snap);
    return ok;
}

static int win_resolve_shell_anchor(void *ctx, void *owner,
                                    const cv_process_identity *captured,
                                    cv_process_identity *anchor_out)
{
    cv_win_server_ctx *sctx = (cv_win_server_ctx *)ctx;
    cv_win_conn *conn = (cv_win_conn *)owner;
    cv_process_identity resolved;
    unsigned long long created = 0;
    int alive = 0;

    if (captured == NULL || anchor_out == NULL || captured->pid == 0 ||
        captured->start == 0) {
        return -1;
    }
    if (!win_peer_identity_ok(&conn->client, &sctx->daemon, 1) ||
        conn->client_created == 0) {
        return -1;
    }
    if (cv_win_process_times(conn->client_pid, &created, &alive) != 0 ||
        !alive || created != conn->client_created) {
        return -1;
    }
    if (win_resolve_anchor(conn->client_pid, &resolved) != 0 ||
        !cv_process_identity_equal(&resolved, captured) ||
        !win_anchor_identity_ok(&resolved, &sctx->daemon)) {
        return -1;
    }
    *anchor_out = resolved;
    return 0;
}

static void win_conn_close(cv_win_conn *conn)
{
    if (conn->pipe != INVALID_HANDLE_VALUE && conn->pipe != NULL) {
        if (conn->read_pending || conn->write_pending) {
            win_cancel_overlapped(conn->pipe, &conn->ov);
        } else {
            (void)CancelIoEx(conn->pipe, NULL);
        }
        CloseHandle(conn->pipe);
        conn->pipe = INVALID_HANDLE_VALUE;
    }
    if (conn->event != INVALID_HANDLE_VALUE && conn->event != NULL) {
        CloseHandle(conn->event);
        conn->event = INVALID_HANDLE_VALUE;
    }
    if (conn->read_chunk != NULL && conn->proto.arena != NULL) {
        cv_secret_arena_free(conn->proto.arena, conn->read_chunk);
    }
    conn->read_chunk = NULL;
    cv_agent_protocol_clear(&conn->proto);
    conn->proto.arena = NULL;
    conn->proto.owner = NULL;
    conn->state = CV_WIN_CONN_IDLE;
    conn->read_pending = 0;
    conn->write_pending = 0;
    conn->deadline = 0;
    conn->client_pid = 0;
    conn->client_created = 0;
    memset(&conn->client, 0, sizeof(conn->client));
}

static void conn_begin_read(cv_win_conn *conn, cv_win_server_ctx *ctx);

static void conn_finish_write(cv_win_conn *conn, cv_win_server_ctx *ctx)
{
    if (conn->proto.keep_after_reply &&
        conn->proto.phase == CV_AGENT_PHASE_PROOF) {
        conn->proto.keep_after_reply = 0;
        cv_agent_protocol_reset_reply(&conn->proto);
        conn->state = CV_WIN_CONN_READ;
        conn->deadline = GetTickCount64() + CV_AGENT_IO_TIMEOUT_MS;
        conn_begin_read(conn, ctx);
    } else {
        win_conn_close(conn);
    }
}

static void conn_begin_write(cv_win_conn *conn, cv_win_server_ctx *ctx)
{
    DWORD written = 0;
    BOOL ok;

    if (conn->pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    if (conn->proto.reply_data.data == NULL ||
        conn->proto.reply_sent >= conn->proto.reply_data.len) {
        win_conn_close(conn);
        return;
    }
    conn->state = CV_WIN_CONN_WRITE;
    memset(&conn->ov, 0, sizeof(conn->ov));
    conn->ov.hEvent = conn->event;
    ResetEvent(conn->event);
    ok = WriteFile(conn->pipe,
                   conn->proto.reply_data.data + conn->proto.reply_sent,
                   (DWORD)(conn->proto.reply_data.len - conn->proto.reply_sent),
                   &written, &conn->ov);
    if (!ok) {
        DWORD e = GetLastError();
        if (e == ERROR_IO_PENDING) {
            conn->write_pending = 1;
            return;
        }
        win_conn_close(conn);
        return;
    }
    conn->write_pending = 0;
    conn->proto.reply_sent += written;
    if (conn->proto.reply_sent < conn->proto.reply_data.len) {
        conn_begin_write(conn, ctx);
        return;
    }
    conn_finish_write(conn, ctx);
}

static void conn_write_complete(cv_win_conn *conn, cv_win_server_ctx *ctx,
                                DWORD written)
{
    conn->write_pending = 0;
    if (conn->pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    if (written == 0) {
        win_conn_close(conn);
        return;
    }
    conn->proto.reply_sent += written;
    if (conn->proto.reply_sent < conn->proto.reply_data.len) {
        conn_begin_write(conn, ctx);
        return;
    }
    conn_finish_write(conn, ctx);
}

static void conn_send_error(cv_win_conn *conn, cv_win_server_ctx *ctx,
                            uint16_t code)
{
    if (cv_agent_protocol_error_reply(&conn->proto, code) != 0) {
        win_conn_close(conn);
        return;
    }
    conn->deadline = GetTickCount64() + CV_AGENT_IO_TIMEOUT_MS;
    conn_begin_write(conn, ctx);
}

static void conn_read_complete(cv_win_conn *conn, cv_win_server_ctx *ctx,
                               DWORD got);

static void conn_process_request_buffer(cv_win_conn *conn,
                                        cv_win_server_ctx *ctx)
{
    for (;;) {
        cv_agent_frame frame;
        uint16_t err_code = 0;
        int took;
        int result;
        int sl;

        if (conn->pipe == INVALID_HANDLE_VALUE) {
            return;
        }
        sl = cv_agent_protocol_starts_stable_lock(&conn->proto.request_buf);
        if (sl == 0) {
            conn_begin_read(conn, ctx);
            return;
        }
        if (sl == 1) {
            (void)cv_agent_protocol_handle_stable_lock(&conn->proto);
            cv_agent_protocol_reset_request(&conn->proto);
            return;
        }
        took = cv_agent_protocol_take_frame(&conn->proto, &frame, &err_code);
        if (took == 0) {
            conn_begin_read(conn, ctx);
            return;
        }
        if (took < 0) {
            cv_agent_protocol_reset_request(&conn->proto);
            conn_send_error(conn, ctx,
                            err_code == CV_AGENT_ERR_VERSION
                                ? CV_AGENT_ERR_VERSION
                                : CV_AGENT_ERR_MALFORMED);
            return;
        }
        result = cv_agent_protocol_handle_frame(&conn->proto,
                                                &ctx->server, &frame);
        cv_agent_protocol_reset_request(&conn->proto);
        if (result == -2) {
            ctx->server.fatal = 1;
            win_conn_close(conn);
            return;
        }
        if (result < 0) {
            win_conn_close(conn);
            return;
        }
        if (conn->proto.lock_requested) {
            return;
        }
        conn->state = CV_WIN_CONN_WRITE;
        conn->deadline = GetTickCount64() + CV_AGENT_IO_TIMEOUT_MS;
        conn_begin_write(conn, ctx);
        return;
    }
}

static void conn_read_complete(cv_win_conn *conn, cv_win_server_ctx *ctx,
                               DWORD got)
{
    conn->read_pending = 0;
    if (conn->pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    if (got == 0) {
        win_conn_close(conn);
        return;
    }
    if (cv_agent_buffer_append(&conn->proto.request_buf,
                               (const char *)conn->read_chunk, got) != 0) {
        win_conn_close(conn);
        return;
    }
    conn_process_request_buffer(conn, ctx);
}

static void conn_begin_read(cv_win_conn *conn, cv_win_server_ctx *ctx)
{
    DWORD got = 0;
    BOOL ok;

    if (conn->pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    if (conn->read_chunk == NULL) {
        if (cv_secret_arena_alloc(conn->proto.arena, CV_WIN_PIPE_BUF,
                                  (void **)&conn->read_chunk, NULL, 0) != 0) {
            win_conn_close(conn);
            return;
        }
    }
    conn->state = CV_WIN_CONN_READ;
    memset(&conn->ov, 0, sizeof(conn->ov));
    conn->ov.hEvent = conn->event;
    ResetEvent(conn->event);
    ok = ReadFile(conn->pipe, conn->read_chunk, CV_WIN_PIPE_BUF, &got,
                  &conn->ov);
    if (!ok) {
        DWORD e = GetLastError();
        if (e == ERROR_IO_PENDING) {
            conn->read_pending = 1;
            return;
        }
        win_conn_close(conn);
        return;
    }
    conn->read_pending = 0;
    /* Process synchronous completion without recursing into the event loop. */
    if (got == 0) {
        win_conn_close(conn);
        return;
    }
    if (cv_agent_buffer_append(&conn->proto.request_buf,
                               (const char *)conn->read_chunk, got) != 0) {
        win_conn_close(conn);
        return;
    }
    conn_process_request_buffer(conn, ctx);
}

static HANDLE win_create_pipe_instance(const char *name, int first, char *err,
                                       size_t err_size)
{
    cv_win_identity own;
    PSID user = NULL;
    PACL dacl = NULL;
    SECURITY_DESCRIPTOR sd;
    SECURITY_ATTRIBUTES sa;
    EXPLICIT_ACCESS_A ea;
    DWORD open_mode;
    DWORD pipe_mode;
    HANDLE h;

    if (cv_win_current_identity(&own, err, err_size) != 0) {
        return INVALID_HANDLE_VALUE;
    }
    if (!ConvertStringSidToSidA(own.sid, &user) || user == NULL) {
        set_err(err, err_size, "cannot build agent pipe owner SID");
        return INVALID_HANDLE_VALUE;
    }
    memset(&ea, 0, sizeof(ea));
    ea.grfAccessPermissions = GENERIC_ALL;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = (LPSTR)user;
    if (SetEntriesInAclA(1, &ea, NULL, &dacl) != ERROR_SUCCESS ||
        dacl == NULL) {
        LocalFree(user);
        set_err(err, err_size, "cannot build agent pipe ACL");
        return INVALID_HANDLE_VALUE;
    }
    memset(&sd, 0, sizeof(sd));
    if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&sd, user, FALSE) ||
        !SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE)) {
        LocalFree(dacl);
        LocalFree(user);
        set_err(err, err_size, "cannot build agent pipe security descriptor");
        return INVALID_HANDLE_VALUE;
    }
    SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sd;
    sa.bInheritHandle = FALSE;

    open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if (first) {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS;
    h = CreateNamedPipeA(name, open_mode, pipe_mode, CV_AGENT_MAX_CONNS,
                         CV_WIN_PIPE_BUF, CV_WIN_PIPE_BUF, 0, &sa);
    if (h == INVALID_HANDLE_VALUE) {
        set_err(err, err_size, "cannot create agent pipe: %lu",
                (unsigned long)GetLastError());
    }
    LocalFree(dacl);
    LocalFree(user);
    return h;
}

typedef struct {
    HANDLE pipe;
    HANDLE event;
    OVERLAPPED ov;
    int pending;
    int connected;
} cv_win_listener;

static void listener_close(cv_win_listener *l)
{
    if (l->pipe != INVALID_HANDLE_VALUE && l->pipe != NULL) {
        if (l->pending) {
            win_cancel_overlapped(l->pipe, &l->ov);
        } else {
            (void)CancelIoEx(l->pipe, NULL);
        }
        CloseHandle(l->pipe);
        l->pipe = INVALID_HANDLE_VALUE;
    }
    if (l->event != INVALID_HANDLE_VALUE && l->event != NULL) {
        CloseHandle(l->event);
        l->event = INVALID_HANDLE_VALUE;
    }
    l->pending = 0;
    l->connected = 0;
}

static int listener_begin_connect(cv_win_listener *l)
{
    BOOL ok;
    DWORD e;

    memset(&l->ov, 0, sizeof(l->ov));
    l->ov.hEvent = l->event;
    ResetEvent(l->event);
    l->pending = 0;
    l->connected = 0;
    ok = ConnectNamedPipe(l->pipe, &l->ov);
    if (ok) {
        l->connected = 1;
        return 0;
    }
    e = GetLastError();
    if (e == ERROR_IO_PENDING) {
        l->pending = 1;
        return 0;
    }
    if (e == ERROR_PIPE_CONNECTED) {
        l->connected = 1;
        return 0;
    }
    return -1;
}

static int listener_create(cv_win_listener *l, const char *name, int first,
                           char *err, size_t err_size)
{
    memset(l, 0, sizeof(*l));
    l->pipe = INVALID_HANDLE_VALUE;
    l->event = INVALID_HANDLE_VALUE;
    l->pipe = win_create_pipe_instance(name, first, err, err_size);
    if (l->pipe == INVALID_HANDLE_VALUE) {
        return -1;
    }
    l->event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (l->event == NULL) {
        listener_close(l);
        set_err(err, err_size, "cannot create agent pipe event");
        return -1;
    }
    if (listener_begin_connect(l) != 0) {
        listener_close(l);
        set_err(err, err_size, "cannot listen on agent pipe");
        return -1;
    }
    return 0;
}

static int daemon_accept_listener(cv_win_listener *l, const char *name,
                                  cv_win_conn *conns, int active,
                                  cv_win_server_ctx *ctx)
{
    HANDLE accepted_pipe = l->pipe;
    HANDLE accepted_event = l->event;
    int new_active = active;
    int slot = -1;
    DWORD client_pid = 0;
    cv_win_identity client;
    unsigned long long created = 0;
    int alive = 0;
    char err[256];

    memset(&client, 0, sizeof(client));
    l->pipe = INVALID_HANDLE_VALUE;
    l->event = INVALID_HANDLE_VALUE;
    l->pending = 0;
    l->connected = 0;

    if (active < CV_AGENT_MAX_CONNS - 1) {
        if (listener_create(l, name, 0, err, sizeof(err)) != 0) {
            CloseHandle(accepted_pipe);
            CloseHandle(accepted_event);
            return -1;
        }
    } else {
        memset(l, 0, sizeof(*l));
        l->pipe = INVALID_HANDLE_VALUE;
        l->event = INVALID_HANDLE_VALUE;
    }

    if (active >= CV_AGENT_MAX_CONNS) {
        CancelIoEx(accepted_pipe, NULL);
        CloseHandle(accepted_pipe);
        CloseHandle(accepted_event);
        return active;
    }
    if (!GetNamedPipeClientProcessId(accepted_pipe, &client_pid) ||
        client_pid == 0) {
        CancelIoEx(accepted_pipe, NULL);
        CloseHandle(accepted_pipe);
        CloseHandle(accepted_event);
        return active;
    }
    if (win_client_process_identity(client_pid, &created, &client, &alive) !=
            0 ||
        client.sid[0] == '\0' || !alive ||
        !win_peer_identity_ok(&client, &ctx->daemon, 0)) {
        CancelIoEx(accepted_pipe, NULL);
        CloseHandle(accepted_pipe);
        CloseHandle(accepted_event);
        return active;
    }
    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        if (conns[i].pipe == INVALID_HANDLE_VALUE) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        CancelIoEx(accepted_pipe, NULL);
        CloseHandle(accepted_pipe);
        CloseHandle(accepted_event);
        return active;
    }
    memset(&conns[slot], 0, sizeof(conns[slot]));
    conns[slot].pipe = accepted_pipe;
    if (accepted_event == NULL) {
        conns[slot].event = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (conns[slot].event == NULL) {
            conns[slot].pipe = INVALID_HANDLE_VALUE;
            CloseHandle(accepted_pipe);
            return active;
        }
    } else {
        conns[slot].event = accepted_event;
    }
    conns[slot].state = CV_WIN_CONN_READ;
    cv_agent_protocol_init(&conns[slot].proto, ctx->server.arena,
                           &conns[slot]);
    conns[slot].deadline = GetTickCount64() + CV_AGENT_IO_TIMEOUT_MS;
    conns[slot].client_pid = client_pid;
    conns[slot].client_created = created;
    conns[slot].client = client;
    new_active++;
    conn_begin_read(&conns[slot], ctx);
    if (conns[slot].pipe == INVALID_HANDLE_VALUE) {
        new_active--;
    }
    return new_active;
}

static void conn_close_active(cv_win_conn *conn, int *active)
{
    if (conn->pipe == INVALID_HANDLE_VALUE) {
        return;
    }
    win_conn_close(conn);
    if (*active > 0) {
        (*active)--;
    }
}

static int daemon_maintenance(const char *pipe_name, cv_win_conn *conns,
                              int *active, cv_win_listener *listener,
                              cv_grant_state *state,
                              int *listener_initialized, char *err,
                              size_t err_size)
{
    ULONGLONG now = GetTickCount64();

    cv_grant_state_prune(state, (unsigned long long)now, win_anchor_alive,
                         NULL);
    if (!cv_grant_state_has_grants(state)) {
        return 1;
    }
    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        if (conns[i].pipe != INVALID_HANDLE_VALUE &&
            now >= conns[i].deadline) {
            conn_close_active(&conns[i], active);
        }
    }
    if (listener->pipe == INVALID_HANDLE_VALUE &&
        *active < CV_AGENT_MAX_CONNS) {
        if (listener_create(listener, pipe_name, 0, err, err_size) != 0) {
            return -1;
        }
        *listener_initialized = 1;
    }
    return 0;
}

static int win_lock_write_ack(HANDLE pipe, int stable)
{
    static const unsigned char legacy_reply[CV_AGENT_FRAME_HEADER_SIZE] = {
        0x00, 0x00, 0x00, CV_AGENT_FRAME_MIN, 'V', 'A', 'L', 'L',
        'P', 'R', 'O', 'T', 0x00, CV_AGENT_PROTO_VERSION,
        CV_AGENT_OPCODE_OK, 0x00,
    };
    static const unsigned char stable_reply[CV_AGENT_LOCK_MAGIC_LEN] = {
        'V', 'A', 'L', 'O', 'C', 'K', '0', '1',
    };
    const unsigned char *reply = stable ? stable_reply : legacy_reply;
    size_t reply_len = stable ? sizeof(stable_reply) : sizeof(legacy_reply);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov;
    int rc; /* -1 */

    if (ev == NULL) {
        return -1;
    }
    rc = win_pipe_write_until(pipe, ev, &ov, NULL, reply, reply_len,
                              GetTickCount64() + CV_AGENT_IO_TIMEOUT_MS);
    CloseHandle(ev);
    return rc;
}

static int daemon_loop(const char *pipe_name, const char *vault_path,
                       cv_secret_arena *arena,
                       const unsigned char *key, const unsigned char *salt,
                       const unsigned char *proto_client,
                       const unsigned char *proto_agent,
                       cv_grant_state *state, char *err, size_t err_size)
{
    cv_win_conn conns[CV_AGENT_MAX_CONNS];
    cv_win_listener listener;
    cv_win_server_ctx ctx;
    int active = 0;
    int rc = 0;
    int lock_index = -1;
    int listener_initialized = 0;

    memset(&listener, 0, sizeof(listener));
    listener.pipe = INVALID_HANDLE_VALUE;
    listener.event = INVALID_HANDLE_VALUE;
    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        memset(&conns[i], 0, sizeof(conns[i]));
        conns[i].pipe = INVALID_HANDLE_VALUE;
        conns[i].event = INVALID_HANDLE_VALUE;
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.server.bound_vault_path = vault_path;
    ctx.server.key = key;
    ctx.server.salt = salt;
    ctx.server.proto_client = proto_client;
    ctx.server.proto_agent = proto_agent;
    ctx.server.state = state;
    ctx.server.arena = arena;
    ctx.server.anchor_alive = win_anchor_alive;
    ctx.server.now_ms = win_now_ms;
    ctx.server.resolve_shell_anchor = win_resolve_shell_anchor;
    ctx.server.shell_grant_authorized = win_shell_grant_authorized;
    ctx.server.policy_ctx = &ctx;
    if (cv_win_current_identity(&ctx.daemon, err, err_size) != 0) {
        return -1;
    }
    if (listener_create(&listener, pipe_name, 1, err, err_size) != 0) {
        return -1;
    }
    listener_initialized = 1;
    if (write_status("O\n") != 0) {
        listener_close(&listener);
        return -1;
    }

    while (1) {
        ULONGLONG now;
        ULONGLONG next_deadline;
        ULONGLONG wait_ms64;
        HANDLE handles[1 + CV_AGENT_MAX_CONNS];
        int handle_kind[1 + CV_AGENT_MAX_CONNS];
        int handle_index[1 + CV_AGENT_MAX_CONNS];
        int handle_count = 0;
        DWORD wait_ms;
        DWORD w;

        if (ctx.server.fatal) {
            rc = 0;
            break;
        }
        if (!cv_agent_vault_valid(vault_path, key, salt)) {
            rc = 0;
            break;
        }
        {
            int m = daemon_maintenance(pipe_name, conns, &active, &listener,
                                       state, &listener_initialized, err,
                                       err_size);
            if (m < 0) {
                rc = -1;
                break;
            }
            if (m > 0) {
                rc = 0;
                break;
            }
        }
        while (listener.pipe != INVALID_HANDLE_VALUE &&
               listener.connected) {
            int next_active = daemon_accept_listener(&listener, pipe_name,
                                                     conns, active, &ctx);
            if (next_active < 0) {
                rc = -1;
                break;
            }
            active = next_active;
            for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
                if (conns[i].pipe != INVALID_HANDLE_VALUE &&
                    conns[i].proto.lock_requested) {
                    lock_index = i;
                }
            }
            if (lock_index >= 0 || ctx.server.fatal) {
                break;
            }
            if (listener.pipe == INVALID_HANDLE_VALUE &&
                active >= CV_AGENT_MAX_CONNS) {
                break;
            }
            if (listener.pipe == INVALID_HANDLE_VALUE &&
                active < CV_AGENT_MAX_CONNS) {
                if (listener_create(&listener, pipe_name, 0, err,
                                    err_size) != 0) {
                    rc = -1;
                    break;
                }
            }
        }
        if (rc < 0 || lock_index >= 0 || ctx.server.fatal) {
            break;
        }
        {
            int m = daemon_maintenance(pipe_name, conns, &active, &listener,
                                       state, &listener_initialized, err,
                                       err_size);
            if (m < 0) {
                rc = -1;
                break;
            }
            if (m > 0) {
                rc = 0;
                break;
            }
        }
        now = GetTickCount64();
        wait_ms64 = 60000ULL;
        next_deadline = cv_grant_state_next_deadline(state);
        if (next_deadline != 0) {
            ULONGLONG until = next_deadline > now ? next_deadline - now : 0;
            if (until < wait_ms64) {
                wait_ms64 = until;
            }
        }
        for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
            if (conns[i].pipe != INVALID_HANDLE_VALUE) {
                ULONGLONG until =
                    conns[i].deadline > now ? conns[i].deadline - now : 0;
                if (until < wait_ms64) {
                    wait_ms64 = until;
                }
            }
        }
        if (wait_ms64 == 0) {
            wait_ms64 = 1;
        }
        wait_ms = wait_ms64 > 60000 ? 60000 : (DWORD)wait_ms64;

        if (listener.pipe != INVALID_HANDLE_VALUE && listener.pending) {
            handles[handle_count] = listener.event;
            handle_kind[handle_count] = 0;
            handle_index[handle_count] = -1;
            handle_count++;
        }
        for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
            if (conns[i].pipe == INVALID_HANDLE_VALUE) {
                continue;
            }
            if (conns[i].read_pending || conns[i].write_pending) {
                handles[handle_count] = conns[i].event;
                handle_kind[handle_count] = 1;
                handle_index[handle_count] = i;
                handle_count++;
            }
        }
        if (handle_count == 0) {
            Sleep(wait_ms > 50 ? 50 : wait_ms);
            continue;
        }
        w = WaitForMultipleObjects((DWORD)handle_count, handles, FALSE,
                                   wait_ms);
        if (w == WAIT_TIMEOUT) {
            continue;
        }
        if (w == WAIT_FAILED) {
            rc = -1;
            break;
        }
        {
            DWORD idx = w - WAIT_OBJECT_0;
            DWORD got = 0;
            if (handle_kind[idx] == 0) {
                if (!GetOverlappedResult(listener.pipe, &listener.ov, &got,
                                         FALSE)) {
                    DWORD e = GetLastError();
                    if (e != ERROR_PIPE_CONNECTED) {
                        listener_close(&listener);
                        continue;
                    }
                }
                listener.pending = 0;
                listener.connected = 1;
            } else {
                int ci = handle_index[idx];
                cv_win_conn *conn = &conns[ci];
                if (conn->pipe == INVALID_HANDLE_VALUE) {
                    continue;
                }
                if (conn->read_pending) {
                    if (!GetOverlappedResult(conn->pipe, &conn->ov, &got,
                                             FALSE)) {
                        DWORD e = GetLastError();
                        if (e == ERROR_BROKEN_PIPE ||
                            e == ERROR_PIPE_NOT_CONNECTED ||
                            e == ERROR_NO_DATA ||
                            e == ERROR_OPERATION_ABORTED) {
                            conn_close_active(conn, &active);
                            continue;
                        }
                        conn_close_active(conn, &active);
                        continue;
                    }
                    conn_read_complete(conn, &ctx, got);
                    if (conn->pipe == INVALID_HANDLE_VALUE && active > 0) {
                        active--;
                    }
                } else if (conn->write_pending) {
                    if (!GetOverlappedResult(conn->pipe, &conn->ov, &got,
                                             FALSE)) {
                        conn_close_active(conn, &active);
                        continue;
                    }
                    conn_write_complete(conn, &ctx, got);
                    if (conn->pipe == INVALID_HANDLE_VALUE && active > 0) {
                        active--;
                    }
                }
                if (conn->pipe != INVALID_HANDLE_VALUE &&
                    conn->proto.lock_requested) {
                    lock_index = ci;
                    break;
                }
                if (ctx.server.fatal) {
                    break;
                }
            }
        }
    }

    if (lock_index >= 0) {
        HANDLE ack_pipe = conns[lock_index].pipe;
        int ack_stable = conns[lock_index].proto.lock_stable;
        conns[lock_index].pipe = INVALID_HANDLE_VALUE;
        win_conn_close(&conns[lock_index]);
        if (active > 0) {
            active--;
        }
        if (listener_initialized) {
            listener_close(&listener);
        }
        for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
            if (conns[i].pipe != INVALID_HANDLE_VALUE) {
                win_conn_close(&conns[i]);
            }
        }
        cv_grant_state_free(state);
        cv_secret_arena_release(arena);
        if (ack_pipe != INVALID_HANDLE_VALUE) {
            (void)win_lock_write_ack(ack_pipe, ack_stable);
            CloseHandle(ack_pipe);
        }
        return 1;
    }
    if (listener_initialized) {
        listener_close(&listener);
    }
    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        if (conns[i].pipe != INVALID_HANDLE_VALUE) {
            win_conn_close(&conns[i]);
        }
    }
    return rc;
}

/* --------------------------------------------------------- client side */

int cv_agent_capture_anchor(cv_process_identity *anchor_out, char *err,
                            size_t err_size)
{
    if (anchor_out == NULL) {
        set_err(err, err_size, "invalid anchor request");
        return -1;
    }
    anchor_out->pid = 0;
    anchor_out->start = 0;
    if (win_resolve_anchor((unsigned long)cv_getpid(), anchor_out) != 0) {
        anchor_out->pid = 0;
        anchor_out->start = 0;
    }
    return win_validate_local_anchor(anchor_out, err, err_size);
}

int cv_agent_execute_request(const cv_agent_request *request,
                             cv_agent_client_result *result)
{
    char pipe_name[512];
    char err[256];
    cv_secret_arena arena;
    cv_agent_buffer reqbuf;
    cv_agent_buffer raw;
    cv_agent_parsed_reply parsed;
    cv_win_client_pipe cp;
    ULONGLONG deadline;
    int arc;
    int rc = -1;
    int conn_rc;

    if (request == NULL || result == NULL) {
        return -1;
    }
    cv_secret_arena_init(&arena);
    result->status = CV_AGENT_CLIENT_FALLBACK;
    memset(&parsed, 0, sizeof(parsed));
    cv_agent_buffer_init_arena(&reqbuf, CV_AGENT_REQUEST_MAX, &arena);
    cv_agent_buffer_init_arena(&raw, CV_AGENT_REPLY_MAX, &arena);
    memset(&cp, 0, sizeof(cp));
    cp.pipe = INVALID_HANDLE_VALUE;
    cp.event = INVALID_HANDLE_VALUE;
    if (cv_agent_format_request(&reqbuf, request) != 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", "invalid agent request");
        goto done;
    }
    if (cv_win_pipe_name(pipe_name, sizeof(pipe_name), err,
                            sizeof(err)) != 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", "cannot determine agent pipe");
        goto done;
    }
    deadline = GetTickCount64() + CV_AGENT_WAIT_MS;
    conn_rc = win_client_connect_verify(pipe_name, deadline, &cp, NULL, NULL,
                                        NULL, 0, err, sizeof(err));
    if (conn_rc != 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", conn_rc == 1 ? "no running agent"
                                    : "agent pipe unavailable or unsafe");
        goto done;
    }
    if (win_client_exchange(&cp, &reqbuf, &raw, &arena, deadline, err,
                            sizeof(err), "agent did not answer") != 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", "agent did not answer or closed pipe");
        goto done;
    }
    arc = cv_agent_parse_reply((const unsigned char *)raw.data, raw.len,
                               &parsed);
    if (arc != 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", "agent returned invalid reply");
        goto done;
    }
    switch (parsed.code) {
    case CV_AGENT_RESULT_CRED:
        if (parsed.credential != NULL) {
            void *cred = NULL;
            if (cv_secret_arena_alloc(&result->arena, sizeof(cv_entry),
                                      &cred, NULL, 0) != 0) {
                result->status = CV_AGENT_CLIENT_ERROR;
                goto done;
            }
            memcpy(cred, parsed.credential, sizeof(cv_entry));
            result->credential = (cv_entry *)cred;
            result->status = CV_AGENT_CLIENT_CRED;
            rc = 0;
        }
        break;
    case CV_AGENT_RESULT_NONE:
        result->status = CV_AGENT_CLIENT_NONE;
        rc = 0;
        break;
    default:
        result->status = CV_AGENT_CLIENT_FALLBACK;
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s",
                 parsed.code == CV_AGENT_RESULT_ERR_PATH
                     ? "agent request was unauthorized or unavailable"
                     : parsed.code == CV_AGENT_RESULT_ERR_INVALID
                           ? "agent rejected malformed request"
                           : "agent request failed");
        rc = 0;
        break;
    }

done:
    win_client_pipe_close(&cp);
    cv_agent_parsed_reply_clear(&parsed);
    cv_agent_buffer_clear(&raw);
    cv_agent_buffer_clear(&reqbuf);
    cv_secret_arena_release(&arena);
    if (result->status == CV_AGENT_CLIENT_FALLBACK) {
        cv_secret_arena_release(&result->arena);
        cv_secret_arena_init(&result->arena);
        result->credential = NULL;
    }
    return rc;
}

static int win_pipe_still_present(const char *pipe_name, char *err,
                                  size_t err_size)
{
    cv_win_client_pipe probe;
    ULONGLONG deadline = GetTickCount64() + CV_AGENT_IO_TIMEOUT_MS;
    int rc;

    memset(&probe, 0, sizeof(probe));
    probe.pipe = INVALID_HANDLE_VALUE;
    probe.event = INVALID_HANDLE_VALUE;
    rc = win_pipe_connect(pipe_name, deadline, &probe, err, err_size);
    if (rc == 0) {
        win_client_pipe_close(&probe);
        return 1;
    }
    if (rc == 1) {
        return 0;
    }
    return -1;
}

/* Stop a live agent pipe connection. Return 0 when stopped or absent, and
 * -1 on refusal/error. Sets *existed when an agent was found. */
static int win_stop_live_agent(const char *pipe_name, int *existed,
                               char *err, size_t err_size)
{
    static const unsigned char stable_magic[CV_AGENT_LOCK_MAGIC_LEN] = {
        'V', 'A', 'L', 'O', 'C', 'K', '0', '1',
    };
    cv_win_client_pipe cp;
    HANDLE proc = NULL;
    DWORD server_pid = 0;
    unsigned long long server_created = 0;
    ULONGLONG deadline;
    int conn_rc;
    int rc = -1;
    int lock_sent = 0;

    if (existed != NULL) {
        *existed = 0;
    }
    memset(&cp, 0, sizeof(cp));
    cp.pipe = INVALID_HANDLE_VALUE;
    cp.event = INVALID_HANDLE_VALUE;
    deadline = GetTickCount64() + CV_AGENT_WAIT_MS;
    conn_rc = win_client_connect_verify(pipe_name, deadline, &cp, &server_pid,
                                        &server_created, &proc, 0, err,
                                        err_size);
    if (conn_rc == 1) {
        rc = 0;
        goto done;
    }
    if (conn_rc != 0 || proc == NULL) {
        set_err(err, err_size, "cannot verify agent process identity");
        goto done;
    }
    if (existed != NULL) {
        *existed = 1;
    }
    {
        unsigned char ack[CV_AGENT_LOCK_MAGIC_LEN];
        int closed = 0;

        if (win_pipe_write_until(cp.pipe, cp.event, &cp.ov, &cp.pending,
                                 stable_magic, sizeof(stable_magic),
                                 deadline) == 0 &&
            win_pipe_read_until(cp.pipe, cp.event, &cp.ov, &cp.pending, ack,
                                sizeof(ack), deadline, &closed) == 0 &&
            !closed &&
            memcmp(ack, stable_magic, sizeof(stable_magic)) == 0) {
            lock_sent = 1;
        }
    }
    if (!lock_sent) {
        set_err(err, err_size, "agent refused lock");
        goto done;
    }
    {
        ULONGLONG now = GetTickCount64();
        DWORD wait_ms;
        DWORD w;
        if (now >= deadline) {
            set_err(err, err_size, "agent did not stop");
            goto done;
        }
        wait_ms = (DWORD)(deadline - now);
        w = WaitForSingleObject(proc, wait_ms);
        if (w != WAIT_OBJECT_0) {
            set_err(err, err_size, "agent did not stop");
            goto done;
        }
    }
    {
        char probe_err[128] = {0};
        int present = win_pipe_still_present(pipe_name, probe_err,
                                             sizeof(probe_err));
        if (present != 0) {
            set_err(err, err_size,
                    present > 0
                        ? "another agent pipe is still running"
                        : "cannot verify agent stopped");
            goto done;
        }
    }
    rc = 0;

done:
    if (proc != NULL) {
        CloseHandle(proc);
    }
    win_client_pipe_close(&cp);
    return rc;
}

int cv_agent_lock(char *err, size_t err_size)
{
    char pipe_name[512];
    char lock_path[4096];
    int lock_fd = -1;
    int existed = 0;
    int rc = -1;

    if (cv_win_pipe_name(pipe_name, sizeof(pipe_name), err, err_size) != 0) {
        return -1;
    }
    if (agent_lock_path(lock_path, sizeof(lock_path), err, err_size) != 0) {
        return -1;
    }
    {
        char dir[4096];
        if (agent_dir_path(dir, sizeof(dir), err, err_size) != 0) {
            return -1;
        }
        if (cv_mkdir_p(dir, err, err_size) != 0) {
            return -1;
        }
        if (cv_validate_private_dir(dir, err, err_size) != 0) {
            return -1;
        }
    }
    lock_fd = cv_open_private_lock(lock_path);
    if (lock_fd < 0) {
        set_err(err, err_size, "cannot open agent lock %s: %s", lock_path,
                strerror(errno));
        return -1;
    }
    if (cv_lock_exclusive(lock_fd) != 0) {
        set_err(err, err_size, "cannot lock agent: %s", strerror(errno));
        close(lock_fd);
        return -1;
    }
    if (win_stop_live_agent(pipe_name, &existed, err, err_size) != 0) {
        close(lock_fd);
        return -1;
    }
    close(lock_fd);
    rc = existed ? 1 : 0;
    return rc;
}

typedef struct {
    const char *pipe_name;
    cv_win_client_pipe cp;
    int require_session;
} win_grant_transport;

static int win_grant_open(void *ctx, char *err, size_t err_size)
{
    win_grant_transport *transport = (win_grant_transport *)ctx;
    ULONGLONG deadline = GetTickCount64() + CV_AGENT_WAIT_MS;
    int conn_rc = win_pipe_connect(transport->pipe_name, deadline,
                                   &transport->cp, err, err_size);

    if (conn_rc != 0) {
        return conn_rc;
    }
    if (win_verify_pipe_server_ex(transport->cp.pipe, NULL, NULL, NULL,
                                  transport->require_session, err,
                                  err_size) != 0) {
        win_client_pipe_close(&transport->cp);
        return -1;
    }
    return 0;
}

static int win_grant_exchange(void *ctx,
                              const cv_agent_buffer *request,
                              cv_agent_buffer *reply,
                              cv_secret_arena *arena, const char *failure,
                              char *err, size_t err_size)
{
    win_grant_transport *transport = (win_grant_transport *)ctx;
    ULONGLONG deadline = GetTickCount64() + CV_AGENT_WAIT_MS;

    return win_client_exchange(&transport->cp, request, reply, arena,
                               deadline, err, err_size, failure);
}

static void win_grant_close(void *ctx)
{
    win_grant_transport *transport = (win_grant_transport *)ctx;

    win_client_pipe_close(&transport->cp);
}

/* Return 0 when accepted, 1 when the running agent must be replaced, 2 when
 * no agent pipe exists, and -1 on error. */
static int request_agent_grant(const char *pipe_name, int allow_all,
                               unsigned timeout_seconds,
                               const unsigned char *key,
                               const unsigned char salt
                                   [CV_AGENT_VAULT_SALT_LEN],
                               const cv_process_identity *anchor,
                               char *err, size_t err_size)
{
    win_grant_transport win;
    cv_agent_client_transport transport;

    memset(&win, 0, sizeof(win));
    win.pipe_name = pipe_name;
    win.cp.pipe = INVALID_HANDLE_VALUE;
    win.cp.event = INVALID_HANDLE_VALUE;
    win.require_session = allow_all ? 0 : 1;
    transport.ctx = &win;
    transport.open = win_grant_open;
    transport.exchange = win_grant_exchange;
    transport.close = win_grant_close;
    return cv_agent_client_grant_request(&transport, allow_all,
                                         timeout_seconds, key, salt, anchor,
                                         err, err_size);
}

/* Compare file identity rather than path text: deliberate drive mappings and
 * junctions can give the same executable different path spellings. */
typedef struct {
    DWORD volume;
    DWORD index_high;
    DWORD index_low;
} win_file_id;

static int win_file_identity(const char *path, win_file_id *id)
{
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    int ok;

    if (path == NULL || path[0] == '\0' || id == NULL) {
        return -1;
    }
    h = CreateFileA(path, GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return -1;
    }
    ok = GetFileInformationByHandle(h, &info) &&
         (info.dwFileAttributes &
          (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
    if (ok) {
        id->volume = info.dwVolumeSerialNumber;
        id->index_high = info.nFileIndexHigh;
        id->index_low = info.nFileIndexLow;
    }
    CloseHandle(h);
    return ok ? 0 : -1;
}

int cv_agent_start(const char *vault_path, const unsigned char *key,
                   const unsigned char salt[CV_VAULT_SALT_LEN],
                   const cv_process_identity *anchor_in,
                   unsigned timeout_seconds, int allow_all, char *err,
                   size_t err_size)
{
    char pipe_name[512];
    char lock_path[4096];
    int lock_fd = -1;
    SECURITY_ATTRIBUTES sa;
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    STARTUPINFOEXA si;
    LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
    SIZE_T attr_size = 0;
    HANDLE inherit_handles[2];
    PROCESS_INFORMATION pi;
    char exe[4096];
    win_file_id exe_id;
    char cmdline[8192];
    cv_process_identity anchor = {0, 0};
    unsigned char header[4];
    uint32_t len;
    uint32_t path_len;
    HANDLE in_handle;
    DWORD written = 0;
    char status[257];
    char *env_block = NULL;
    DWORD got = 0;
    int line_len;
    int rc = -1;

    if (vault_path == NULL || vault_path[0] == '\0' ||
        strlen(vault_path) >= CV_AGENT_VAULT_PATH_MAX || key == NULL ||
        salt == NULL || timeout_seconds == 0 ||
        timeout_seconds > CV_AGENT_TIMEOUT_MAX) {
        set_err(err, err_size, "invalid agent start request");
        return -1;
    }
    path_len = (uint32_t)strlen(vault_path) + 1;
    len = (uint32_t)(CV_VAULT_KEY_LEN + CV_VAULT_SALT_LEN) + path_len;

    /* Verify the vault key and salt identity before changing agent state. */
    if (cv_agent_validate_vault_key(vault_path, key, salt, err, err_size) !=
        0) {
        return -1;
    }
    if (!allow_all) {
        if (anchor_in == NULL || anchor_in->pid == 0 ||
            anchor_in->start == 0 || anchor_in->pid > 0xffffffffULL) {
            set_err(err, err_size,
                    "cannot determine shell anchor; use --allow-all "
                    "for a global grant");
            return -1;
        }
        anchor = *anchor_in;
        if (win_validate_local_anchor(&anchor, err, err_size) != 0) {
            return -1;
        }
    }
    {
        char dir[4096];
        if (agent_dir_path(dir, sizeof(dir), err, err_size) != 0) {
            return -1;
        }
        if (cv_mkdir_p(dir, err, err_size) != 0) {
            return -1;
        }
        if (cv_validate_private_dir(dir, err, err_size) != 0) {
            return -1;
        }
        if (snprintf(lock_path, sizeof(lock_path), "%s/agent.lock", dir) >=
            (int)sizeof(lock_path)) {
            set_err(err, err_size, "agent lock path is too long");
            return -1;
        }
    }
    if (cv_win_pipe_name(pipe_name, sizeof(pipe_name), err, err_size) !=
        0) {
        return -1;
    }
    lock_fd = cv_open_private_lock(lock_path);
    if (lock_fd < 0) {
        set_err(err, err_size, "cannot open agent lock %s: %s", lock_path,
                strerror(errno));
        return -1;
    }
    if (cv_lock_exclusive(lock_fd) != 0) {
        set_err(err, err_size, "cannot lock agent: %s", strerror(errno));
        close(lock_fd);
        return -1;
    }

    {
        int grant_rc = request_agent_grant(pipe_name, allow_all,
                                           timeout_seconds, key, salt,
                                           allow_all ? NULL : &anchor, err,
                                           err_size);
        if (grant_rc == 0) {
            close(lock_fd);
            return 0;
        }
        if (grant_rc < 0) {
            close(lock_fd);
            return -1;
        }
        if (grant_rc == 1) {
            int existed = 0;
            if (win_stop_live_agent(pipe_name, &existed, err, err_size) !=
                0) {
                close(lock_fd);
                return -1;
            }
        }
    }

    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&in_r, &in_w, &sa, 0) ||
        !SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0) ||
        !CreatePipe(&out_r, &out_w, &sa, 0) ||
        !SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0)) {
        set_err(err, err_size, "cannot create agent pipes");
        goto done;
    }
    {
        DWORD n = GetModuleFileNameA(NULL, exe, sizeof(exe));
        if (n == 0 || n >= sizeof(exe)) {
            set_err(err, err_size, "cannot locate executable");
            goto done;
        }
        cv_path_forward_slashes(exe);
        if (win_file_identity(exe, &exe_id) != 0) {
            set_err(err, err_size, "agent executable changed or is a reparse "
                                   "point");
            goto done;
        }
    }
    line_len = snprintf(cmdline, sizeof(cmdline),
                        "\"%s\" __agent-daemon %d %u %llu %llu", exe,
                        allow_all ? 1 : 0, timeout_seconds,
                        anchor.pid, anchor.start);
    if (line_len < 0 || (size_t)line_len >= sizeof(cmdline)) {
        set_err(err, err_size, "agent command line is too long");
        goto done;
    }
    env_block = build_agent_env_block(err, err_size);
    if (env_block == NULL) {
        goto done;
    }
    attr_size = 0;
    (void)InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
    if (attr_size == 0 ||
        (attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_size)) ==
            NULL ||
        !InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size)) {
        set_err(err, err_size, "cannot build agent handle list");
        goto done;
    }
    inherit_handles[0] = in_r;
    inherit_handles[1] = out_w;
    if (!UpdateProcThreadAttribute(attr_list, 0,
                                   PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inherit_handles, sizeof(inherit_handles),
                                   NULL, NULL)) {
        set_err(err, err_size, "cannot restrict agent handles");
        goto done;
    }
    memset(&si, 0, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = in_r;
    si.StartupInfo.hStdOutput = out_w;
    si.StartupInfo.hStdError = out_w;
    si.lpAttributeList = attr_list;
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(exe, cmdline, NULL, NULL, TRUE,
                        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                        env_block, NULL, &si.StartupInfo, &pi)) {
        set_err(err, err_size, "cannot start agent process: %s",
                strerror(errno));
        goto done;
    }
    {
        char child_exe[4096];
        DWORD child_len = (DWORD)sizeof(child_exe);
        if (!QueryFullProcessImageNameA(pi.hProcess, 0, child_exe,
                                        &child_len)) {
            set_err(err, err_size,
                    "cannot verify started agent executable identity");
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            goto done;
        }
        {
            win_file_id child_id;
            if (win_file_identity(child_exe, &child_id) != 0 ||
                child_id.volume != exe_id.volume ||
                child_id.index_high != exe_id.index_high ||
                child_id.index_low != exe_id.index_low) {
                set_err(err, err_size,
                        "agent executable changed during startup");
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
                goto done;
            }
        }
    }
    CloseHandle(in_r);
    in_r = NULL;
    CloseHandle(out_w);
    out_w = NULL;

    header[0] = (unsigned char)(len & 0xff);
    header[1] = (unsigned char)((len >> 8) & 0xff);
    header[2] = (unsigned char)((len >> 16) & 0xff);
    header[3] = (unsigned char)((len >> 24) & 0xff);
    in_handle = in_w;
    if (!WriteFile(in_handle, header, 4, &written, NULL) || written != 4 ||
        !WriteFile(in_handle, key, CV_VAULT_KEY_LEN, &written, NULL) ||
        written != CV_VAULT_KEY_LEN ||
        !WriteFile(in_handle, salt, CV_VAULT_SALT_LEN, &written, NULL) ||
        written != CV_VAULT_SALT_LEN ||
        !WriteFile(in_handle, vault_path, path_len, &written, NULL) ||
        written != path_len) {
        set_err(err, err_size, "cannot send key to agent");
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        goto done;
    }
    CloseHandle(in_w);
    in_w = NULL;

    while (got + 1 < sizeof(status)) {
        DWORD n = 0;
        if (!ReadFile(out_r, status + got, 1, &n, NULL) || n == 0 ||
            status[got] == '\n') {
            break;
        }
        got++;
    }
    status[got] = '\0';
    CloseHandle(out_r);
    out_r = NULL;
    if (status[0] != 'O') {
        set_err(err, err_size, "%s",
                got > 1 ? status + 1 : "cannot start credential agent");
        (void)WaitForSingleObject(pi.hProcess, 1000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        cv_cleanse(status, sizeof(status));
        goto done;
    }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    cv_cleanse(status, sizeof(status));
    rc = 0;

done:
    if (attr_list != NULL) {
        DeleteProcThreadAttributeList(attr_list);
        free(attr_list);
        attr_list = NULL;
    }
    if (in_r != NULL) {
        CloseHandle(in_r);
    }
    if (in_w != NULL) {
        CloseHandle(in_w);
    }
    if (out_r != NULL) {
        CloseHandle(out_r);
    }
    if (out_w != NULL) {
        CloseHandle(out_w);
    }
    if (lock_fd >= 0) {
        close(lock_fd);
    }
    if (env_block != NULL) {
        cv_env_block_wipe(env_block);
        free(env_block);
    }
    return rc;
}

int cv_agent_daemon_main(int argc, char **argv)
{
    cv_secure_buf secret = {0};
    size_t key_len = 0;
    unsigned long timeout = 0;
    int allow_all = 0;
    ULONGLONG timeout_value = 0;
    ULONGLONG anchor_pid_value = 0;
    ULONGLONG anchor_start_value = 0;
    cv_process_identity anchor = {0, 0};
    cv_grant_state state;
    int state_ready = 0;
    cv_secret_arena arena;
    int arena_ready = 0;
    unsigned char *key_copy = NULL;
    unsigned char *salt_copy = NULL;
    unsigned char *proto_client = NULL;
    unsigned char *proto_agent = NULL;
    char vault_path[CV_AGENT_VAULT_PATH_MAX];
    char pipe_name[512];
    char err_buf[256];
    int rc = 1;

    cv_grant_state_init(&state);
    cv_secret_arena_init(&arena);
    arena_ready = 1;
    memset(vault_path, 0, sizeof(vault_path));
    memset(err_buf, 0, sizeof(err_buf));
    {
        int env_state = env_passphrase_state();
        if (env_state != 0) {
            (void)write_status(
                env_state > 0
                    ? "Eagent startup refused: VALLETTY_PASSPHRASE "
                      "is present in the agent environment\n"
                    : "Eagent startup refused: cannot inspect the agent "
                      "environment\n");
            return 1;
        }
    }
    if (argc < 6) {
        return 1;
    }
    if (strcmp(argv[2], "0") == 0) {
        allow_all = 0;
    } else if (strcmp(argv[2], "1") == 0) {
        allow_all = 1;
    } else {
        return 1;
    }
    if (parse_u64_decimal(argv[3], &timeout_value) != 0 ||
        timeout_value == 0 || timeout_value > CV_AGENT_TIMEOUT_MAX ||
        parse_u64_decimal(argv[4], &anchor_pid_value) != 0 ||
        anchor_pid_value > 0xffffffffULL ||
        parse_u64_decimal(argv[5], &anchor_start_value) != 0) {
        return 1;
    }
    anchor.pid = anchor_pid_value;
    anchor.start = anchor_start_value;
    timeout = (unsigned long)timeout_value;
    if (read_key_stdin(&secret, &key_len) != 0) {
        (void)write_status("Ecannot read agent key\n");
        goto done;
    }
    {
        const unsigned char *material = (const unsigned char *)secret.data;
        const char *secret_path =
            (const char *)(material + CV_VAULT_KEY_LEN + CV_VAULT_SALT_LEN);
        size_t path_len = strlen(secret_path);
        if (path_len == 0 || path_len + 1 > sizeof(vault_path) ||
            key_len < CV_VAULT_KEY_LEN + CV_VAULT_SALT_LEN + path_len + 1) {
            (void)write_status("Ecannot read agent key\n");
            goto done;
        }
        memcpy(vault_path, secret_path, path_len + 1);
    }
    if (cv_secret_arena_alloc(&arena, CV_VAULT_KEY_LEN, (void **)&key_copy,
                              err_buf, sizeof(err_buf)) != 0 ||
        cv_secret_arena_alloc(&arena, CV_VAULT_SALT_LEN,
                              (void **)&salt_copy, err_buf,
                              sizeof(err_buf)) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROTO_KEY_LEN,
                              (void **)&proto_client, err_buf,
                              sizeof(err_buf)) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROTO_KEY_LEN,
                              (void **)&proto_agent, err_buf,
                              sizeof(err_buf)) != 0) {
        (void)write_status("Eagent failed to start\n");
        goto done;
    }
    memcpy(key_copy,
           (const unsigned char *)secret.data, CV_VAULT_KEY_LEN);
    memcpy(salt_copy,
           (const unsigned char *)secret.data + CV_VAULT_KEY_LEN,
           CV_VAULT_SALT_LEN);
    if (cv_agent_derive_proto_keys(&arena, key_copy, proto_client,
                                   proto_agent, err_buf,
                                   sizeof(err_buf)) != 0) {
        (void)write_status("Eagent failed to start\n");
        goto done;
    }
    cv_secure_wipe_free(&secret);
    memset(&secret, 0, sizeof(secret));
    {
        ULONGLONG now = GetTickCount64();
        ULONGLONG deadline = now + (ULONGLONG)timeout * 1000ULL;
        cv_grant_state_init(&state);
        state_ready = 1;
        if (allow_all) {
            if (cv_grant_state_add_global(&state,
                                          (unsigned long long)deadline) !=
                0) {
                (void)write_status("Eout of memory\n");
                goto done;
            }
        } else {
            if (win_validate_local_anchor(&anchor, err_buf,
                                          sizeof(err_buf)) != 0) {
                (void)write_status(
                    "Ecannot determine shell anchor; use --allow-all "
                    "for a global grant\n");
                goto done;
            }
            if (cv_grant_state_add_shell(&state, &anchor,
                                         (unsigned long long)deadline) != 0) {
                (void)write_status("Eout of memory\n");
                goto done;
            }
        }
    }
    if (cv_win_pipe_name(pipe_name, sizeof(pipe_name), err_buf,
                            sizeof(err_buf)) != 0) {
        (void)write_status("Eagent failed to start\n");
        goto done;
    }
    {
        int loop_rc = daemon_loop(pipe_name, vault_path, &arena, key_copy,
                                  salt_copy, proto_client, proto_agent,
                                  &state, err_buf, sizeof(err_buf));
        if (loop_rc != 0 && loop_rc != 1) {
            (void)write_status("Eagent failed to start\n");
            goto done;
        }
    }
    rc = 0;

done:
    if (state_ready) {
        cv_grant_state_free(&state);
    }
    if (arena_ready) {
        cv_secret_arena_release(&arena);
    }
    cv_secure_wipe_free(&secret);
    return rc;
}

#if defined(CV_TEST_HOOKS)
int cv_test_win_filter_env(const wchar_t *src, char *out, size_t out_size,
                           size_t *len_out)
{
    char *filtered;
    size_t len = 0;
    int rc = -1;
    char err[128];

    if (len_out != NULL) {
        *len_out = 0;
    }
    if (src == NULL || out == NULL || out_size == 0) {
        return -1;
    }
    filtered = win_filter_env_block_w(src, &len, err, sizeof(err));
    if (filtered == NULL) {
        return -1;
    }
    if (len <= out_size) {
        memcpy(out, filtered, len);
        if (len_out != NULL) {
            *len_out = len;
        }
        rc = 0;
    }
    cv_env_block_wipe(filtered);
    free(filtered);
    return rc;
}

int cv_test_win_peer_identity_ok(const cv_win_identity *peer,
                                 const cv_win_identity *daemon,
                                 int shell_grant)
{
    return win_peer_identity_ok(peer, daemon, shell_grant);
}

int cv_test_win_resolve_anchor(unsigned long client_pid,
                               unsigned long long *anchor_pid_out,
                               unsigned long long *anchor_start_out)
{
    cv_process_identity anchor;

    if (anchor_pid_out != NULL) {
        *anchor_pid_out = 0;
    }
    if (anchor_start_out != NULL) {
        *anchor_start_out = 0;
    }
    if (anchor_pid_out == NULL || anchor_start_out == NULL ||
        win_resolve_anchor(client_pid, &anchor) != 0) {
        return -1;
    }
    *anchor_pid_out = anchor.pid;
    *anchor_start_out = anchor.start;
    return 0;
}

int cv_test_win_shell_chain_matches(unsigned long long anchor_pid,
                                    unsigned long long anchor_start,
                                    unsigned long client_pid,
                                    const unsigned long *pids,
                                    const unsigned long *ppids,
                                    const unsigned long long *created,
                                    size_t count)
{
    cv_win_snapshot snap;
    int rc;

    memset(&snap, 0, sizeof(snap));
    if ((pids == NULL || ppids == NULL || created == NULL) && count > 0) {
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        if (cv_win_snapshot_add(&snap, pids[i], ppids[i], created[i],
                                NULL) != 0) {
            cv_win_snapshot_free(&snap);
            return 0;
        }
    }
    rc = win_shell_chain_matches(&snap, anchor_pid, anchor_start,
                                 client_pid);
    cv_win_snapshot_free(&snap);
    return rc;
}

int cv_test_win_select_anchor(const unsigned long *pids,
                              const unsigned long *ppids,
                              const unsigned long long *created,
                              const unsigned char *msys_shell,
                              size_t count, unsigned long client_pid,
                              unsigned long *anchor_pid_out,
                              unsigned long long *anchor_start_out)
{
    cv_win_snapshot snap;
    cv_win_proc_entry anchor;
    int rc = -1;

    if (anchor_pid_out != NULL) {
        *anchor_pid_out = 0;
    }
    if (anchor_start_out != NULL) {
        *anchor_start_out = 0;
    }
    if (pids == NULL || ppids == NULL || created == NULL ||
        msys_shell == NULL || anchor_pid_out == NULL ||
        anchor_start_out == NULL) {
        return -1;
    }
    memset(&snap, 0, sizeof(snap));
    for (size_t i = 0; i < count; i++) {
        if (cv_win_snapshot_add(&snap, pids[i], ppids[i], created[i],
                                msys_shell[i] ? "bash.exe" : "cmd.exe") !=
            0) {
            cv_win_snapshot_free(&snap);
            return -1;
        }
    }
    if (win_select_anchor_proc(&snap, client_pid, &anchor) == 0) {
        *anchor_pid_out = anchor.pid;
        *anchor_start_out = anchor.created;
        rc = 0;
    }
    cv_win_snapshot_free(&snap);
    return rc;
}

int cv_test_win_anchor_identity_ok(unsigned long long pid,
                                   unsigned long long start,
                                   const cv_win_identity *expected,
                                   int *ok_out)
{
    cv_process_identity anchor;

    if (expected == NULL || ok_out == NULL) {
        return -1;
    }
    anchor.pid = pid;
    anchor.start = start;
    *ok_out = win_anchor_identity_ok(&anchor, expected);
    return 0;
}

int cv_test_win_verify_pipe_server(HANDLE pipe, int mode,
                                   const cv_win_identity *override_identity,
                                   DWORD *server_pid_out, char *err,
                                   size_t err_size)
{
    int rc;

#if defined(CV_TEST_HOOKS)
    test_win_server_mode = mode;
    if (override_identity != NULL) {
        test_win_server_identity = *override_identity;
    }
#endif
    rc = win_verify_pipe_server(pipe, server_pid_out, NULL, err, err_size);
#if defined(CV_TEST_HOOKS)
    test_win_server_mode = 0;
    memset(&test_win_server_identity, 0, sizeof(test_win_server_identity));
#endif
    return rc;
}

int cv_test_win_shell_authorized(const cv_win_identity *daemon,
                                 const cv_win_identity *peer,
                                 unsigned long client_pid,
                                 unsigned long long anchor_pid,
                                 unsigned long long anchor_start, int *ok_out)
{
    cv_grant_state state;
    cv_win_server_ctx ctx;
    cv_win_conn conn;
    cv_process_identity anchor;

    if (daemon == NULL || peer == NULL || ok_out == NULL) {
        return -1;
    }
    cv_grant_state_init(&state);
    memset(&ctx, 0, sizeof(ctx));
    memset(&conn, 0, sizeof(conn));
    ctx.daemon = *daemon;
    conn.client = *peer;
    conn.client_pid = (DWORD)client_pid;
    anchor.pid = anchor_pid;
    anchor.start = anchor_start;
    if (cv_grant_state_add_shell(&state, &anchor, 1000000ULL) != 0) {
        cv_grant_state_free(&state);
        return -1;
    }
    *ok_out = win_shell_grant_authorized(&ctx, &conn, &state);
    cv_grant_state_free(&state);
    return 0;
}

int cv_test_win_accept_pipe_peer(const char *name,
                                 const cv_win_identity *daemon,
                                 int peer_mode, const cv_win_identity *peer,
                                 int peer_alive, int initial_active,
                                 int *next_active_out, DWORD *client_pid_out,
                                 char *err, size_t err_size)
{
    cv_secret_arena arena;
    cv_win_conn conns[CV_AGENT_MAX_CONNS];
    cv_win_listener listener;
    cv_win_server_ctx ctx;
    HANDLE client = INVALID_HANDLE_VALUE;
    int rc = -1;
    int next;

    if (name == NULL || daemon == NULL || next_active_out == NULL) {
        return -1;
    }
    *next_active_out = -1;
    if (client_pid_out != NULL) {
        *client_pid_out = 0;
    }
    cv_secret_arena_init(&arena);
    memset(&listener, 0, sizeof(listener));
    listener.pipe = INVALID_HANDLE_VALUE;
    listener.event = INVALID_HANDLE_VALUE;
    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        memset(&conns[i], 0, sizeof(conns[i]));
        conns[i].pipe = INVALID_HANDLE_VALUE;
        conns[i].event = INVALID_HANDLE_VALUE;
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.daemon = *daemon;
    ctx.server.arena = &arena;
    if (listener_create(&listener, name, 1, err, err_size) != 0) {
        goto done;
    }
    client = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                         OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
                             SECURITY_IDENTIFICATION,
                         NULL);
    if (client == INVALID_HANDLE_VALUE) {
        set_err(err, err_size, "cannot open test client pipe");
        goto done;
    }
    if (listener.pending) {
        DWORD got = 0;
        if (WaitForSingleObject(listener.event, 1000) != WAIT_OBJECT_0 ||
            (!GetOverlappedResult(listener.pipe, &listener.ov, &got,
                                  FALSE) &&
             GetLastError() != ERROR_PIPE_CONNECTED)) {
            set_err(err, err_size, "test listener connect failed");
            goto done;
        }
    }
    listener.pending = 0;
    listener.connected = 1;
    test_win_peer_mode = peer_mode;
    test_win_peer_alive = peer_alive;
    if (peer != NULL) {
        test_win_peer_identity = *peer;
    }
    next = daemon_accept_listener(&listener, name, conns, initial_active,
                                  &ctx);
    test_win_peer_mode = 0;
    test_win_peer_alive = 0;
    memset(&test_win_peer_identity, 0, sizeof(test_win_peer_identity));
    if (next < 0) {
        set_err(err, err_size, "test peer acceptance failed");
        goto done;
    }
    *next_active_out = next;
    if (client_pid_out != NULL) {
        for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
            if (conns[i].pipe != INVALID_HANDLE_VALUE) {
                *client_pid_out = conns[i].client_pid;
                break;
            }
        }
    }
    rc = 0;

done:
    listener_close(&listener);
    if (client != INVALID_HANDLE_VALUE) {
        CloseHandle(client);
    }
    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        if (conns[i].pipe != INVALID_HANDLE_VALUE) {
            win_conn_close(&conns[i]);
        }
    }
    cv_secret_arena_release(&arena);
    return rc;
}
int cv_test_win_overlapped_cleanup(void)
{
    char name[128];
    HANDLE server = INVALID_HANDLE_VALUE;
    HANDLE client = INVALID_HANDLE_VALUE;
    HANDLE ev = INVALID_HANDLE_VALUE;
    OVERLAPPED ov;
    DWORD got = 0;
    unsigned char byte = 0;
    int rc = -1;

    test_win_cancel_calls = 0;
    test_win_cancel_waits = 0;
    snprintf(name, sizeof(name), "\\\\.\\pipe\\cv-overlap-test-%lu",
             (unsigned long)GetCurrentProcessId());
    server = CreateNamedPipeA(
        name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0,
        NULL);
    if (server == INVALID_HANDLE_VALUE) {
        goto done;
    }
    ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (ev == NULL) {
        goto done;
    }
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    {
        int connect_pending = 0;

        if (!ConnectNamedPipe(server, &ov)) {
            DWORD e = GetLastError();
            if (e == ERROR_IO_PENDING) {
                connect_pending = 1;
            } else if (e != ERROR_PIPE_CONNECTED) {
                goto done;
            }
        }
        client = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                             OPEN_EXISTING, 0, NULL);
        if (client == INVALID_HANDLE_VALUE) {
            goto done;
        }
        if (connect_pending) {
            if (WaitForSingleObject(ev, 1000) != WAIT_OBJECT_0) {
                goto done;
            }
            if (!GetOverlappedResult(server, &ov, &got, FALSE)) {
                DWORD e = GetLastError();
                if (e != ERROR_PIPE_CONNECTED) {
                    goto done;
                }
            }
        }
    }
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    ResetEvent(ev);
    if (ReadFile(server, &byte, 1, &got, &ov)) {
        goto done;
    }
    if (GetLastError() != ERROR_IO_PENDING) {
        goto done;
    }
    win_cancel_overlapped(server, &ov);
    if (test_win_cancel_calls < 1 || test_win_cancel_waits < 1) {
        goto done;
    }
    rc = 0;

done:
    if (client != INVALID_HANDLE_VALUE) {
        CloseHandle(client);
    }
    if (server != INVALID_HANDLE_VALUE) {
        CloseHandle(server);
    }
    if (ev != INVALID_HANDLE_VALUE) {
        CloseHandle(ev);
    }
    return rc;
}
#endif
