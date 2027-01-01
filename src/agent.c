#define _GNU_SOURCE
#if defined(__FreeBSD__)
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#endif

#include "agent.h"
#include "agent_core.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__FreeBSD__)
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/user.h>
#endif

#include "credential.h"
#include "crypto.h"
#include "platform.h"
#include "secure.h"
#include "vault.h"

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef CV_BUILD_VERSION
#define CV_BUILD_VERSION "unknown"
#endif

typedef struct cv_proc_info {
    pid_t ppid;
    unsigned long long start;
    int alive;
} cv_proc_info;

typedef struct {
    dev_t dev;
    ino_t ino;
} cv_socket_id;

static volatile sig_atomic_t agent_signal = 0;

#ifdef CV_TEST_HOOKS
static int test_agent_start_mode;
static int test_agent_lock_mode;
static int test_agent_capture_mode;
static void (*test_agent_start_fail_observer)(void);

void cv_test_agent_set_start_mode(int mode)
{
    test_agent_start_mode = mode;
}

void cv_test_agent_set_lock_mode(int mode)
{
    test_agent_lock_mode = mode;
}

void cv_test_agent_set_capture_mode(int mode)
{
    test_agent_capture_mode = mode;
}

void cv_test_agent_set_start_fail_observer(void (*fn)(void))
{
    test_agent_start_fail_observer = fn;
}
#endif

extern char **environ;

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

static int write_all(int fd, const char *data, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n;
        if (agent_signal != 0) {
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

static int scrub_passphrase_env(char *err, size_t err_size)
{
    static const char name[] = "VALLETTY_PASSPHRASE";
    static const char old_name[] = "GIT_CREDENTIAL_VAULT_PASSPHRASE";
    const char *names[2] = {name, old_name};
    char **entry;

    for (size_t n = 0; n < 2; n++) {
        size_t name_len = strlen(names[n]);
        char prefix[64];

        if (name_len + 2 > sizeof(prefix)) {
            set_err(err, err_size, "invalid passphrase environment name");
            return -1;
        }
        memcpy(prefix, names[n], name_len);
        prefix[name_len] = '=';
        prefix[name_len + 1] = '\0';
        for (entry = environ; entry != NULL && *entry != NULL; entry++) {
            if (strncmp(*entry, prefix, name_len + 1) == 0) {
                char *value = *entry + name_len + 1;
                size_t len = strlen(value);
                if (len > 0) {
                    cv_cleanse(value, len);
                }
            }
        }
        if (unsetenv(names[n]) != 0 || getenv(names[n]) != NULL) {
            set_err(err, err_size,
                    "cannot remove passphrase environment from agent "
                    "environment");
            return -1;
        }
    }
    return 0;
}

static int agent_dir_path(char *out, size_t out_size, char *err,
                          size_t err_size)
{
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    const char *home = getenv("HOME");
    int n;

    if (xdg != NULL && xdg[0] != '\0') {
        n = snprintf(out, out_size, "%s/valletty", xdg);
    } else if (home != NULL && home[0] != '\0') {
        n = snprintf(out, out_size,
                     "%s/.cache/valletty", home);
    } else {
        set_err(err, err_size,
                "cannot locate agent directory: set XDG_RUNTIME_DIR or HOME");
        return -1;
    }
    if (n < 0 || (size_t)n >= out_size) {
        set_err(err, err_size, "agent directory path is too long");
        return -1;
    }
    cv_path_forward_slashes(out);
    return 0;
}

int cv_agent_socket_path(char *out, size_t out_size, char *err,
                         size_t err_size)
{
    char dir[4096];
    int n;

    if (agent_dir_path(dir, sizeof(dir), err, err_size) != 0) {
        return -1;
    }
    n = snprintf(out, out_size, "%s/agent.sock", dir);
    if (n < 0 || (size_t)n >= out_size) {
        set_err(err, err_size, "agent socket path is too long");
        return -1;
    }
    return 0;
}

static int fill_address(struct sockaddr_un *addr, const char *path,
                        char *err, size_t err_size)
{
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr->sun_path)) {
        set_err(err, err_size, "agent socket path is too long");
        return -1;
    }
    strcpy(addr->sun_path, path);
#if defined(__APPLE__) || defined(__FreeBSD__)
    addr->sun_len = (unsigned char)sizeof(*addr);
#endif
    return 0;
}

/* Validate the agent directory. Return 0 when valid, 1 when absent, -1 when
 * invalid or unreadable. */
static int validate_agent_dir(const char *dir, char *err, size_t err_size)
{
    struct stat st;

    if (lstat(dir, &st) != 0) {
        if (errno == ENOENT) {
            return 1;
        }
        set_err(err, err_size, "cannot inspect agent directory %s: %s", dir,
                strerror(errno));
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        set_err(err, err_size, "agent directory %s is a symlink", dir);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        set_err(err, err_size, "agent directory %s is not a directory", dir);
        return -1;
    }
    if (st.st_uid != geteuid()) {
        set_err(err, err_size,
                "agent directory %s is not owned by you", dir);
        return -1;
    }
    if ((st.st_mode & 077) != 0) {
        set_err(err, err_size,
                "agent directory %s has group or other permissions; run "
                "chmod 700 %s",
                dir, dir);
        return -1;
    }
    return 0;
}

/* Validate the agent socket path with lstat. Return 0 when valid, 1 when
 * absent, -1 when invalid or unreadable. */
static int validate_agent_socket(const char *path, cv_socket_id *id_out,
                                 char *err, size_t err_size)
{
    struct stat st;

    if (lstat(path, &st) != 0) {
        if (errno == ENOENT) {
            return 1;
        }
        set_err(err, err_size, "cannot inspect agent socket %s: %s", path,
                strerror(errno));
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        set_err(err, err_size, "agent socket %s is a symlink", path);
        return -1;
    }
    if (!S_ISSOCK(st.st_mode)) {
        set_err(err, err_size,
                "agent socket %s is not a Unix socket", path);
        return -1;
    }
    if (st.st_uid != geteuid()) {
        set_err(err, err_size, "agent socket %s is not owned by you", path);
        return -1;
    }
    if ((st.st_mode & 0777) != 0600) {
        set_err(err, err_size,
                "agent socket %s has unsafe permissions; run chmod 600 %s",
                path, path);
        return -1;
    }
    if (id_out != NULL) {
        id_out->dev = st.st_dev;
        id_out->ino = st.st_ino;
    }
    return 0;
}

/* Validate the directory and socket. Return 0 valid, 1 absent, -1 invalid. */
static int check_agent_socket(const char *dir, const char *path,
                              cv_socket_id *id_out, char *err,
                              size_t err_size)
{
    int rc;

    rc = validate_agent_dir(dir, err, err_size);
    if (rc != 0) {
        return rc;
    }
    return validate_agent_socket(path, id_out, err, err_size);
}

static int path_matches_socket(const char *path, const cv_socket_id *id)
{
    struct stat st;

    if (lstat(path, &st) != 0) {
        return 0;
    }
    return S_ISSOCK(st.st_mode) && st.st_dev == id->dev &&
           st.st_ino == id->ino;
}

static void unlink_own_socket(const char *path, const cv_socket_id *id)
{
    if (path_matches_socket(path, id)) {
        (void)unlink(path);
    }
}

static long long monotonic_ms(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }
    return (long long)now.tv_sec * 1000LL +
           (long long)(now.tv_nsec / 1000000L);
}

static int wait_fd(int fd, short events, long long deadline_ms)
{
    for (;;) {
        struct pollfd pfd;
        long long now = monotonic_ms();
        int remaining;
        int rc;

        if (now < 0 || now >= deadline_ms) {
            errno = ETIMEDOUT;
            return -1;
        }
        remaining = (int)(deadline_ms - now);
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        rc = poll(&pfd, 1, remaining);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        return 0;
    }
}

static int connect_socket(const char *path)
{
    struct sockaddr_un addr;
    int fd;
    int flags;
    int rc;
    char err[128];
    long long deadline;

    if (fill_address(&addr, path, err, sizeof(err)) != 0) {
        errno = EINVAL;
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    deadline = monotonic_ms();
    if (deadline < 0) {
        close(fd);
        return -1;
    }
    deadline += CV_AGENT_WAIT_MS;
    rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0 && errno != EINPROGRESS && errno != EAGAIN &&
        errno != EINTR) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (rc != 0) {
        int so_error = 0;
        socklen_t len = sizeof(so_error);
        if (wait_fd(fd, POLLOUT, deadline) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (so_error != 0) {
            close(fd);
            errno = so_error;
            return -1;
        }
    }
    return fd;
}

static int write_all_client(int fd, const char *data, size_t len,
                            long long deadline_ms)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n;
        if (wait_fd(fd, POLLOUT, deadline_ms) != 0) {
            return -1;
        }
        n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EPIPE;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_exact_client(int fd, unsigned char *out, size_t len,
                             long long deadline_ms)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n;
        if (wait_fd(fd, POLLIN, deadline_ms) != 0) {
            return -1;
        }
        n = read(fd, out + off, len - off);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_client_frame(int fd, cv_agent_buffer *out,
                             cv_secret_arena *arena, long long deadline_ms)
{
    unsigned char header[4];
    unsigned char *chunk = NULL;
    uint32_t frame_len;
    size_t remaining;
    int rc = -1;

    cv_agent_buffer_clear(out);
    cv_agent_buffer_init_arena(out, CV_AGENT_REPLY_MAX, arena);
    if (read_exact_client(fd, header, sizeof(header), deadline_ms) != 0) {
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
        if (read_exact_client(fd, chunk, want, deadline_ms) != 0 ||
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

int cv_agent_execute_request(const cv_agent_request *request,
                             cv_agent_client_result *result)
{
    char dir[4096];
    char path[4096];
    char err[256];
    cv_secret_arena arena;
    cv_agent_buffer reqbuf;
    cv_agent_buffer raw;
    cv_agent_parsed_reply parsed;
    struct sigaction old_action;
    struct sigaction ignore;
    int changed = 0;
    int fd = -1;
    long long deadline;
    int arc;
    int rc = -1;

    if (request == NULL || result == NULL) {
        return -1;
    }
    cv_secret_arena_init(&arena);
    result->status = CV_AGENT_CLIENT_FALLBACK;
    memset(&parsed, 0, sizeof(parsed));
    cv_agent_buffer_init_arena(&reqbuf, CV_AGENT_REQUEST_MAX, &arena);
    cv_agent_buffer_init_arena(&raw, CV_AGENT_REPLY_MAX, &arena);
    if (cv_agent_format_request(&reqbuf, request) != 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", "invalid agent request");
        goto done;
    }
    if (agent_dir_path(dir, sizeof(dir), err, sizeof(err)) != 0 ||
        cv_agent_socket_path(path, sizeof(path), err, sizeof(err)) != 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", "cannot determine agent socket");
        goto done;
    }
    {
        int socket_rc = check_agent_socket(dir, path, NULL, err,
                                           sizeof(err));

        if (socket_rc != 0) {
            snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                     "%s", socket_rc > 0
                               ? "no running agent"
                               : "agent socket unavailable or unsafe");
            goto done;
        }
    }
    fd = connect_socket(path);
    if (fd < 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", errno == ENOENT || errno == ECONNREFUSED
                           ? "no running agent"
                           : "cannot connect to agent socket");
        goto done;
    }
    deadline = monotonic_ms();
    if (deadline < 0) {
        goto done;
    }
    deadline += CV_AGENT_WAIT_MS;
    if (sigaction(SIGPIPE, NULL, &old_action) == 0 &&
        old_action.sa_handler != SIG_IGN) {
        memset(&ignore, 0, sizeof(ignore));
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        if (sigaction(SIGPIPE, &ignore, NULL) == 0) {
            changed = 1;
        }
    }
    if (write_all_client(fd, reqbuf.data, reqbuf.len, deadline) != 0 ||
        read_client_frame(fd, &raw, &arena, deadline) != 0) {
        snprintf(result->fallback_reason, sizeof(result->fallback_reason),
                 "%s", "agent did not answer or closed connection");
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
    if (changed) {
        (void)sigaction(SIGPIPE, &old_action, NULL);
    }
    if (fd >= 0) {
        close(fd);
    }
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

static int peer_identity(int fd, cv_process_identity *peer_out);
static int proc_read(pid_t pid, cv_proc_info *out);
static int ensure_agent_dir(char *dir, size_t dir_size, char *err,
                            size_t err_size);

static int agent_lock_exchange(int fd, int stable, long long deadline,
                               char *err, size_t err_size)
{
    static const unsigned char stable_req[CV_AGENT_LOCK_MAGIC_LEN] = {
        'V', 'A', 'L', 'O', 'C', 'K', '0', '1',
    };
    cv_secret_arena arena;
    cv_agent_buffer request;
    cv_agent_buffer raw;
    cv_agent_parsed_reply parsed;
    int rc = -1;

    if (stable) {
        unsigned char ack[CV_AGENT_LOCK_MAGIC_LEN];

        if (write_all_client(fd, (const char *)stable_req,
                             sizeof(stable_req), deadline) != 0 ||
            read_exact_client(fd, ack, sizeof(ack), deadline) != 0 ||
            memcmp(ack, stable_req, sizeof(stable_req)) != 0) {
            set_err(err, err_size, "agent refused lock");
            return -1;
        }
        return 0;
    }
    cv_secret_arena_init(&arena);
    cv_agent_buffer_init_arena(&request, CV_AGENT_REQUEST_MAX, &arena);
    cv_agent_buffer_init_arena(&raw, CV_AGENT_REPLY_MAX, &arena);
    memset(&parsed, 0, sizeof(parsed));
    if (cv_agent_format_lock(&request) != 0) {
        set_err(err, err_size, "cannot allocate agent request buffer");
        goto done;
    }
    if (write_all_client(fd, request.data, request.len, deadline) != 0 ||
        read_client_frame(fd, &raw, &arena, deadline) != 0 ||
        cv_agent_parse_reply((const unsigned char *)raw.data, raw.len,
                             &parsed) != 0 ||
        parsed.code != CV_AGENT_RESULT_OK) {
        set_err(err, err_size, "agent refused lock");
        goto done;
    }
    rc = 0;

done:
    cv_agent_parsed_reply_clear(&parsed);
    cv_agent_buffer_clear(&raw);
    cv_agent_buffer_clear(&request);
    cv_secret_arena_release(&arena);
    return rc;
}

/* Ask the agent at path to lock, remove the identity path while it still
 * matches id, and wait for the agent to close the connection and stop.
 * Returns 1 when it stopped, 2 when the socket is stale (connect refused or
 * vanished), and -1 on error. */
static int request_agent_lock(const char *path, const cv_socket_id *id,
                              unsigned timeout_ms, char *err,
                              size_t err_size)
{
    struct sigaction old_action;
    struct sigaction ignore;
    int changed = 0;
    long long deadline;
    pid_t server_pid = 0;
    unsigned long long server_start = 0;
    cv_process_identity server = {0, 0};
    int fd = -1;
    int rc = -1;

    if (sigaction(SIGPIPE, NULL, &old_action) == 0 &&
        old_action.sa_handler != SIG_IGN) {
        memset(&ignore, 0, sizeof(ignore));
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        if (sigaction(SIGPIPE, &ignore, NULL) == 0) {
            changed = 1;
        }
    }
    deadline = monotonic_ms();
    if (deadline < 0) {
        set_err(err, err_size, "cannot read agent clock");
        goto done;
    }
    deadline += timeout_ms;
    fd = connect_socket(path);
    if (fd < 0) {
        int saved = errno;
        if (saved == ENOENT || saved == ECONNREFUSED) {
            rc = 2;
            goto done;
        }
        set_err(err, err_size, "cannot connect to agent: %s",
                strerror(saved));
        goto done;
    }
    if (peer_identity(fd, &server) != 0) {
        set_err(err, err_size, "cannot verify agent peer identity");
        goto done;
    }
    server_pid = (pid_t)server.pid;
    server_start = server.start;
    if (agent_lock_exchange(fd, 1, deadline, err, err_size) != 0) {
        goto done;
    }
    for (;;) {
        char c;
        ssize_t n;
        if (wait_fd(fd, POLLIN, deadline) != 0) {
            set_err(err, err_size, "agent did not stop");
            goto done;
        }
        n = read(fd, &c, 1);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            set_err(err, err_size, "agent did not stop");
            goto done;
        }
        if (n == 0) {
            break;
        }
        set_err(err, err_size, "agent did not stop");
        goto done;
    }
    if (server_pid > 0 && server_start != 0) {
        for (;;) {
            cv_proc_info info;
            long long now_ms;
            if (proc_read(server_pid, &info) != 0 || !info.alive ||
                info.start != server_start) {
                break;
            }
            now_ms = monotonic_ms();
            if (now_ms < 0 || now_ms >= deadline) {
                set_err(err, err_size, "agent did not stop");
                goto done;
            }
            {
                struct timespec pause = {0, 1000000L};
                (void)nanosleep(&pause, NULL);
            }
        }
    }
    if (path_matches_socket(path, id)) {
        if (unlink(path) != 0 && errno != ENOENT) {
            set_err(err, err_size, "cannot remove agent socket %s: %s", path,
                    strerror(errno));
            goto done;
        }
    }
    rc = 1;

done:
    if (changed) {
        (void)sigaction(SIGPIPE, &old_action, NULL);
    }
    if (fd >= 0) {
        close(fd);
    }
    return rc;
}

static int remove_stale_socket(const char *path, const cv_socket_id *id,
                               char *err, size_t err_size)
{
    if (!path_matches_socket(path, id)) {
        return 0;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        set_err(err, err_size, "cannot remove stale agent socket %s: %s",
                path, strerror(errno));
        return -1;
    }
    return 0;
}

int cv_agent_lock(char *err, size_t err_size)
{
#ifdef CV_TEST_HOOKS
    if (test_agent_lock_mode == 1) {
        set_err(err, err_size, "injected agent lock failure");
        return -1;
    }
    if (test_agent_lock_mode == 2) {
        return 0;
    }
    if (test_agent_lock_mode == 3) {
        return 1;
    }
#endif
    char dir[4096];
    char path[4096];
    char lock_path[4096];
    cv_socket_id id;
    int lock_fd = -1;
    int rc;

    if (ensure_agent_dir(dir, sizeof(dir), err, err_size) != 0 ||
        cv_agent_socket_path(path, sizeof(path), err, err_size) != 0) {
        return -1;
    }
    if (snprintf(lock_path, sizeof(lock_path), "%s/agent.lock", dir) >=
        (int)sizeof(lock_path)) {
        set_err(err, err_size, "agent lock path is too long");
        return -1;
    }
    lock_fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (lock_fd < 0) {
        set_err(err, err_size, "cannot open agent lock %s: %s", lock_path,
                strerror(errno));
        return -1;
    }
    (void)fchmod(lock_fd, 0600);
    {
        struct flock lock;
        memset(&lock, 0, sizeof(lock));
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        while (fcntl(lock_fd, F_SETLKW, &lock) != 0) {
            if (errno == EINTR) {
                continue;
            }
            set_err(err, err_size, "cannot lock agent: %s",
                    strerror(errno));
            close(lock_fd);
            return -1;
        }
    }
    rc = check_agent_socket(dir, path, &id, err, err_size);
    if (rc == 1) {
        close(lock_fd);
        return 0;
    }
    if (rc < 0) {
        close(lock_fd);
        return -1;
    }
    rc = request_agent_lock(path, &id, CV_AGENT_WAIT_MS, err, err_size);
    if (rc == 2) {
        if (remove_stale_socket(path, &id, err, err_size) != 0) {
            close(lock_fd);
            return -1;
        }
        close(lock_fd);
        return 0;
    }
    close(lock_fd);
    if (rc < 0) {
        return -1;
    }
    return 1;
}

/* Return 1 when a previously validated socket path currently refuses
 * connections or vanished, which means no live agent owns it. */
static int agent_socket_stale(const char *path)
{
    int fd = connect_socket(path);

    if (fd >= 0) {
        close(fd);
        return 0;
    }
    return errno == ENOENT || errno == ECONNREFUSED;
}

static int mkdir_p(const char *dir, char *err, size_t err_size)
{
    char *copy = strdup(dir);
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
            *p = '\0';
            if (copy[0] != '\0') {
                if (mkdir(copy, 0700) != 0 && errno != EEXIST) {
                    set_err(err, err_size, "cannot create %s: %s", copy,
                            strerror(errno));
                    rc = -1;
                    break;
                }
                struct stat st;
                if (stat(copy, &st) != 0 || !S_ISDIR(st.st_mode)) {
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

static int ensure_agent_dir(char *dir, size_t dir_size, char *err,
                            size_t err_size)
{
    int rc;

    if (agent_dir_path(dir, dir_size, err, err_size) != 0) {
        return -1;
    }
    if (mkdir_p(dir, err, err_size) != 0) {
        return -1;
    }
    rc = validate_agent_dir(dir, err, err_size);
    if (rc == 1) {
        set_err(err, err_size, "agent directory %s is missing", dir);
        return -1;
    }
    return rc;
}

#if defined(__linux__)
static int parse_u64_token(const char *text, unsigned long long *out)
{
    unsigned long long value = 0;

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
#endif

/* Read one process's parent, start identity, and liveness. Return 0 on
 * success and -1 when the process is missing or unreadable. */
static int proc_read(pid_t pid, cv_proc_info *out)
{
    if (pid <= 0 || out == NULL) {
        return -1;
    }
#if defined(__linux__)
    {
        char path[64];
        char buf[1024];
        int fd;
        size_t len = 0;
        char *close_paren;
        char *save = NULL;
        char *tok;
        int index = 0;
        int have_start = 0;
        char state = 0;
        unsigned long long ppid_value = 0;
        unsigned long long start_value = 0;

        snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return -1;
        }
        while (len < sizeof(buf) - 1) {
            ssize_t n = read(fd, buf + len, sizeof(buf) - 1 - len);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                close(fd);
                return -1;
            }
            if (n == 0) {
                break;
            }
            len += (size_t)n;
        }
        close(fd);
        buf[len] = '\0';
        close_paren = strrchr(buf, ')');
        if (close_paren == NULL || close_paren[1] != ' ') {
            return -1;
        }
        tok = strtok_r(close_paren + 1, " \t\r\n", &save);
        while (tok != NULL) {
            if (index == 0) {
                state = tok[0];
            } else if (index == 1) {
                if (parse_u64_token(tok, &ppid_value) != 0 ||
                    ppid_value > (unsigned long long)INT_MAX) {
                    return -1;
                }
            } else if (index == 19) {
                if (parse_u64_token(tok, &start_value) != 0) {
                    return -1;
                }
                have_start = 1;
                break;
            }
            index++;
            tok = strtok_r(NULL, " \t\r\n", &save);
        }
        if (!have_start) {
            return -1;
        }
        out->ppid = (pid_t)ppid_value;
        out->start = start_value;
        out->alive = state != 'Z' && state != 'X' && state != 'x';
        return 0;
    }
#elif defined(__FreeBSD__)
    {
        int mib[4];
        struct kinfo_proc kp;
        size_t len = sizeof(kp);

        memset(&kp, 0, sizeof(kp));
        mib[0] = CTL_KERN;
        mib[1] = KERN_PROC;
        mib[2] = KERN_PROC_PID;
        mib[3] = (int)pid;
        if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0) {
            return -1;
        }
        if (len < sizeof(kp) || kp.ki_pid != pid) {
            return -1;
        }
        out->ppid = kp.ki_ppid;
        out->start = (unsigned long long)kp.ki_start.tv_sec * 1000000ULL +
                     (unsigned long long)kp.ki_start.tv_usec;
        out->alive = kp.ki_stat != SZOMB;
        return 0;
    }
#else
    (void)out;
    return -1;
#endif
}

static int proc_identity_alive(const cv_process_identity *identity)
{
    cv_proc_info info;

    if (identity->pid == 0 || identity->pid > (unsigned long long)INT_MAX) {
        return 0;
    }
    if (proc_read((pid_t)identity->pid, &info) != 0) {
        return 0;
    }
    return info.alive && info.start == identity->start;
}

static int posix_anchor_alive(const cv_process_identity *anchor, void *ctx)
{
    (void)ctx;
    return proc_identity_alive(anchor);
}

/* Return 0 for a same-UID peer and store its kernel PID and start time. */
static int peer_identity(int fd, cv_process_identity *peer_out)
{
    pid_t pid = 0;
    cv_proc_info info;

    if (peer_out == NULL) {
        return -1;
    }
#if defined(__linux__)
    {
        struct ucred cred;
        socklen_t len = sizeof(cred);

        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
            return -1;
        }
        if (cred.uid != geteuid() || cred.pid <= 0) {
            return -1;
        }
        pid = cred.pid;
    }
#elif defined(__FreeBSD__)
    {
        struct xucred cred;
        socklen_t len = sizeof(cred);

        memset(&cred, 0, sizeof(cred));
        if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len) != 0) {
            return -1;
        }
        if (len < sizeof(cred) || cred.cr_version != XUCRED_VERSION ||
            cred.cr_uid != geteuid() || cred.cr_pid <= 0) {
            return -1;
        }
        pid = cred.cr_pid;
    }
#else
    (void)fd;
    (void)pid;
    return -1;
#endif
    if (proc_read(pid, &info) != 0 || !info.alive || info.start == 0) {
        return -1;
    }
    peer_out->pid = (unsigned long long)pid;
    peer_out->start = info.start;
    return 0;
}

static void agent_signal_handler(int sig)
{
    agent_signal = (sig_atomic_t)sig;
}

static int install_agent_signal_handlers(char *err, size_t err_size)
{
    static const int signals[3] = {SIGINT, SIGTERM, SIGHUP};
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = agent_signal_handler;
    sigemptyset(&action.sa_mask);
    for (int i = 0; i < 3; i++) {
        if (sigaction(signals[i], &action, NULL) != 0) {
            set_err(err, err_size, "cannot install agent signal handler: %s",
                    strerror(errno));
            return -1;
        }
    }
    agent_signal = 0;
    return 0;
}

typedef struct {
    int fd;
    enum cv_agent_conn_state state;
    cv_agent_protocol proto;
    cv_process_identity peer;
    long long deadline_ms;
} cv_agent_conn;

static int agent_shell_grant_matches(const cv_shell_grant *grant, void *ctx)
{
    const cv_process_identity *peer = (const cv_process_identity *)ctx;
    pid_t client_pid;
    pid_t current;
    cv_proc_info info;

    if (peer == NULL || peer->pid == 0 || peer->pid > (unsigned long long)INT_MAX ||
        peer->start == 0) {
        return 0;
    }
    client_pid = (pid_t)peer->pid;
    current = client_pid;
    if (proc_read(current, &info) != 0 || !info.alive ||
        info.start != peer->start) {
        return 0;
    }
    for (int depth = 0; depth <= CV_AGENT_ANCESTOR_MAX; depth++) {
        if ((unsigned long long)current == grant->anchor.pid &&
            info.start == grant->anchor.start) {
            return 1;
        }
        if (current <= 1 || info.ppid <= 0 || info.ppid == current) {
            return 0;
        }
        if (depth == CV_AGENT_ANCESTOR_MAX) {
            return 0;
        }
        {
            cv_proc_info parent;
            pid_t parent_pid = info.ppid;
            if (proc_read(parent_pid, &parent) != 0 || !parent.alive) {
                return 0;
            }
            if (!cv_process_start_not_after(parent.start, info.start)) {
                return 0;
            }
            current = parent_pid;
            info = parent;
        }
    }
    return 0;
}

static int posix_shell_grant_authorized(void *ctx, void *owner,
                                        const cv_grant_state *state)
{
    cv_agent_conn *conn = (cv_agent_conn *)owner;

    (void)ctx;
    return cv_grant_state_authorizes_shell(state, agent_shell_grant_matches,
                                           &conn->peer);
}

static int posix_resolve_shell_anchor(void *ctx, void *owner,
                                      const cv_process_identity *captured,
                                      cv_process_identity *anchor_out)
{
    cv_agent_conn *conn = (cv_agent_conn *)owner;
    cv_proc_info client;
    cv_proc_info parent;
    cv_process_identity parent_id;

    (void)ctx;
    if (conn == NULL || captured == NULL || anchor_out == NULL ||
        conn->peer.pid == 0 || conn->peer.pid > (unsigned long long)INT_MAX ||
        conn->peer.start == 0) {
        return -1;
    }
    if (proc_read((pid_t)conn->peer.pid, &client) != 0 || !client.alive ||
        client.start != conn->peer.start || client.ppid <= 1 ||
        (unsigned long long)client.ppid == conn->peer.pid) {
        return -1;
    }
    if (proc_read(client.ppid, &parent) != 0 || !parent.alive ||
        parent.start == 0) {
        return -1;
    }
    parent_id.pid = (unsigned long long)client.ppid;
    parent_id.start = parent.start;
    if (!cv_verify_parent_anchor(captured, &conn->peer, &parent_id)) {
        return -1;
    }
    *anchor_out = *captured;
    return 0;
}

static int posix_child_parent_matches_anchor(const cv_process_identity *anchor,
                                             char *err, size_t err_size)
{
    pid_t client_pid = getppid();
    cv_proc_info client;
    cv_proc_info parent;
    cv_process_identity client_id;
    cv_process_identity parent_id;

    if (anchor == NULL || client_pid <= 1) {
        set_err(err, err_size,
                "cannot determine shell anchor; use --allow-all "
                "for a global grant");
        return -1;
    }
    if (proc_read(client_pid, &client) != 0 || !client.alive ||
        client.start == 0) {
        set_err(err, err_size,
                "cannot determine shell anchor; use --allow-all "
                "for a global grant");
        return -1;
    }
    if (proc_read((pid_t)anchor->pid, &parent) != 0 || !parent.alive ||
        parent.start != anchor->start) {
        set_err(err, err_size,
                "shell anchor changed during unlock; use --allow-all "
                "for a global grant");
        return -1;
    }
    client_id.pid = (unsigned long long)client_pid;
    client_id.start = client.start;
    parent_id.pid = anchor->pid;
    parent_id.start = parent.start;
    if (!cv_verify_parent_anchor(anchor, &client_id, &parent_id)) {
        set_err(err, err_size,
                "shell anchor reparented during unlock; use --allow-all "
                "for a global grant");
        return -1;
    }
    return 0;
}

static int posix_now_ms(void *ctx, unsigned long long *now_out)
{
    long long now = monotonic_ms();

    (void)ctx;
    if (now < 0) {
        return -1;
    }
    *now_out = (unsigned long long)now;
    return 0;
}

static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void close_conn(cv_agent_conn *conn, int *active)
{
    if (conn->fd >= 0) {
        close(conn->fd);
        conn->fd = -1;
        (*active)--;
    }
    cv_agent_protocol_clear(&conn->proto);
    conn->state = CV_AGENT_CONN_READ;
    memset(&conn->peer, 0, sizeof(conn->peer));
    conn->deadline_ms = 0;
}

static void close_expired_conns(cv_agent_conn *conns, long long now_ms,
                                int *active)
{
    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        if (conns[i].fd >= 0 && now_ms >= conns[i].deadline_ms) {
            close_conn(&conns[i], active);
        }
    }
}

/* Process available request bytes on a non-blocking connection.
 * Return 0 when more bytes are needed, 1 when a reply is ready, and -1 when
 * the connection must be closed without a reply. */
static int conn_read_request(cv_agent_conn *conn, cv_agent_server *server)
{
    for (;;) {
        unsigned char c;
        ssize_t n = read(conn->fd, &c, 1);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        if (conn->proto.request_buf.len >= CV_AGENT_REQUEST_MAX) {
            return -1;
        }
        if (cv_agent_buffer_append(&conn->proto.request_buf,
                                   (const char *)&c, 1) != 0) {
            return -1;
        }
        {
            int sl = cv_agent_protocol_starts_stable_lock(
                &conn->proto.request_buf);
            if (sl == 0) {
                continue;
            }
            if (sl == 1) {
                if (cv_agent_protocol_handle_stable_lock(&conn->proto) != 0) {
                    return -1;
                }
                cv_agent_protocol_reset_request(&conn->proto);
                conn->state = CV_AGENT_CONN_WRITE;
                return 1;
            }
        }
        if (conn->proto.request_buf.len >= 4) {
            cv_agent_frame frame;
            uint16_t err_code = 0;
            int took =
                cv_agent_protocol_take_frame(&conn->proto, &frame, &err_code);

            if (took < 0) {
                int err = cv_agent_protocol_error_reply(
                    &conn->proto, err_code == CV_AGENT_ERR_VERSION
                                      ? CV_AGENT_ERR_VERSION
                                      : CV_AGENT_ERR_MALFORMED);
                cv_agent_protocol_reset_request(&conn->proto);
                if (err != 0) {
                    return -1;
                }
                conn->state = CV_AGENT_CONN_WRITE;
                return 1;
            }
            if (took == 1) {
                int result;
                unsigned char extra;

                if (read(conn->fd, &extra, 1) > 0) {
                    result = cv_agent_protocol_error_reply(
                        &conn->proto, CV_AGENT_ERR_MALFORMED);
                } else {
                    result = cv_agent_protocol_handle_frame(&conn->proto,
                                                            server, &frame);
                }
                cv_agent_protocol_reset_request(&conn->proto);
                if (result == -2) {
                    return -2;
                }
                if (result < 0) {
                    return -1;
                }
                conn->state = CV_AGENT_CONN_WRITE;
                return 1;
            }
        }
    }
}

/* Write pending reply bytes on a non-blocking connection.
 * Return 0 when the reply is complete, 1 when more remains, and -1 on error. */
static int conn_write_reply(cv_agent_conn *conn)
{
    while (conn->proto.reply_sent < conn->proto.reply_data.len) {
        const char *data = conn->proto.reply_data.data + conn->proto.reply_sent;
        size_t chunk = conn->proto.reply_data.len - conn->proto.reply_sent;
        ssize_t n = write(conn->fd, data, chunk);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 1;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        conn->proto.reply_sent += (size_t)n;
    }
    return 0;
}

static void write_lock_ack(int fd, long long deadline_ms, int stable)
{
    static const unsigned char legacy_reply[CV_AGENT_FRAME_HEADER_SIZE] = {
        0x00, 0x00, 0x00, CV_AGENT_FRAME_MIN, 'V', 'A', 'L', 'L',
        'P', 'R', 'O', 'T', 0x00, CV_AGENT_PROTO_VERSION,
        CV_AGENT_OPCODE_OK, 0x00,
    };
    static const unsigned char stable_reply[CV_AGENT_LOCK_MAGIC_LEN] = {
        'V', 'A', 'L', 'O', 'C', 'K', '0', '1',
    };
    const unsigned char *reply =
        stable ? stable_reply : legacy_reply;
    size_t reply_len =
        stable ? sizeof(stable_reply) : sizeof(legacy_reply);
    size_t off = 0;

    while (off < reply_len) {
        ssize_t n;
        if (wait_fd(fd, POLLOUT, deadline_ms) != 0) {
            return;
        }
        n = write(fd, reply + off, reply_len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        if (n == 0) {
            return;
        }
        off += (size_t)n;
    }
}

static int agent_server_loop(int listen_fd, const char *socket_path,
                             const cv_socket_id *socket_id,
                             const char *bound_vault_path,
                             cv_secret_arena *arena,
                             const unsigned char *key,
                             const unsigned char *salt,
                             const unsigned char *proto_client,
                             const unsigned char *proto_agent,
                             cv_grant_state *state)
{
    cv_agent_conn conns[CV_AGENT_MAX_CONNS];
    int active = 0;
    int rc = 0;
    int stop = 0;
    int lock_index = -1;
    cv_agent_server server;

    memset(&server, 0, sizeof(server));
    server.bound_vault_path = bound_vault_path;
    server.key = key;
    server.salt = salt;
    server.proto_client = proto_client;
    server.proto_agent = proto_agent;
    server.state = state;
    server.arena = arena;
    server.anchor_alive = posix_anchor_alive;
    server.now_ms = posix_now_ms;
    server.resolve_shell_anchor = posix_resolve_shell_anchor;
    server.shell_grant_authorized = posix_shell_grant_authorized;

    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        memset(&conns[i], 0, sizeof(conns[i]));
        conns[i].fd = -1;
    }
    if (set_nonblocking(listen_fd) != 0) {
        return -1;
    }

    while (!stop) {
        struct pollfd pfds[1 + CV_AGENT_MAX_CONNS];
        int conn_index[1 + CV_AGENT_MAX_CONNS];
        unsigned long long next_deadline;
        long long remaining_ms;
        long long now_ms;
        int wait_ms;
        int nfds = 0;
        int polled;

        if (agent_signal != 0 ||
            !path_matches_socket(socket_path, socket_id)) {
            break;
        }
        if (!cv_agent_vault_valid(bound_vault_path, key, salt)) {
            rc = 0;
            break;
        }
        now_ms = monotonic_ms();
        if (now_ms < 0) {
            rc = -1;
            break;
        }
        cv_grant_state_prune(state, (unsigned long long)now_ms,
                             posix_anchor_alive, NULL);
        if (!cv_grant_state_has_grants(state)) {
            break;
        }
        close_expired_conns(conns, now_ms, &active);
        next_deadline = cv_grant_state_next_deadline(state);
        remaining_ms = next_deadline > (unsigned long long)now_ms
                           ? (long long)(next_deadline -
                                         (unsigned long long)now_ms)
                           : 1;
        if (remaining_ms < 1) {
            remaining_ms = 1;
        }
        wait_ms = remaining_ms > 60000 ? 60000 : (int)remaining_ms;
        pfds[nfds].fd = listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        conn_index[nfds] = -1;
        nfds++;
        for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
            long long until;
            if (conns[i].fd < 0) {
                continue;
            }
            until = conns[i].deadline_ms - now_ms;
            if (until < 1) {
                until = 1;
            }
            if (until < wait_ms) {
                wait_ms = (int)until;
            }
            pfds[nfds].fd = conns[i].fd;
            pfds[nfds].events =
                conns[i].state == CV_AGENT_CONN_READ ? POLLIN : POLLOUT;
            pfds[nfds].revents = 0;
            conn_index[nfds] = i;
            nfds++;
        }
        polled = poll(pfds, (nfds_t)nfds, wait_ms);
        if (polled < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -1;
            break;
        }
        if (agent_signal != 0 ||
            !path_matches_socket(socket_path, socket_id)) {
            break;
        }
        if (!cv_agent_vault_valid(bound_vault_path, key, salt)) {
            rc = 0;
            break;
        }
        now_ms = monotonic_ms();
        if (now_ms < 0) {
            rc = -1;
            break;
        }
        cv_grant_state_prune(state, (unsigned long long)now_ms,
                             posix_anchor_alive, NULL);
        if (!cv_grant_state_has_grants(state)) {
            break;
        }
        close_expired_conns(conns, now_ms, &active);
        if (polled == 0) {
            continue;
        }
        for (int k = 1; k < nfds; k++) {
            cv_agent_conn *conn;
            short revents = pfds[k].revents;
            int idx = conn_index[k];

            if (revents == 0 || idx < 0) {
                continue;
            }
            conn = &conns[idx];
            if (conn->fd < 0) {
                continue;
            }
            if (revents & POLLNVAL) {
                close_conn(conn, &active);
                continue;
            }
            if (conn->state == CV_AGENT_CONN_READ) {
                int rr = conn_read_request(conn, &server);
                if (rr == -2) {
                    close_conn(conn, &active);
                    rc = 0;
                    stop = 1;
                    break;
                }
                if (rr < 0) {
                    close_conn(conn, &active);
                    continue;
                }
                if (rr == 0) {
                    continue;
                }
                if (conn->proto.lock_requested) {
                    lock_index = idx;
                    stop = 1;
                    break;
                }
                conn->deadline_ms = monotonic_ms() +
                                    CV_AGENT_IO_TIMEOUT_MS;
                if (conn->deadline_ms < CV_AGENT_IO_TIMEOUT_MS) {
                    close_conn(conn, &active);
                    continue;
                }
            }
            {
                int wr = conn_write_reply(conn);
                if (wr < 0) {
                    close_conn(conn, &active);
                    continue;
                }
                if (wr == 0) {
                    if (conn->proto.keep_after_reply &&
                        conn->proto.phase == CV_AGENT_PHASE_PROOF) {
                        long long now_ms = monotonic_ms();
                        conn->proto.keep_after_reply = 0;
                        cv_agent_protocol_reset_reply(&conn->proto);
                        conn->state = CV_AGENT_CONN_READ;
                        if (now_ms < 0) {
                            close_conn(conn, &active);
                        } else {
                            conn->deadline_ms =
                                now_ms + CV_AGENT_IO_TIMEOUT_MS;
                        }
                    } else {
                        close_conn(conn, &active);
                    }
                }
            }
        }
        if (stop) {
            break;
        }
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                int client = accept(listen_fd, NULL, NULL);
                if (client < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK ||
                        errno == ECONNABORTED) {
                        break;
                    }
                    break;
                }
                if (set_nonblocking(client) != 0) {
                    close(client);
                    continue;
                }
                if (active >= CV_AGENT_MAX_CONNS) {
                    close(client);
                    continue;
                }
                {
                    cv_process_identity peer = {0, 0};
                    int slot = -1;
                    long long accepted_ms;
                    if (peer_identity(client, &peer) != 0) {
                        close(client);
                        continue;
                    }
                    accepted_ms = monotonic_ms();
                    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
                        if (conns[i].fd < 0) {
                            slot = i;
                            break;
                        }
                    }
                    if (slot < 0 || accepted_ms < 0) {
                        close(client);
                        continue;
                    }
                    memset(&conns[slot], 0, sizeof(conns[slot]));
                    conns[slot].fd = client;
                    conns[slot].state = CV_AGENT_CONN_READ;
                    conns[slot].peer = peer;
                    cv_agent_protocol_init(&conns[slot].proto, arena,
                                           &conns[slot]);
                    conns[slot].deadline_ms =
                        accepted_ms + CV_AGENT_IO_TIMEOUT_MS;
                    active++;
                }
            }
        }
    }
    if (lock_index >= 0) {
        int ack_fd = conns[lock_index].fd;
        int ack_stable = conns[lock_index].proto.lock_stable;
        long long ack_deadline = monotonic_ms();
        conns[lock_index].fd = -1;
        close_conn(&conns[lock_index], &active);
        for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
            close_conn(&conns[i], &active);
        }
        close(listen_fd);
        unlink_own_socket(socket_path, socket_id);
        cv_grant_state_free(state);
        cv_secret_arena_release(arena);
        if (ack_deadline >= 0) {
            ack_deadline += CV_AGENT_IO_TIMEOUT_MS;
            write_lock_ack(ack_fd, ack_deadline, ack_stable);
        }
        return 1;
    }
    unlink_own_socket(socket_path, socket_id);
    for (int i = 0; i < CV_AGENT_MAX_CONNS; i++) {
        close_conn(&conns[i], &active);
    }
    return rc;
}

static int client_anchor_identity(cv_process_identity *anchor_out,
                                  char *err, size_t err_size)
{
    pid_t parent = getppid();
    cv_proc_info info;

    if (anchor_out == NULL) {
        set_err(err, err_size, "invalid anchor request");
        return -1;
    }
    anchor_out->pid = 0;
    anchor_out->start = 0;
    if (parent <= 1 || proc_read(parent, &info) != 0 || !info.alive ||
        info.start == 0) {
        set_err(err, err_size,
                "cannot determine shell anchor; use --allow-all "
                "for a global grant");
        return -1;
    }
    anchor_out->pid = (unsigned long long)parent;
    anchor_out->start = info.start;
    return 0;
}

int cv_agent_capture_anchor(cv_process_identity *anchor, char *err,
                            size_t err_size)
{
#ifdef CV_TEST_HOOKS
    if (test_agent_capture_mode == 1) {
        set_err(err, err_size, "injected anchor capture failure");
        return -1;
    }
    if (test_agent_capture_mode == 2) {
        if (anchor == NULL) {
            set_err(err, err_size, "invalid anchor request");
            return -1;
        }
        anchor->pid = 123;
        anchor->start = 456;
        return 0;
    }
#endif
    return client_anchor_identity(anchor, err, err_size);
}

typedef struct {
    const char *path;
    int fd;
    int sigpipe_changed;
    struct sigaction old_action;
} posix_grant_transport;

static int posix_grant_open(void *ctx, char *err, size_t err_size)
{
    posix_grant_transport *transport = (posix_grant_transport *)ctx;
    struct sigaction ignore;

    transport->fd = connect_socket(transport->path);
    if (transport->fd < 0) {
        set_err(err, err_size, "cannot connect to agent: %s",
                strerror(errno));
        return -1;
    }
    if (sigaction(SIGPIPE, NULL, &transport->old_action) == 0 &&
        transport->old_action.sa_handler != SIG_IGN) {
        memset(&ignore, 0, sizeof(ignore));
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        if (sigaction(SIGPIPE, &ignore, NULL) == 0) {
            transport->sigpipe_changed = 1;
        }
    }
    return 0;
}

static int posix_grant_exchange(void *ctx,
                                const cv_agent_buffer *request,
                                cv_agent_buffer *reply,
                                cv_secret_arena *arena, const char *failure,
                                char *err, size_t err_size)
{
    posix_grant_transport *transport = (posix_grant_transport *)ctx;
    long long deadline = monotonic_ms();

    if (deadline < 0) {
        set_err(err, err_size, "cannot read agent clock");
        return -1;
    }
    deadline += CV_AGENT_WAIT_MS;
    if (write_all_client(transport->fd, request->data, request->len,
                         deadline) != 0 ||
        read_client_frame(transport->fd, reply, arena, deadline) != 0) {
        set_err(err, err_size, "%s", failure);
        return -1;
    }
    return 0;
}

static void posix_grant_close(void *ctx)
{
    posix_grant_transport *transport = (posix_grant_transport *)ctx;

    if (transport->sigpipe_changed) {
        (void)sigaction(SIGPIPE, &transport->old_action, NULL);
    }
    if (transport->fd >= 0) {
        close(transport->fd);
    }
}

/* Return 0 when the running agent accepted the grant, 1 when the running
 * agent must be replaced because it holds a different key or compiled
 * version, and -1 on connection, protocol, or agent failure. */
static int request_agent_grant(const char *path, int allow_all,
                               unsigned timeout_seconds,
                               const unsigned char *key,
                               const unsigned char salt[CV_VAULT_SALT_LEN],
                               const cv_process_identity *anchor,
                               char *err, size_t err_size)
{
    posix_grant_transport posix;
    cv_agent_client_transport transport;

    memset(&posix, 0, sizeof(posix));
    posix.path = path;
    posix.fd = -1;
    transport.ctx = &posix;
    transport.open = posix_grant_open;
    transport.exchange = posix_grant_exchange;
    transport.close = posix_grant_close;
    return cv_agent_client_grant_request(&transport, allow_all,
                                         timeout_seconds, key, salt, anchor,
                                         err, err_size);
}

int cv_agent_start(const char *vault_path, const unsigned char *key,
                   const unsigned char salt[CV_VAULT_SALT_LEN],
                   const cv_process_identity *anchor_in,
                   unsigned timeout_seconds, int allow_all, char *err,
                   size_t err_size)
{
#ifdef CV_TEST_HOOKS
    if (test_agent_start_mode == 1 || test_agent_start_mode == 4) {
        set_err(err, err_size,
                test_agent_start_mode == 1
                    ? "injected agent start failure"
                    : "injected grant registration failure");
        if (test_agent_start_fail_observer != NULL) {
            test_agent_start_fail_observer();
        }
        return -1;
    }
    if (test_agent_start_mode == 2) {
        return 0;
    }
#endif
    char dir[4096];
    char socket_path[4096];
    char lock_path[4096];
    char err_buf[256] = {0};
    int lock_fd = -1;
    int pipefd[2] = {-1, -1};
    pid_t child;
    struct sockaddr_un addr;
    char status[257];
    ssize_t n;
    cv_process_identity anchor = {0, 0};

    if (vault_path == NULL || vault_path[0] == '\0' ||
        strlen(vault_path) >= CV_AGENT_VAULT_PATH_MAX || key == NULL ||
        salt == NULL || timeout_seconds == 0 ||
        timeout_seconds > CV_AGENT_TIMEOUT_MAX) {
        set_err(err, err_size, "invalid agent start request");
        return -1;
    }

    /* Verify the vault key before changing agent state. */
    if (cv_agent_validate_vault_key(vault_path, key, salt, err, err_size) !=
        0) {
        return -1;
    }
    if (!allow_all) {
        if (anchor_in == NULL || anchor_in->pid == 0 ||
            anchor_in->start == 0 || anchor_in->pid > (unsigned long long)INT_MAX) {
            set_err(err, err_size,
                    "cannot determine shell anchor; use --allow-all "
                    "for a global grant");
            return -1;
        }
        anchor = *anchor_in;
    }
    if (ensure_agent_dir(dir, sizeof(dir), err, err_size) != 0) {
        return -1;
    }
    if (snprintf(socket_path, sizeof(socket_path), "%s/agent.sock", dir) >=
            (int)sizeof(socket_path) ||
        snprintf(lock_path, sizeof(lock_path), "%s/agent.lock", dir) >=
            (int)sizeof(lock_path)) {
        set_err(err, err_size, "agent socket path is too long");
        return -1;
    }
    if (fill_address(&addr, socket_path, err, err_size) != 0) {
        return -1;
    }

    lock_fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (lock_fd < 0) {
        set_err(err, err_size, "cannot open agent lock %s: %s", lock_path,
                strerror(errno));
        return -1;
    }
    (void)fchmod(lock_fd, 0600);
    {
        struct flock lock;
        memset(&lock, 0, sizeof(lock));
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        while (fcntl(lock_fd, F_SETLKW, &lock) != 0) {
            if (errno == EINTR) {
                continue;
            }
            set_err(err, err_size, "cannot lock agent: %s",
                    strerror(errno));
            close(lock_fd);
            return -1;
        }
    }

    {
        cv_socket_id old_id;
        int old_rc = check_agent_socket(dir, socket_path, &old_id, err,
                                        err_size);
        if (old_rc < 0) {
            close(lock_fd);
            return -1;
        }
        if (old_rc == 0) {
            int grant_rc = request_agent_grant(socket_path, allow_all,
                                               timeout_seconds, key, salt,
                                               allow_all ? NULL : &anchor,
                                               err, err_size);
            if (grant_rc == 0) {
                close(lock_fd);
                return 0;
            }
            if (grant_rc < 0) {
                if (!agent_socket_stale(socket_path)) {
                    close(lock_fd);
                    return -1;
                }
                if (remove_stale_socket(socket_path, &old_id, err,
                                        err_size) != 0) {
                    close(lock_fd);
                    return -1;
                }
                goto start_new_agent;
            }
            {
                char lock_err[128];
                int lock_rc;

                lock_err[0] = '\0';
                lock_rc = request_agent_lock(socket_path, &old_id,
                                             CV_AGENT_WAIT_MS, lock_err,
                                             sizeof(lock_err));
                if (lock_rc < 0) {
                    set_err(err, err_size, "%s",
                            lock_err[0] != '\0' ? lock_err
                                                : "agent did not stop");
                    close(lock_fd);
                    return -1;
                }
                if (lock_rc == 2 &&
                    remove_stale_socket(socket_path, &old_id, err,
                                        err_size) != 0) {
                    close(lock_fd);
                    return -1;
                }
                {
                    struct stat cur_st;
                    if (lstat(socket_path, &cur_st) == 0) {
                        if (S_ISSOCK(cur_st.st_mode) &&
                            cur_st.st_dev == old_id.dev &&
                            cur_st.st_ino == old_id.ino) {
                            if (unlink(socket_path) != 0) {
                                set_err(err, err_size,
                                        "cannot remove old agent socket %s: "
                                        "%s",
                                        socket_path, strerror(errno));
                                close(lock_fd);
                                return -1;
                            }
                        } else {
                            set_err(err, err_size,
                                    "agent socket changed during unlock");
                            close(lock_fd);
                            return -1;
                        }
                    } else if (errno != ENOENT) {
                        set_err(err, err_size,
                                "cannot inspect agent socket %s: %s",
                                socket_path, strerror(errno));
                        close(lock_fd);
                        return -1;
                    }
                }
            }
        }
    }

start_new_agent:
    if (pipe(pipefd) != 0) {
        set_err(err, err_size, "cannot create agent pipe: %s",
                strerror(errno));
        close(lock_fd);
        return -1;
    }
    child = fork();
    if (child < 0) {
        set_err(err, err_size, "cannot fork agent: %s", strerror(errno));
        close(pipefd[0]);
        close(pipefd[1]);
        close(lock_fd);
        return -1;
    }
    if (child == 0) {
        int listen_fd = -1;
        int null_fd;
        struct stat st;
        cv_secret_arena arena;
        unsigned char *key_copy = NULL;
        unsigned char *salt_copy = NULL;
        unsigned char *proto_client = NULL;
        unsigned char *proto_agent = NULL;
        cv_grant_state state;
        int pipe_open = 1;
        int key_cleansed = 0;
        int bound = 0;
        cv_socket_id bound_id = {0, 0};

        cv_grant_state_init(&state);
        cv_secret_arena_init(&arena);
        if (cv_secure_lock_range(key, CV_VAULT_KEY_LEN, err_buf,
                                 sizeof(err_buf)) != 0) {
            goto child_fail;
        }
        close(pipefd[0]);
        close(lock_fd);
        (void)setsid();
        signal(SIGPIPE, SIG_IGN);
        if (install_agent_signal_handlers(err_buf, sizeof(err_buf)) != 0) {
            goto child_fail;
        }

        if (scrub_passphrase_env(err_buf, sizeof(err_buf)) != 0) {
            goto child_fail;
        }
        if (cv_secure_harden_process(err_buf, sizeof(err_buf)) != 0) {
            goto child_fail;
        }
        if (cv_secret_arena_alloc_locked(&arena, CV_VAULT_KEY_LEN,
                                         (void **)&key_copy, err_buf,
                                         sizeof(err_buf)) != 0 ||
            cv_secret_arena_alloc(&arena, CV_VAULT_SALT_LEN,
                                  (void **)&salt_copy, err_buf,
                                  sizeof(err_buf)) != 0 ||
            cv_secret_arena_alloc(&arena, CV_AGENT_PROTO_KEY_LEN,
                                  (void **)&proto_client, err_buf,
                                  sizeof(err_buf)) != 0 ||
            cv_secret_arena_alloc(&arena, CV_AGENT_PROTO_KEY_LEN,
                                  (void **)&proto_agent, err_buf,
                                  sizeof(err_buf)) != 0) {
            goto child_fail;
        }
        memcpy(key_copy, key, CV_VAULT_KEY_LEN);
        memcpy(salt_copy, salt, CV_VAULT_SALT_LEN);
        cv_cleanse((void *)key, CV_VAULT_KEY_LEN);
        cv_cleanse((void *)salt, CV_VAULT_SALT_LEN);
        cv_secure_unlock_range(key, CV_VAULT_KEY_LEN);
        key_cleansed = 1;
        if (cv_agent_derive_proto_keys(&arena, key_copy, proto_client,
                                       proto_agent, err_buf,
                                       sizeof(err_buf)) != 0) {
            goto child_fail;
        }

        {
            long long now_ms = monotonic_ms();
            if (now_ms < 0) {
                snprintf(err_buf, sizeof(err_buf),
                         "cannot read agent clock: %s", strerror(errno));
                goto child_fail;
            }
            unsigned long long deadline_ms =
                (unsigned long long)now_ms +
                (unsigned long long)timeout_seconds * 1000ULL;
            if (!allow_all) {
                if (posix_child_parent_matches_anchor(
                        &anchor, err_buf, sizeof(err_buf)) != 0) {
                    goto child_fail;
                }
                if (cv_grant_state_add_shell(&state, &anchor,
                                             deadline_ms) != 0) {
                    snprintf(err_buf, sizeof(err_buf), "out of memory");
                    goto child_fail;
                }
            } else if (cv_grant_state_add_global(&state, deadline_ms) != 0) {
                snprintf(err_buf, sizeof(err_buf), "out of memory");
                goto child_fail;
            }
        }

        listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (listen_fd < 0) {
            snprintf(err_buf, sizeof(err_buf), "cannot start agent socket: %s",
                     strerror(errno));
            goto child_fail;
        }
        if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            snprintf(err_buf, sizeof(err_buf), "cannot start agent socket: %s",
                     strerror(errno));
            close(listen_fd);
            listen_fd = -1;
            goto child_fail;
        }
        if (lstat(socket_path, &st) != 0) {
            snprintf(err_buf, sizeof(err_buf),
                     "cannot inspect agent socket: %s", strerror(errno));
            (void)unlink(socket_path);
            close(listen_fd);
            listen_fd = -1;
            goto child_fail;
        }
        if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) {
            snprintf(err_buf, sizeof(err_buf),
                     "agent socket path changed during bind");
            close(listen_fd);
            listen_fd = -1;
            goto child_fail;
        }
        bound = 1;
        bound_id.dev = st.st_dev;
        bound_id.ino = st.st_ino;
        if (chmod(socket_path, 0600) != 0 ||
            listen(listen_fd, 8) != 0) {
            snprintf(err_buf, sizeof(err_buf), "cannot start agent socket: %s",
                     strerror(errno));
            close(listen_fd);
            listen_fd = -1;
            goto child_fail;
        }
        if (lstat(socket_path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
            st.st_uid != geteuid() || (st.st_mode & 0777) != 0600 ||
            st.st_dev != bound_id.dev || st.st_ino != bound_id.ino) {
            snprintf(err_buf, sizeof(err_buf),
                     "agent socket verification failed");
            close(listen_fd);
            listen_fd = -1;
            goto child_fail;
        }
        (void)write_all(pipefd[1], "O", 1);
        close(pipefd[1]);
        pipe_open = 0;

        null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            (void)dup2(null_fd, STDIN_FILENO);
            (void)dup2(null_fd, STDOUT_FILENO);
            (void)dup2(null_fd, STDERR_FILENO);
            if (null_fd > STDERR_FILENO) {
                close(null_fd);
            }
        }
        if (agent_server_loop(listen_fd, socket_path, &bound_id, vault_path,
                              &arena, key_copy, salt_copy, proto_client,
                              proto_agent, &state) == 1) {
            _exit(0);
        }
        close(listen_fd);
        unlink_own_socket(socket_path, &bound_id);
        cv_grant_state_free(&state);
        cv_secret_arena_release(&arena);
        _exit(0);

    child_fail:
        if (bound) {
            unlink_own_socket(socket_path, &bound_id);
        }
        if (pipe_open) {
            (void)write_all(pipefd[1], "E", 1);
            (void)write_all(pipefd[1], err_buf, strlen(err_buf));
            close(pipefd[1]);
        }
        if (listen_fd >= 0) {
            close(listen_fd);
        }
        if (!key_cleansed) {
            cv_cleanse((void *)key, CV_VAULT_KEY_LEN);
            cv_cleanse((void *)salt, CV_VAULT_SALT_LEN);
        }
        cv_grant_state_free(&state);
        cv_secret_arena_release(&arena);
        _exit(1);
    }

    close(pipefd[1]);
    n = read(pipefd[0], status, sizeof(status) - 1);
    close(pipefd[0]);
    close(lock_fd);
    if (n <= 0 || status[0] != 'O') {
        status[n > 0 ? n : 0] = '\0';
        if (n > 1) {
            set_err(err, err_size, "%s", status + 1);
        } else {
            set_err(err, err_size, "cannot start credential agent");
        }
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    return 0;
}
