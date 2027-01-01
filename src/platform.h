#ifndef CV_PLATFORM_H
#define CV_PLATFORM_H

#include <stddef.h>
#ifdef _WIN32
#include <wchar.h>
#endif

void cv_platform_init(void);

int cv_random_bytes(unsigned char *buf, size_t len);
int cv_prompt_secret(const char *prompt, const char *confirm_prompt,
                     char *out, size_t out_size, char *err,
                     size_t err_size);
/* Like cv_prompt_secret but an empty line succeeds with out == "". */
int cv_prompt_secret_allow_empty(const char *prompt, char *out,
                                 size_t out_size, char *err, size_t err_size);
/* Vault passphrase prompt with optional confirmation. An empty first or
 * confirmation line succeeds with out == "" and skips the vault; non-empty
 * entries must match. */
int cv_prompt_secret_allow_empty_confirm(const char *prompt,
                                         const char *confirm_prompt,
                                         char *out, size_t out_size, char *err,
                                         size_t err_size);
/* Prompt for a non-secret line with terminal echo left enabled. An empty
 * line succeeds with out == "". EOF or a read failure returns -1. */
int cv_prompt_line(const char *prompt, char *out, size_t out_size, char *err,
                   size_t err_size);

/* Run an editor command (split on whitespace) with path as the last argument.
 * Return 0 on editor exit status 0, -1 on error/nonzero status. */
int cv_run_editor(const char *editor, const char *path, char *err,
                  size_t err_size);

struct cv_env_var;
/* Execute argv with the current environment plus overrides. POSIX replace the
 * process on success and return -1 on error; Windows wait and return the
 * child exit status (or -1 on error). */
int cv_exec_command_with_env(char *const argv[], const struct cv_env_var *vars,
                             size_t count, char *err, size_t err_size);

/* Return 1 when the final path component is a symlink, 0 when it is not, and
 * -1 when the path cannot be inspected. */
int cv_is_symlink_path(const char *path);

#ifdef CV_TEST_HOOKS
/* 0 normal, 1 force urandom fallback, 2 fail all RNG sources. */
void cv_test_random_set_mode(int mode);
void cv_test_remove_set_fail_path(const char *path);
#endif

#if defined(CV_TEST_HOOKS) && defined(_WIN32)
typedef struct cv_test_win_console cv_test_win_console;
cv_test_win_console *cv_test_win_console_new(unsigned long initial_mode);
void cv_test_win_console_free(cv_test_win_console *console);
int cv_test_win_console_feed(cv_test_win_console *console, const char *data,
                             size_t len);
int cv_test_win_console_feed_delayed(cv_test_win_console *console,
                                     const char *data, size_t len);
int cv_test_win_prompt(cv_test_win_console *console, const char *prompt,
                       const char *confirm_prompt, char *out,
                       size_t out_size, char *err, size_t err_size);
void cv_test_win_console_interrupt_on_read(cv_test_win_console *console,
                                           unsigned long ctrl_type);
unsigned long cv_test_win_console_mode(const cv_test_win_console *console);
unsigned long cv_test_win_console_mode_during_ctrl(
    const cv_test_win_console *console);
int cv_test_win_console_handler_installed(const cv_test_win_console *console);
unsigned long cv_test_win_console_install_count(
    const cv_test_win_console *console);
unsigned long cv_test_win_console_uninstall_count(
    const cv_test_win_console *console);
unsigned long cv_test_win_console_flush_count(
    const cv_test_win_console *console);
unsigned long cv_test_win_console_wait_count(
    const cv_test_win_console *console);
unsigned long cv_test_win_console_wait_timeout_ms(
    const cv_test_win_console *console);
size_t cv_test_win_console_pending(const cv_test_win_console *console);
const char *cv_test_win_console_output(const cv_test_win_console *console,
                                       size_t *len_out);
#endif

/* Write bytes directly to stdout without stdio buffering. */
int cv_write_stdout_direct(const char *data, size_t len);

int cv_getpid(void);
int cv_getcwd(char *out, size_t out_size);
/* Overwrite up to len bytes with zeros, then remove the file. */
int cv_wipe_and_remove_file(const char *path, size_t len);
int cv_self_path(char *out, size_t out_size, char *err, size_t err_size);
int cv_mkdir_p(const char *dir, char *err, size_t err_size);
int cv_path_exists(const char *path);
int cv_is_dir(const char *path);
int cv_is_regular(const char *path);
int cv_is_socket_path(const char *path);
int cv_remove_file(const char *path);
int cv_rename_replace(const char *from, const char *to);
int cv_open_read_safe(const char *path);
int cv_open_private_lock(const char *path);
int cv_lock_exclusive(int fd);
int cv_fsync(int fd);
/* Sync the parent directory of path after an atomic rename (no-op where the
 * platform rename is already write-through). */
int cv_fsync_parent(const char *path);
int cv_fd_is_regular(int fd);
int cv_fd_mode_private(int fd, int *is_private);
/* Validate the final parent directory of path (non-symlink, owned, not
 * group/other writable, no permissive ACL on POSIX). */
int cv_validate_parent_dir(const char *path, char *err, size_t err_size);
/* Validate a directory as a private user-only directory (agent state). */
int cv_validate_private_dir(const char *path, char *err, size_t err_size);
int cv_fd_size(int fd, long long *size);
int cv_open_temp(const char *path, char **tmp_path_out);
char *cv_strdup(const char *text);
char *cv_strndup(const char *text, size_t len);
/* On Windows replace path backslashes with forward slashes in place; other
 * platforms leave the string unchanged. */
void cv_path_forward_slashes(char *path);

#if defined(_WIN32)
typedef struct {
    char sid[256];
    unsigned long session;
    unsigned long integrity;
} cv_win_identity;

/* Read the current process user SID, session ID, and integrity level RID.
 * All token queries must succeed. */
int cv_win_current_identity(cv_win_identity *identity, char *err,
                            size_t err_size);
/* Open a process handle once and read its creation time, liveness, and token
 * identity from that same handle. alive is 1 only if the process has not
 * exited or been signaled. All queries must succeed. */
int cv_win_process_identity(unsigned long pid, unsigned long long *created_out,
                            cv_win_identity *identity, int *alive_out);
/* Open one process handle and read creation time, liveness, and token identity
 * from that same handle. On success *handle_out owns the handle (caller must
 * CloseHandle) unless handle_out is NULL. Fails closed when any query fails. */
int cv_win_open_process_identity(unsigned long pid, void **handle_out,
                                 unsigned long long *created_out,
                                 cv_win_identity *identity, int *alive_out);
/* Read a process creation time and liveness without requiring token access.
 * alive is 1 only if the process is neither exited nor signaled. */
int cv_win_process_times(unsigned long pid, unsigned long long *created_out,
                         int *alive_out);
int cv_win_process_alive_identity(unsigned long long pid,
                                  unsigned long long expected_created);
/* Process snapshot parent chain used for shell-grant ancestry. Entries whose
 * creation time cannot be read or whose process has exited have created 0. */
typedef struct {
    unsigned long pid;
    unsigned long ppid;
    unsigned long long created;
    char image[64];
} cv_win_proc_entry;
typedef struct {
    cv_win_proc_entry *items;
    size_t count;
    size_t cap;
} cv_win_snapshot;
int cv_win_snapshot_load(cv_win_snapshot *snap);
void cv_win_snapshot_free(cv_win_snapshot *snap);
int cv_win_snapshot_add(cv_win_snapshot *snap, unsigned long pid,
                        unsigned long ppid, unsigned long long created,
                        const char *image);
int cv_win_snapshot_find(const cv_win_snapshot *snap, unsigned long pid,
                         cv_win_proc_entry *out);
/* Build the per-user agent named-pipe path from the current user SID. */
int cv_win_pipe_name(char *out, size_t out_size, char *err,
                     size_t err_size);
#if defined(CV_TEST_HOOKS)
int cv_test_win_current_identity(cv_win_identity *identity);
int cv_test_win_process_identity(unsigned long pid,
                                 unsigned long long *created_out,
                                 cv_win_identity *identity, int *alive);
int cv_test_win_pipe_sddl(void *handle, char *out, size_t out_size);
int cv_test_win_process_times(unsigned long pid,
                              unsigned long long *created_out,
                              int *alive_out);
int cv_test_win_process_alive_identity(unsigned long long pid,
                                       unsigned long long expected_created);
void cv_test_win_terminate_tree(unsigned long pid);
int cv_test_win_filter_env(const wchar_t *src, char *out, size_t out_size,
                           size_t *len_out);
int cv_test_win_overlapped_cleanup(void);
void cv_test_win_process_fail_token(int fail);
int cv_test_win_process_open_count(void);
void cv_test_win_process_open_reset(void);
#endif
#endif

#ifndef _WIN32
#define CV_PATH_SEP '/'
#else
#define CV_PATH_SEP '\\'
#endif

#endif
