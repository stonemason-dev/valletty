#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "age.h"
#include "agent.h"
#include "credential.h"
#include "crypto.h"
#include "envfile.h"
#include "pathkey.h"
#include "platform.h"
#include "secure.h"
#include "vault.h"

#ifndef CV_BUILD_VERSION
#define CV_BUILD_VERSION "unknown"
#endif

#define CV_PASSPHRASE_MAX 1024
#define CV_ERR_MAX 512
#define CV_TIMEOUT_MAX 31536000UL
#define CV_TIMEOUT_DEFAULT_SHELL 31536000UL
#define CV_TIMEOUT_DEFAULT_GLOBAL 900UL

static const char *prog = "valletty";
static const char *help_prog = "/path/to/valletty";
static char help_prog_buf[4096];

static void fput_escaped(FILE *out, const char *text)
{
    const unsigned char *p = (const unsigned char *)text;

    if (p == NULL) {
        return;
    }
    while (*p != '\0') {
        unsigned char c = *p++;
        if (c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f)) {
            fprintf(out, "\\x%02x", (unsigned int)c);
        } else {
            fputc((int)c, out);
        }
    }
}

static void err_line(const char *text)
{
    fprintf(stderr, "%s: ", prog);
    fput_escaped(stderr, text);
    fputc('\n', stderr);
}

static int has_control_chars(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;

    while (p != NULL && *p != '\0') {
        if (*p < 0x20 || *p == 0x7f) {
            return 1;
        }
        p++;
    }
    return 0;
}

static void usage(FILE *out)
{
    fprintf(out,
            "Usage: valletty [OPTIONS] COMMAND [ARGS]\n"
            "\n"
            "Options:\n"
            "  --vault PATH            vault file path\n"
            "  --passphrase-file FILE  read the master passphrase from FILE\n"
            "  --version               show version\n"
            "  -h, --help              show this help\n"
            "\n"
            "Commands:\n"
            "  init [--scrypt-log-n N] create an empty version 5 vault (default\n"
            "                          logN=18)\n"
            "  set --url URL --username USER [--password-stdin]\n"
            "                          add or replace a credential\n"
            "  list                    list entries without showing passwords\n"
            "  remove --url URL --username USER\n"
            "                          delete one credential\n"
            "  enc [--manual-password] [--scrypt-log-n N] [--force] FILE\n"
            "                          encrypt FILE to FILE.age (age v1 scrypt);\n"
            "                          generate a random age password in the vault\n"
            "                          and remove FILE by default; --manual-password\n"
            "                          prompts and allows keep/delete without a key\n"
            "  dec [--force] FILE.age  decrypt FILE.age to FILE (keeps FILE.age)\n"
            "  env [FILE.age] [--] COMMAND [ARG...]\n"
            "                          run COMMAND with decrypted .env.age vars\n"
            "  edit FILE.age           edit encrypted env in $VISUAL/$EDITOR\n"
            "  edit --vault FILE       edit vault plaintext in $VISUAL/$EDITOR\n"
            "  get | store | erase     git credential helper protocol\n"
            "  unlock [--allow-all] [--timeout SECONDS]\n"
            "                          unlock the shared memory agent with\n"
            "                          K_enc, never the master passphrase or\n"
            "                          K_auth; plain unlock grants the immediate\n"
            "                          parent shell anchor (skipping a transient\n"
            "                          MSYS fork proxy on Git Bash) and its\n"
            "                          descendants\n"
            "                          for 1 year; --allow-all adds only a global\n"
            "                          grant for any same-UID process\n"
            "                          (cross-session on Windows) for 15 min;\n"
            "                          --timeout overrides; each grant has a\n"
            "                          fixed deadline that requests never\n"
            "                          extend; grants authorize get only; only\n"
            "                          explicit unlock after local passphrase/key\n"
            "                          check replaces the agent on\n"
            "                          WRONG_PASSPHRASE or a valid-server-tag\n"
            "                          INCOMPATIBLE_VERSION and clears all grants\n"
            "  lock                    stop the shared agent, clear all grants,\n"
            "                          wipe K_enc and decrypted material, and\n"
            "                          wait for it to stop; no passphrase or\n"
            "                          grant needed (any same-UID process, same\n"
            "                          user on Windows)\n"
            "\n"
            "Vault version 5 uses a ChaCha20-Poly1305 payload and derives\n"
            "K_enc and K_auth with HKDF-SHA-256 from a scrypt master and a\n"
            "fresh visible salt per write; the header stores scrypt logN/r/p\n"
            "(default logN=18; init --scrypt-log-n chooses). The agent holds\n"
            "only K_enc and its bound salt identity, never the master\n"
            "passphrase or K_auth, and serves one selected credential per\n"
            "granted request. K_auth is held only by passphrase-holding\n"
            "clients. Every successful write rotates the salt, nonce, and both\n"
            "keys, saves atomically, and stops/locks any running agent. Only\n"
            "version 5 vaults are supported. There is no rekey or passphrase-change\n"
            "command: create a new vault\n"
            "to change the passphrase.\n"
            "list, set, remove, store, and erase run client-side and never\n"
            "use the passphrase agent. list, set, remove, and store/erase when\n"
            "they must compare or write require an explicit passphrase; list\n"
            "is read-only on version 5, while set, remove, and changing\n"
            "store/erase writes rotate the salt, nonce, and keys, save\n"
            "atomically, and stop/lock any running agent.\n"
            "When Git negotiates capability[]=state, get emits\n"
            "capability[]=state before any dependent field and returns a vlh1\n"
            "state token in state[]; without negotiation the output is\n"
            "unchanged. A valid matched token makes store of that exact\n"
            "credential (same normalized context, username, and password) exit\n"
            "0 with no output, passphrase, vault read/write, rekey, agent\n"
            "contact, or grant change, including when get\n"
            "matched a shorter path prefix, so no duplicate entry is added.\n"
            "A local passphrase get plus the same store asks one passphrase\n"
            "total; a passwordless agent-grant get plus the same store asks\n"
            "zero. A valid no-match token makes erase with the same request\n"
            "context exit 0 similarly (a no-username token covers any erase\n"
            "username; a named username must match or falls back). Valid\n"
            "matched erase takes the normal explicit-passphrase\n"
            "remove/rekey/lock path. A valid\n"
            "no-match token never suppresses store; a changed password,\n"
            "username, or URL/context writes normally. Missing, malformed,\n"
            "wrong-prefix, or non-matching state falls back to one explicit\n"
            "passphrase comparison (never the agent); a same-credential store\n"
            "or no-match erase exits 0 without writing, rekeying, or locking\n"
            "the agent, while a change reuses that passphrase for one normal\n"
            "write.\n"
            "The state token is neither a credential nor an authorization and\n"
            "is not secret or authenticated. Its salted password verifier\n"
            "permits offline guessing of that one credential if the token is\n"
            "observed; a forged token can only suppress a store/erase no-op\n"
            "decision, never authorize secrets, writes, grants, or agent\n"
            "requests; and no vault hash or concurrent-change revalidation\n"
            "occurs on the fast path.\n"
            "Grants use mutual challenge-response authentication and authorize\n"
            "only one-credential get requests. A get with an explicit\n"
            "passphrase source or without an active grant prompts for the\n"
            "passphrase and decrypts locally; it never sends a one-shot\n"
            "request to an agent, never spawns an agent, and leaves no reusable\n"
            "authorization, so a second request asks again.\n"
            "Honest limits: a compromised/host process or memory disclosure of\n"
            "K_enc affects only that vault version until the next write/lock\n"
            "while old backups remain decryptable; a passwordless grant client\n"
            "cannot cryptographically verify a fake agent and relies on OS peer\n"
            "checks (a fake can deny service, observe metadata, or forge a\n"
            "credential, but cannot fetch stored tokens through the get-only\n"
            "protocol); same-UID/root/kernel/session/hibernation, passphrase\n"
            "file/environment readers, and rollback to an old valid vault\n"
            "remain outside the tool.\n"
            "\n"
            "Windows shares the same v5 vault, ChaCha20-Poly1305 split-key,\n"
            "get-only policy, client-side management, and full binary protocol\n"
            "with mutual agent authentication over a per-user local named pipe.\n"
            "The pipe name is derived from the current user SID, its DACL\n"
            "allows only the current user, it rejects remote clients, the\n"
            "first instance uses FILE_FLAG_FIRST_PIPE_INSTANCE, and at most 32\n"
            "overlapped bounded connections are served. Peer identity comes\n"
            "from the kernel GetNamedPipeClientProcessId and\n"
            "GetNamedPipeServerProcessId process IDs plus token owner SID,\n"
            "integrity level >= the daemon, and session checks (shell grants\n"
            "require the daemon/anchor session; --allow-all accepts any\n"
            "same-UID session). The loopback listener, runtime info token/PID\n"
            "file, and client-reported PID are removed; only agent.lock remains\n"
            "as the startup/replacement mutex. Lock connects, sends LOCK, and\n"
            "waits for the kernel-identified server process to exit.\n"
            "Plain unlock on Windows creates a best-effort shell grant for the\n"
            "immediate parent shell (skipping a transient MSYS fork proxy on\n"
            "Git Bash) and ordinary descendants (process snapshot\n"
            "ancestry with creation-time monotonic checks, depth 64, anchor\n"
            "liveness including exited/signaled state, session match, 1 year\n"
            "default). It is an accidental-exposure restriction, not a strong\n"
            "same-user security boundary and not Linux-equivalent: a deliberate\n"
            "same-UID process can spoof ancestry with\n"
            "PROC_THREAD_ATTRIBUTE_PARENT_PROCESS or handle rights, and the\n"
            "kernel client PID identifies the pipe opener, not necessarily a\n"
            "later handle user. These are accepted honest limits; OutsideIn or\n"
            "dedicated protected shells are future/out of scope.\n"
            "\n"
            "Environment:\n"
            "  VALLETTY_VAULT        default vault path\n"
            "  VALLETTY_PASSPHRASE   non-interactive passphrase\n"
            "  XDG_RUNTIME_DIR       agent socket/lock directory\n"
            "\n"
            "Configure git with:\n"
            "  git config --global credential.helper \"%s\"\n"
            "  git config --global credential.useHttpPath true\n",
            help_prog);
}

static int alloc_entry(cv_secret_arena *arena, cv_entry **out, char *err,
                       size_t err_size)
{
    void *mem = NULL;

    *out = NULL;
    if (cv_secret_arena_alloc(arena, sizeof(cv_entry), &mem, err,
                              err_size) != 0) {
        return -1;
    }
    *out = (cv_entry *)mem;
    return 0;
}

static int read_first_line_fd(int fd, char *out, size_t out_size,
                              char *err, size_t err_size)
{
    size_t len = 0;
    int rc = -1;

    if (out == NULL || out_size == 0) {
        return -1;
    }
    out[0] = '\0';
    for (;;) {
        ssize_t n = read(fd, out + len, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            snprintf(err, err_size, "cannot read %s: %s", "input",
                     strerror(errno));
            goto done;
        }
        if (n == 0) {
            break;
        }
        if (out[len] == '\0') {
            snprintf(err, err_size, "value contains a NUL byte");
            goto done;
        }
        if (out[len] == '\n' || out[len] == '\r') {
            rc = len > 0 ? 0 : -1;
            goto done;
        }
        if (len + 1 >= out_size) {
            snprintf(err, err_size, "value is too long");
            goto done;
        }
        len++;
    }
    rc = len > 0 ? 0 : -1;

done:
    if (rc != 0) {
        cv_cleanse(out, out_size);
    } else {
        out[len] = '\0';
    }
    return rc;
}

static int passphrase_from_file(const char *path, char *out, size_t out_size,
                                char *err, size_t err_size)
{
    int fd;
    int is_private = 0;
    int rc;

    if (cv_validate_parent_dir(path, err, err_size) != 0) {
        return -1;
    }
    fd = cv_open_read_safe(path);
    if (fd < 0) {
        snprintf(err, err_size, "cannot open passphrase file %s: %s", path,
                 strerror(errno));
        return -1;
    }
    if (!cv_fd_is_regular(fd)) {
        snprintf(err, err_size, "passphrase file %s is not a regular file",
                 path);
        close(fd);
        return -1;
    }
    if (cv_fd_mode_private(fd, &is_private) != 0 || !is_private) {
        snprintf(err, err_size,
                 "passphrase file %s has group or other permissions; run "
                 "chmod 600 %s",
                 path, path);
        close(fd);
        return -1;
    }
    rc = read_first_line_fd(fd, out, out_size, err, err_size);
    close(fd);
    if (rc != 0) {
        if (err[0] == '\0') {
            snprintf(err, err_size, "passphrase file %s is empty", path);
        }
        return -1;
    }
    return 0;
}

static int pass_source_explicit(const char *pass_file)
{
    return pass_file != NULL || cv_env_passphrase_explicit() != 0;
}

static size_t append_escaped(char *buf, size_t buf_size, size_t pos,
                             const char *text)
{
    const unsigned char *p = (const unsigned char *)text;

    if (p == NULL) {
        p = (const unsigned char *)"";
    }
    while (*p != '\0' && pos + 1 < buf_size) {
        unsigned char c = *p++;
        if (c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f)) {
            if (pos + 4 >= buf_size) {
                break;
            }
            buf[pos++] = '\\';
            buf[pos++] = 'x';
            buf[pos++] = (char)("0123456789abcdef"[c >> 4]);
            buf[pos++] = (char)("0123456789abcdef"[c & 0xf]);
        } else {
            buf[pos++] = (char)c;
        }
    }
    if (buf_size > 0) {
        buf[pos] = '\0';
    }
    return pos;
}

static void build_prompt(char *buf, size_t buf_size, const char *request,
                         const char *secret, const cv_entry *context)
{
    size_t pos = 0;

    if (buf_size == 0) {
        return;
    }
    buf[0] = '\0';
    pos = append_escaped(buf, buf_size, pos, prog);
    pos = append_escaped(buf, buf_size, pos, ": ");
    pos = append_escaped(buf, buf_size, pos, request);
    if (context != NULL) {
        pos = append_escaped(buf, buf_size, pos, ": PROTOCOL=");
        pos = append_escaped(buf, buf_size, pos, context->protocol);
        pos = append_escaped(buf, buf_size, pos, " URL=");
        pos = append_escaped(buf, buf_size, pos, context->protocol);
        pos = append_escaped(buf, buf_size, pos, "://");
        pos = append_escaped(buf, buf_size, pos, context->host);
        if (context->path[0] != '\0') {
            if (context->path[0] != '/') {
                pos = append_escaped(buf, buf_size, pos, "/");
            }
            pos = append_escaped(buf, buf_size, pos, context->path);
        }
        if (strcmp(context->protocol, "file") != 0 &&
            context->username[0] != '\0') {
            pos = append_escaped(buf, buf_size, pos, " USER=");
            pos = append_escaped(buf, buf_size, pos, context->username);
        }
    }
    pos = append_escaped(buf, buf_size, pos, ": ");
    pos = append_escaped(buf, buf_size, pos, secret);
    pos = append_escaped(buf, buf_size, pos, ": ");
}

static void print_request_context(const char *command, const cv_entry *entry,
                                  const char *username)
{
    const char *user;

    if (entry == NULL) {
        return;
    }
    user = username != NULL ? username : entry->username;
    if (strcmp(entry->protocol, "file") == 0) {
        user = "";
    }
    fput_escaped(stderr, prog);
    fputs(": ", stderr);
    fput_escaped(stderr, command);
    fputs(": PROTOCOL=", stderr);
    fput_escaped(stderr, entry->protocol);
    fputs(" URL=", stderr);
    fput_escaped(stderr, entry->protocol);
    fputs("://", stderr);
    fput_escaped(stderr, entry->host);
    if (entry->path[0] != '\0') {
        if (entry->path[0] != '/') {
            fputc('/', stderr);
        }
        fput_escaped(stderr, entry->path);
    }
    if (user[0] != '\0') {
        fputs(" USER=", stderr);
        fput_escaped(stderr, user);
    }
    fputc('\n', stderr);
}

static int get_passphrase(const char *request, const char *pass_file,
                          int confirm, const cv_entry *context, char *out,
                          size_t out_size, char *err, size_t err_size)
{
    char prompt[4096];
    char confirm_prompt[4096];

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    if (pass_file != NULL) {
        return passphrase_from_file(pass_file, out, out_size, err, err_size);
    }
    if (cv_env_passphrase_explicit() != 0) {
        int rc = cv_env_take_passphrase(out, out_size, err, err_size);
        if (rc != 1) {
            return rc;
        }
    }
    build_prompt(prompt, sizeof(prompt), request, "Vault Passphrase", context);
    if (confirm) {
        build_prompt(confirm_prompt, sizeof(confirm_prompt), request,
                     "Confirm Vault Passphrase", context);
    }
    return cv_prompt_secret_allow_empty_confirm(
        prompt, confirm ? confirm_prompt : NULL, out, out_size, err,
        err_size);
}

static int get_passphrase_arena(cv_secret_arena *arena, const char *request,
                                const char *pass_file, int confirm,
                                const cv_entry *context, char **out, char *err,
                                size_t err_size)
{
    void *mem = NULL;

    *out = NULL;
    if (cv_secret_arena_alloc(arena, CV_PASSPHRASE_MAX, &mem, err,
                              err_size) != 0) {
        return -1;
    }
    if (get_passphrase(request, pass_file, confirm, context, (char *)mem,
                       CV_PASSPHRASE_MAX, err, err_size) != 0) {
        cv_secret_arena_free(arena, mem);
        return -1;
    }
    *out = (char *)mem;
    return 0;
}

static int execute_agent_command(cv_agent_op op, const char *vault_path,
                                 const cv_entry *entry,
                                 cv_agent_client_result *result)
{
    cv_agent_request agent_req;

    if (cv_agent_request_copy(&agent_req, op, vault_path, entry) != 0) {
        return -1;
    }
    cv_agent_client_init(result);
    (void)cv_agent_execute_request(&agent_req, result);
    cv_agent_request_clear(&agent_req);
    return 0;
}

static int stop_agent_checked(char *err, size_t err_size);

static int open_vault_read_status(const char *vault_path, const char *pass,
                                  cv_vault **vault_out, int *wrong_pass_out,
                                  char *err, size_t err_size)
{
    cv_vault *vault = NULL;

    *vault_out = NULL;
    if (wrong_pass_out != NULL) {
        *wrong_pass_out = 0;
    }
    vault = calloc(1, sizeof(*vault));
    if (vault == NULL) {
        snprintf(err, err_size, "out of memory");
        return -1;
    }
    if (cv_vault_load_status(vault_path, pass, strlen(pass), vault,
                             wrong_pass_out, err, err_size) != 0) {
        cv_vault_clear(vault);
        free(vault);
        return -1;
    }
    *vault_out = vault;
    return 0;
}

static int open_vault_write_locked_status(const char *vault_path,
                                          const char *pass, int *lock_fd_out,
                                          cv_vault **vault_out,
                                          int *wrong_pass_out, char *err,
                                          size_t err_size)
{
    cv_vault *vault;

    *lock_fd_out = -1;
    *vault_out = NULL;
    if (wrong_pass_out != NULL) {
        *wrong_pass_out = 0;
    }
    if (cv_vault_prepare(vault_path, err, err_size) != 0) {
        return -1;
    }
    if (cv_vault_lock(vault_path, lock_fd_out, err, err_size) != 0) {
        return -1;
    }
    vault = calloc(1, sizeof(*vault));
    if (vault == NULL) {
        snprintf(err, err_size, "out of memory");
        cv_vault_unlock(*lock_fd_out);
        *lock_fd_out = -1;
        return -1;
    }
    if (cv_vault_load_status(vault_path, pass, strlen(pass), vault,
                             wrong_pass_out, err, err_size) != 0) {
        cv_vault_clear(vault);
        free(vault);
        cv_vault_unlock(*lock_fd_out);
        *lock_fd_out = -1;
        return -1;
    }
    *vault_out = vault;
    return 0;
}

static int open_vault_write_locked(const char *vault_path, const char *pass,
                                   int *lock_fd_out, cv_vault **vault_out,
                                   char *err, size_t err_size)
{
    return open_vault_write_locked_status(vault_path, pass, lock_fd_out,
                                          vault_out, NULL, err, err_size);
}

static int open_vault_read_retry(const char *vault_path, const char *request,
                                 const char *pass_file, int prompted,
                                 const cv_entry *context, char *pass,
                                 cv_vault **vault_out, char *err,
                                 size_t err_size)
{
    for (;;) {
        int wrong_pass = 0;

        if (pass[0] == '\0') {
            return 1;
        }
        if (open_vault_read_status(vault_path, pass, vault_out, &wrong_pass,
                                   err, err_size) == 0) {
            return 0;
        }
        if (!wrong_pass || !prompted) {
            return -1;
        }
        err_line(err);
        cv_cleanse(pass, CV_PASSPHRASE_MAX);
        if (get_passphrase(request, pass_file, 0, context, pass,
                           CV_PASSPHRASE_MAX, err, err_size) != 0) {
            return -1;
        }
    }
}

static int open_vault_write_locked_retry(const char *vault_path,
                                         const char *request,
                                         const char *pass_file, int prompted,
                                         const cv_entry *context, char *pass,
                                         int *lock_fd_out,
                                         cv_vault **vault_out, char *err,
                                         size_t err_size)
{
    for (;;) {
        int wrong_pass = 0;

        if (pass[0] == '\0') {
            return 1;
        }
        if (open_vault_write_locked_status(vault_path, pass, lock_fd_out,
                                           vault_out, &wrong_pass, err,
                                           err_size) == 0) {
            return 0;
        }
        if (!wrong_pass || !prompted) {
            return -1;
        }
        err_line(err);
        cv_cleanse(pass, CV_PASSPHRASE_MAX);
        if (get_passphrase(request, pass_file, 0, context, pass,
                           CV_PASSPHRASE_MAX, err, err_size) != 0) {
            return -1;
        }
    }
}

static int stop_agent_checked(char *err, size_t err_size)
{
    char lock_err[CV_ERR_MAX];
    int rc;

    lock_err[0] = '\0';
    rc = cv_agent_lock(lock_err, sizeof(lock_err));
    if (rc < 0) {
        snprintf(err, err_size, "cannot stop running agent: %s",
                 lock_err[0] != '\0' ? lock_err : "agent lock failed");
        return -1;
    }
    return 0;
}

static int write_capability_state(void)
{
    static const char line[] = "capability[]=state\n";

    return cv_write_stdout_direct(line, sizeof(line) - 1);
}

static int write_state_line(const char *token)
{
    static const char prefix[] = "state[]=";
    static const char suffix[] = "\n";

    if (cv_write_stdout_direct(prefix, sizeof(prefix) - 1) != 0 ||
        cv_write_stdout_direct(token, strlen(token)) != 0 ||
        cv_write_stdout_direct(suffix, sizeof(suffix) - 1) != 0) {
        return -1;
    }
    return 0;
}

static int write_credential_output(const char *username, const char *password,
                                   int state_capable, const char *token)
{
    static const char u_prefix[] = "username=";
    static const char p_prefix[] = "\npassword=";
    static const char suffix[] = "\n";

    if (!cv_field_clean(username) || !cv_field_clean(password)) {
        return -1;
    }
    if (state_capable && write_capability_state() != 0) {
        return -1;
    }
    if (cv_write_stdout_direct(u_prefix, sizeof(u_prefix) - 1) != 0 ||
        cv_write_stdout_direct(username, strlen(username)) != 0 ||
        cv_write_stdout_direct(p_prefix, sizeof(p_prefix) - 1) != 0 ||
        cv_write_stdout_direct(password, strlen(password)) != 0 ||
        cv_write_stdout_direct(suffix, sizeof(suffix) - 1) != 0) {
        return -1;
    }
    if (state_capable &&
        (token == NULL || write_state_line(token) != 0)) {
        return -1;
    }
    return 0;
}

static int write_no_match_state(const char *token)
{
    if (write_capability_state() != 0 || token == NULL ||
        write_state_line(token) != 0) {
        return -1;
    }
    return 0;
}

static int get_new_password(cv_secret_arena *arena, const char *request,
                            int password_stdin, const cv_entry *context,
                            char *out, size_t out_size, char *err,
                            size_t err_size)
{
    char prompt[4096];
    char confirm_prompt[4096];
    char *confirm = NULL;
    int rc = -1;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    if (password_stdin) {
        if (read_first_line_fd(STDIN_FILENO, out, out_size, err, err_size) !=
            0) {
            if (err[0] == '\0') {
                snprintf(err, err_size, "password is empty");
            }
            return -1;
        }
        return 0;
    }
    build_prompt(prompt, sizeof(prompt), request, "Credential Password",
                 context);
    build_prompt(confirm_prompt, sizeof(confirm_prompt), request,
                 "Confirm Credential Password", context);
    if (cv_secret_arena_alloc(arena, out_size, (void **)&confirm, err,
                              err_size) != 0) {
        return -1;
    }
    for (;;) {
        cv_cleanse(out, out_size);
        if (cv_prompt_secret(prompt, NULL, out, out_size, err, err_size) !=
            0) {
            goto done;
        }
        if (out[0] == '\0') {
            snprintf(err, err_size, "credential password is empty");
            goto done;
        }
        cv_cleanse(confirm, out_size);
        if (cv_prompt_secret(confirm_prompt, NULL, confirm, out_size, err,
                             err_size) != 0) {
            goto done;
        }
        if (confirm[0] == '\0') {
            snprintf(err, err_size,
                     "credential password confirmation is empty");
            goto done;
        }
        if (strcmp(out, confirm) == 0) {
            rc = 0;
            break;
        }
        err_line("passwords do not match");
    }

done:
    if (confirm != NULL) {
        cv_secret_arena_free(arena, confirm);
    }
    return rc;
}

static int parse_common_url(const char *url, const char *username,
                            cv_entry *entry, char *err, size_t err_size)
{
    memset(entry, 0, sizeof(*entry));
    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    if (cv_parse_url(url, entry, err, err_size) != 0) {
        if (err_size > 0 && err[0] == '\0') {
            snprintf(err, err_size, "invalid URL");
        }
        goto fail;
    }
    if (username == NULL || username[0] == '\0' ||
        !cv_field_clean(username) ||
        strlen(username) >= sizeof(entry->username)) {
        snprintf(err, err_size, "invalid username");
        goto fail;
    }
    memcpy(entry->username, username, strlen(username) + 1);
    return 0;

fail:
    cv_entry_clean(entry);
    return -1;
}

static int cmd_init(const char *vault_path, const char *pass_file, int argc,
                    char **argv)
{
    unsigned int log_n = 18;
    int i;
    cv_secret_arena arena;
    char *pass = NULL;
    char err[CV_ERR_MAX] = {0};
    cv_vault *vault = NULL;
    int lock_fd = -1;
    int prompted;
    int rc = 1;
    int exists;

    for (i = 0; i < argc; i++) {
        const char *value = NULL;
        char *end = NULL;
        unsigned long parsed;

        if (strcmp(argv[i], "--scrypt-log-n") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: --scrypt-log-n needs a value\n", prog);
                return 2;
            }
            value = argv[++i];
        } else if (strncmp(argv[i], "--scrypt-log-n=", 15) == 0) {
            value = argv[i] + 15;
        } else {
            fprintf(stderr, "%s: invalid init argument\n", prog);
            return 2;
        }
        errno = 0;
        parsed = strtoul(value, &end, 10);
        if (errno != 0 || end == value || *end != '\0' || parsed < 1 ||
            parsed > 63 || value[0] == '+' || value[0] == '-') {
            fprintf(stderr, "%s: invalid scrypt logN\n", prog);
            return 2;
        }
        log_n = (unsigned int)parsed;
    }

    cv_secret_arena_init(&arena);
    prompted = !pass_source_explicit(pass_file);
    for (;;) {
        if (get_passphrase_arena(&arena, "init", pass_file, 1, NULL, &pass,
                                 err, sizeof(err)) == 0) {
            break;
        }
        if (!prompted || strcmp(err, "passphrases do not match") != 0) {
            err_line(err);
            goto done;
        }
        err_line(err);
    }
    if (pass[0] == '\0') {
        rc = 0;
        goto done;
    }
    if (cv_vault_prepare(vault_path, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_vault_lock(vault_path, &lock_fd, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    exists = cv_path_exists(vault_path);
    if (exists == 1) {
        fprintf(stderr, "%s: vault %s already exists\n", prog, vault_path);
        goto done;
    }
    if (exists < 0) {
        fprintf(stderr, "%s: cannot inspect %s: %s\n", prog, vault_path,
                strerror(errno));
        goto done;
    }
    vault = calloc(1, sizeof(*vault));
    if (vault == NULL) {
        fprintf(stderr, "%s: out of memory\n", prog);
        goto done;
    }
    if (stop_agent_checked(err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    vault->format_version = 5;
    vault->scrypt_log_n = log_n;
    vault->scrypt_r = 8;
    vault->scrypt_p = 1;
    if (cv_vault_save(vault_path, pass, strlen(pass), vault, err,
                      sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    rc = 0;

done:
    if (lock_fd >= 0) {
        cv_vault_unlock(lock_fd);
    }
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    cv_secret_arena_release(&arena);
    return rc;
}

static int cmd_set(const char *vault_path, const char *pass_file, int argc,
                   char **argv)
{
    const char *url = NULL;
    const char *username = NULL;
    int password_stdin = 0;
    cv_secret_arena arena;
    cv_entry *entry = NULL;
    char *pass = NULL;
    char err[CV_ERR_MAX] = {0};
    cv_vault *vault = NULL;
    int lock_fd = -1;
    int prompted;
    int rc = 1;

    cv_secret_arena_init(&arena);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) {
            url = argv[++i];
        } else if (strcmp(argv[i], "--username") == 0 && i + 1 < argc) {
            username = argv[++i];
        } else if (strcmp(argv[i], "--password-stdin") == 0) {
            password_stdin = 1;
        } else {
            fprintf(stderr, "%s: invalid set argument\n", prog);
            cv_secret_arena_release(&arena);
            return 2;
        }
    }
    if (url == NULL || username == NULL) {
        fprintf(stderr, "%s: set needs --url and --username\n", prog);
        cv_secret_arena_release(&arena);
        return 2;
    }
    if (alloc_entry(&arena, &entry, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (parse_common_url(url, username, entry, err, sizeof(err)) != 0) {
        err_line(err);
        cv_secret_arena_release(&arena);
        return 2;
    }
    if (get_new_password(&arena, "set", password_stdin, entry,
                         entry->password, sizeof(entry->password), err,
                         sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (!cv_field_clean(entry->password) ||
        strlen(entry->password) >= sizeof(entry->password)) {
        fprintf(stderr, "%s: invalid password\n", prog);
        goto done;
    }
    prompted = !pass_source_explicit(pass_file);
    if (get_passphrase_arena(&arena, "set", pass_file, 0, entry, &pass, err,
                             sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    {
        int open_rc = open_vault_write_locked_retry(
            vault_path, "set", pass_file, prompted, entry, pass, &lock_fd,
            &vault, err, sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
    }
    if (cv_vault_put(vault, entry) != 0) {
        fprintf(stderr, "%s: vault has too many entries\n", prog);
        goto done;
    }
    if (stop_agent_checked(err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_vault_save(vault_path, pass, strlen(pass), vault, err,
                      sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    rc = 0;

done:
    if (lock_fd >= 0) {
        cv_vault_unlock(lock_fd);
    }
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    cv_secret_arena_release(&arena);
    return rc;
}

static int cmd_list(const char *vault_path, const char *pass_file)
{
    cv_secret_arena arena;
    char *pass = NULL;
    char err[CV_ERR_MAX] = {0};
    cv_vault *vault = NULL;
    cv_entry **order = NULL;
    int prompted;
    int rc = 1;

    cv_secret_arena_init(&arena);
    prompted = !pass_source_explicit(pass_file);
    if (get_passphrase_arena(&arena, "list", pass_file, 0, NULL, &pass, err,
                             sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    {
        int open_rc = open_vault_read_retry(vault_path, "list", pass_file,
                                            prompted, NULL, pass, &vault, err,
                                            sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
    }
    if (vault->count > 0) {
        order = calloc(vault->count, sizeof(*order));
        if (order == NULL) {
            fprintf(stderr, "%s: out of memory\n", prog);
            goto done;
        }
        for (size_t i = 0; i < vault->count; i++) {
            order[i] = &vault->entries[i];
        }
        qsort(order, vault->count, sizeof(*order), cv_entry_ptr_compare);
    }
    for (size_t i = 0; i < vault->count; i++) {
        const cv_entry *e = order[i];
        fput_escaped(stdout, e->protocol);
        fputs("://", stdout);
        fput_escaped(stdout, e->host);
        if (e->path[0] != '\0') {
            if (e->path[0] != '/') {
                fputc('/', stdout);
            }
            fput_escaped(stdout, e->path);
        }
        fputs("\tusername=", stdout);
        fput_escaped(stdout, e->username);
        fputc('\n', stdout);
    }
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "%s: cannot write list output\n", prog);
        goto done;
    }
    rc = 0;

done:
    free(order);
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    cv_secret_arena_release(&arena);
    return rc;
}

static int cmd_remove(const char *vault_path, const char *pass_file, int argc,
                      char **argv)
{
    const char *url = NULL;
    const char *username = NULL;
    cv_secret_arena arena;
    cv_entry *entry = NULL;
    char *pass = NULL;
    char err[CV_ERR_MAX] = {0};
    cv_vault *vault = NULL;
    int lock_fd = -1;
    int prompted;
    int rc = 1;
    long index;

    cv_secret_arena_init(&arena);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) {
            url = argv[++i];
        } else if (strcmp(argv[i], "--username") == 0 && i + 1 < argc) {
            username = argv[++i];
        } else {
            fprintf(stderr, "%s: invalid remove argument\n", prog);
            cv_secret_arena_release(&arena);
            return 2;
        }
    }
    if (url == NULL || username == NULL) {
        fprintf(stderr, "%s: remove needs --url and --username\n", prog);
        cv_secret_arena_release(&arena);
        return 2;
    }
    if (alloc_entry(&arena, &entry, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (parse_common_url(url, username, entry, err, sizeof(err)) != 0) {
        err_line(err);
        cv_secret_arena_release(&arena);
        return 2;
    }
    prompted = !pass_source_explicit(pass_file);
    if (get_passphrase_arena(&arena, "remove", pass_file, 0, entry, &pass,
                             err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    {
        int open_rc = open_vault_write_locked_retry(
            vault_path, "remove", pass_file, prompted, entry, pass, &lock_fd,
            &vault, err, sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
    }
    index = cv_vault_find(vault, entry);
    if (index < 0) {
        fprintf(stderr, "%s: no matching credential\n", prog);
        goto done;
    }
    cv_vault_remove_at(vault, (size_t)index);
    if (stop_agent_checked(err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_vault_save(vault_path, pass, strlen(pass), vault, err,
                      sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    rc = 0;

done:
    if (lock_fd >= 0) {
        cv_vault_unlock(lock_fd);
    }
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    cv_secret_arena_release(&arena);
    return rc;
}

static int handle_agent_get_result(cv_agent_client_result *result,
                                   const cv_entry *request,
                                   const cv_helper_state_input *helper,
                                   cv_secret_arena *arena)
{
    char err[CV_ERR_MAX] = {0};

    if (result->status == CV_AGENT_CLIENT_CRED) {
        char *token = NULL;
        int state_capable = helper->state_capable;
        int ok;

        if (result->credential != NULL && state_capable &&
            cv_helper_state_format(arena, request,
                                   result->credential->username, 1,
                                   result->credential->password, &token, err,
                                   sizeof(err)) != 0) {
            fprintf(stderr, "%s: %s\n", prog,
                    err[0] != '\0' ? err : "cannot create helper state");
            cv_agent_client_clear(result);
            return -1;
        }
        ok = result->credential != NULL &&
             write_credential_output(result->credential->username,
                                     result->credential->password,
                                     state_capable, token) == 0;
        if (!ok) {
            fprintf(stderr, "%s: cannot write credential output\n", prog);
        }
        cv_agent_client_clear(result);
        return ok ? 1 : -1;
    }
    if (result->status == CV_AGENT_CLIENT_NONE ||
        result->status == CV_AGENT_CLIENT_OK) {
        int ok = 1;

        if (helper->state_capable) {
            char *token = NULL;

            if (cv_helper_state_format(arena, request, request->username, 0,
                                       NULL, &token, err, sizeof(err)) != 0) {
                fprintf(stderr, "%s: %s\n", prog,
                        err[0] != '\0' ? err
                                        : "cannot create helper state");
                ok = 0;
            } else if (write_no_match_state(token) != 0) {
                fprintf(stderr, "%s: cannot write credential output\n",
                        prog);
                ok = 0;
            }
        }
        cv_agent_client_clear(result);
        return ok ? 1 : -1;
    }
    cv_agent_client_clear(result);
    return 0;
}

static int cmd_helper(const char *vault_path, const char *pass_file,
                      const char *operation)
{
    cv_secret_arena arena;
    cv_git_input *input = NULL;
    cv_entry *request = NULL;
    char *pass = NULL;
    char err[CV_ERR_MAX] = {0};
    cv_vault *vault = NULL;
    int lock_fd = -1;
    int rc = 1;
    int is_store = strcmp(operation, "store") == 0;
    int is_erase = strcmp(operation, "erase") == 0;
    int is_get = strcmp(operation, "get") == 0;
    int explicit_source = pass_source_explicit(pass_file);
    int prompted = !explicit_source;

    cv_secret_arena_init(&arena);
    if (cv_git_read_fd_arena_input(STDIN_FILENO, &arena, &input, err,
                                   sizeof(err)) != 0) {
        fprintf(stderr, "%s: malformed git credential input\n", prog);
        rc = 1;
        goto done;
    }
    request = &input->entry;
    if (is_store && (request->username[0] == '\0' ||
                     request->password[0] == '\0')) {
        fprintf(stderr, "%s: store needs username and password\n", prog);
        rc = 1;
        goto done;
    }
    /* Validate and consume an explicit environment passphrase before any
     * helper state fast path so CR/LF is rejected without falling through.
     * With --passphrase-file the file is the selected explicit source. */
    if (pass_file == NULL && cv_env_passphrase_explicit() != 0) {
        void *env_mem = NULL;
        int env_rc;

        if (cv_secret_arena_alloc(&arena, CV_PASSPHRASE_MAX, &env_mem, err,
                                  sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        env_rc = cv_env_take_passphrase((char *)env_mem, CV_PASSPHRASE_MAX,
                                        err, sizeof(err));
        if (env_rc < 0) {
            err_line(err);
            cv_secret_arena_free(&arena, env_mem);
            goto done;
        }
        if (env_rc == 0 && pass_file == NULL) {
            pass = (char *)env_mem;
        } else {
            cv_secret_arena_free(&arena, env_mem);
        }
    }
    if (is_store) {
        int noop = cv_helper_state_store_noop(&arena, &input->helper, request,
                                              err, sizeof(err));

        if (noop < 0) {
            fprintf(stderr, "%s: %s\n", prog,
                    err[0] != '\0' ? err : "cannot inspect helper state");
            goto done;
        }
        if (noop > 0) {
            rc = 0;
            goto done;
        }
    }
    if (is_erase) {
        int noop = cv_helper_state_erase_noop(&arena, &input->helper, request,
                                              err, sizeof(err));

        if (noop < 0) {
            fprintf(stderr, "%s: %s\n", prog,
                    err[0] != '\0' ? err : "cannot inspect helper state");
            goto done;
        }
        if (noop > 0) {
            rc = 0;
            goto done;
        }
    }
    if (is_get && !explicit_source) {
        cv_agent_client_result agent_res;
        int handled;

        if (execute_agent_command(CV_AGENT_OP_GET, vault_path, request,
                                  &agent_res) != 0) {
            fprintf(stderr, "%s: invalid agent request\n", prog);
            goto done;
        }
        if (agent_res.status == CV_AGENT_CLIENT_FALLBACK &&
            agent_res.fallback_reason[0] != '\0' &&
            strcmp(agent_res.fallback_reason, "no running agent") != 0) {
            char reason[160];
            snprintf(reason, sizeof(reason), "agent fallback: %s",
                     agent_res.fallback_reason);
            err_line(reason);
        }
        if (agent_res.status == CV_AGENT_CLIENT_CRED ||
            agent_res.status == CV_AGENT_CLIENT_NONE ||
            agent_res.status == CV_AGENT_CLIENT_OK) {
            const char *granted_user = NULL;

            if (agent_res.status == CV_AGENT_CLIENT_CRED &&
                agent_res.credential != NULL) {
                granted_user = agent_res.credential->username;
            }
            print_request_context(operation, request, granted_user);
        }
        handled = handle_agent_get_result(&agent_res, request, &input->helper,
                                          &arena);
        if (handled > 0) {
            rc = 0;
            goto done;
        }
        if (handled < 0) {
            goto done;
        }
    }
    if (is_store || is_erase) {
        print_request_context(operation, request, NULL);
    }
    if (pass == NULL &&
        get_passphrase_arena(&arena, operation, pass_file, 0, request, &pass,
                             err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (is_get) {
        long index;
        int selected;
        int open_rc;

        open_rc = open_vault_read_retry(vault_path, operation, pass_file,
                                        prompted, request, pass, &vault, err,
                                        sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
        selected = cv_vault_select_match(vault, request, &index);
        if (selected < 0) {
            fprintf(stderr,
                    "%s: multiple credentials match; specify username\n",
                    prog);
            goto done;
        }
        if (selected == 1) {
            if (input->helper.state_capable) {
                char *token = NULL;

                if (cv_helper_state_format(&arena, request,
                                           request->username, 0, NULL, &token,
                                           err, sizeof(err)) != 0) {
                    fprintf(stderr, "%s: %s\n", prog,
                            err[0] != '\0' ? err
                                            : "cannot create helper state");
                    goto done;
                }
                if (write_no_match_state(token) != 0) {
                    fprintf(stderr,
                            "%s: cannot write credential output\n", prog);
                    goto done;
                }
            }
            rc = 0;
            goto done;
        }
        {
            const cv_entry *selected_entry = &vault->entries[index];
            char *token = NULL;

            if (input->helper.state_capable &&
                cv_helper_state_format(&arena, request,
                                       selected_entry->username, 1,
                                       selected_entry->password, &token, err,
                                       sizeof(err)) != 0) {
                fprintf(stderr, "%s: %s\n", prog,
                        err[0] != '\0' ? err
                                        : "cannot create helper state");
                goto done;
            }
            if (write_credential_output(selected_entry->username,
                                        selected_entry->password,
                                        input->helper.state_capable,
                                        token) != 0) {
                fprintf(stderr, "%s: cannot write credential output\n",
                        prog);
                goto done;
            }
        }
        rc = 0;
    } else if (is_store) {
        long index;
        int need_write = 0;
        int open_rc;

        open_rc = open_vault_read_retry(vault_path, operation, pass_file,
                                        prompted, request, pass, &vault, err,
                                        sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
        index = cv_vault_find(vault, request);
        if (index < 0 ||
            strcmp(vault->entries[index].password, request->password) != 0) {
            need_write = 1;
        }
        cv_vault_clear(vault);
        free(vault);
        vault = NULL;
        if (!need_write) {
            rc = 0;
            goto done;
        }
        open_rc = open_vault_write_locked_retry(
            vault_path, operation, pass_file, prompted, request, pass,
            &lock_fd, &vault, err, sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
        index = cv_vault_find(vault, request);
        if (index >= 0 &&
            strcmp(vault->entries[index].password, request->password) == 0) {
            rc = 0;
            goto done;
        }
        if (cv_vault_put(vault, request) != 0) {
            fprintf(stderr, "%s: vault has too many entries\n", prog);
            goto done;
        }
        if (stop_agent_checked(err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        if (cv_vault_save(vault_path, pass, strlen(pass), vault, err,
                          sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        rc = 0;
    } else if (is_erase) {
        long index;
        int selected;
        int need_write = 0;
        int open_rc;

        open_rc = open_vault_read_retry(vault_path, operation, pass_file,
                                        prompted, request, pass, &vault, err,
                                        sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
        selected = cv_helper_state_erase_lookup(
            &arena, &input->helper, request, vault, &index, err,
            sizeof(err));
        if (selected < 0) {
            err_line(err);
            goto done;
        }
        if (selected == 1) {
            need_write = 1;
        } else {
            selected = cv_vault_select_match(vault, request, &index);
            if (selected < 0) {
                fprintf(stderr,
                        "%s: multiple credentials match; specify username\n",
                        prog);
                goto done;
            }
            if (selected == 0) {
                need_write = 1;
            }
        }
        cv_vault_clear(vault);
        free(vault);
        vault = NULL;
        if (!need_write) {
            rc = 0;
            goto done;
        }
        open_rc = open_vault_write_locked_retry(
            vault_path, operation, pass_file, prompted, request, pass,
            &lock_fd, &vault, err, sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
        selected = cv_helper_state_erase_lookup(
            &arena, &input->helper, request, vault, &index, err,
            sizeof(err));
        if (selected < 0) {
            err_line(err);
            goto done;
        }
        if (selected == 0) {
            selected = cv_vault_select_match(vault, request, &index);
            if (selected < 0) {
                fprintf(stderr,
                        "%s: multiple credentials match; specify username\n",
                        prog);
                goto done;
            }
            if (selected == 1) {
                rc = 0;
                goto done;
            }
        }
        cv_vault_remove_at(vault, (size_t)index);
        if (stop_agent_checked(err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        if (cv_vault_save(vault_path, pass, strlen(pass), vault, err,
                          sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        rc = 0;
    } else {
        fprintf(stderr, "%s: unknown helper operation %s\n", prog,
                operation);
        rc = 2;
    }

done:
    if (lock_fd >= 0) {
        cv_vault_unlock(lock_fd);
    }
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    cv_secret_arena_release(&arena);
    return rc;
}

static unsigned long default_unlock_timeout(int allow_all)
{
    if (!allow_all) {
        return CV_TIMEOUT_DEFAULT_SHELL;
    }
    return CV_TIMEOUT_DEFAULT_GLOBAL;
}

static int cmd_unlock(const char *vault_path, const char *pass_file, int argc,
                      char **argv)
{
    unsigned long timeout = 0;
    int timeout_set = 0;
    int allow_all = 0;
    cv_secret_arena arena;
    unsigned char *key = NULL;
    unsigned char *salt = NULL;
    char *pass = NULL;
    cv_process_identity anchor = {0, 0};
    char err[CV_ERR_MAX] = {0};
    cv_vault *vault = NULL;
    int lock_fd = -1;
    int prompted;
    int rc = 1;

    cv_secret_arena_init(&arena);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--allow-all") == 0) {
            allow_all = 1;
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long value;
            errno = 0;
            value = strtoul(argv[++i], &end, 10);
            if (errno != 0 || end == argv[i] || *end != '\0' || value == 0 ||
                value > CV_TIMEOUT_MAX) {
                fprintf(stderr, "%s: invalid timeout\n", prog);
                cv_secret_arena_release(&arena);
                return 2;
            }
            timeout = value;
            timeout_set = 1;
        } else {
            fprintf(stderr, "%s: invalid unlock argument\n", prog);
            cv_secret_arena_release(&arena);
            return 2;
        }
    }
    if (!timeout_set) {
        timeout = default_unlock_timeout(allow_all);
    }
    if (!allow_all &&
        cv_agent_capture_anchor(&anchor, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    prompted = !pass_source_explicit(pass_file);
    if (get_passphrase_arena(&arena, "unlock", pass_file, 0, NULL, &pass, err,
                             sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (pass[0] == '\0') {
        rc = 0;
        goto done;
    }
    for (;;) {
        int wrong_pass = 0;

        if (cv_vault_lock(vault_path, &lock_fd, err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        vault = calloc(1, sizeof(*vault));
        if (vault == NULL) {
            snprintf(err, sizeof(err), "out of memory");
            err_line(err);
            goto done;
        }
        if (cv_vault_load_status(vault_path, pass, strlen(pass), vault,
                                 &wrong_pass, err, sizeof(err)) == 0) {
            break;
        }
        cv_vault_unlock(lock_fd);
        lock_fd = -1;
        cv_vault_clear(vault);
        free(vault);
        vault = NULL;
        if (!wrong_pass || !prompted) {
            err_line(err);
            goto done;
        }
        err_line(err);
        cv_cleanse(pass, CV_PASSPHRASE_MAX);
        if (get_passphrase("unlock", pass_file, 0, NULL, pass,
                           CV_PASSPHRASE_MAX, err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        if (pass[0] == '\0') {
            rc = 0;
            goto done;
        }
    }
    /* The passphrase is no longer needed after loading the vault; wipe and
     * unmap it before any fork or agent startup. */
    cv_secret_arena_free(&arena, pass);
    pass = NULL;
    if (cv_secret_arena_alloc_locked(&arena, CV_VAULT_KEY_LEN,
                                     (void **)&key, err, sizeof(err)) != 0 ||
        cv_secret_arena_alloc(&arena, CV_VAULT_SALT_LEN, (void **)&salt,
                              err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (vault->key == NULL || vault->salt == NULL) {
        snprintf(err, sizeof(err), "vault %s is not a valid vault file",
                 vault_path);
        err_line(err);
        goto done;
    }
    memcpy(key, vault->key, CV_VAULT_KEY_LEN);
    memcpy(salt, vault->salt, CV_VAULT_SALT_LEN);
    cv_vault_clear(vault);
    free(vault);
    vault = NULL;
    cv_vault_unlock(lock_fd);
    lock_fd = -1;

    {
        int start_rc = cv_agent_start(vault_path, key, salt,
                                      allow_all ? NULL : &anchor,
                                      (unsigned)timeout, allow_all, err,
                                      sizeof(err));
        /* The agent has its own copy; wipe and free the parent key copies
         * immediately whether startup succeeded or failed. */
        cv_secret_arena_release(&arena);
        key = NULL;
        salt = NULL;
        if (start_rc != 0) {
            err_line(err);
            goto done;
        }
    }
    printf("vault unlocked (timeout %lus)\n", timeout);
    rc = 0;

done:
    if (lock_fd >= 0) {
        cv_vault_unlock(lock_fd);
    }
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    cv_secret_arena_release(&arena);
    return rc;
}

static int cmd_lock(void)
{
    char err[CV_ERR_MAX] = {0};
    int rc = cv_agent_lock(err, sizeof(err));

    if (rc == 1) {
        printf("vault locked\n");
        return 0;
    }
    if (rc == 0) {
        printf("no agent is running\n");
        return 0;
    }
    fprintf(stderr, "%s: %s\n", prog,
            err[0] != '\0' ? err : "cannot lock agent");
    return 1;
}

#define CV_ENV_FILE_MAX (16u * 1024u * 1024u)

static int parse_log_n_text(const char *text, unsigned int *out)
{
    char *end = NULL;
    unsigned long parsed;

    if (text == NULL || text[0] == '\0' || text[0] == '+' ||
        text[0] == '-') {
        return -1;
    }
    errno = 0;
    parsed = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed < 1 ||
        parsed > 63) {
        return -1;
    }
    *out = (unsigned int)parsed;
    return 0;
}

static int read_file_bytes(const char *path, cv_secret_arena *arena,
                           int secret, unsigned char **out, size_t *out_len,
                           char *err, size_t err_size)
{
    int fd = -1;
    long long file_size = 0;
    unsigned char *buf = NULL;
    size_t got = 0;
    int rc = -1;

    *out = NULL;
    *out_len = 0;
    fd = cv_open_read_safe(path);
    if (fd < 0) {
        snprintf(err, err_size, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    if (!cv_fd_is_regular(fd)) {
        snprintf(err, err_size, "%s is not a regular file", path);
        goto done;
    }
    if (cv_fd_size(fd, &file_size) != 0 || file_size < 0 ||
        (unsigned long long)file_size > CV_ENV_FILE_MAX) {
        snprintf(err, err_size, "%s has an invalid size", path);
        goto done;
    }
    if (secret) {
        if (cv_secret_arena_alloc(arena, (size_t)file_size + 1,
                                  (void **)&buf, err, err_size) != 0) {
            goto done;
        }
    } else {
        if (cv_secret_arena_alloc_ordinary(arena, (size_t)file_size + 1,
                                           (void **)&buf, err,
                                           err_size) != 0) {
            goto done;
        }
    }
    while (got < (size_t)file_size) {
        ssize_t n = read(fd, buf + got, (size_t)file_size - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            snprintf(err, err_size, "cannot read %s: %s", path,
                     strerror(errno));
            goto done;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    if (got != (size_t)file_size) {
        snprintf(err, err_size, "%s changed while reading", path);
        goto done;
    }
    buf[got] = '\0';
    *out = buf;
    *out_len = got;
    buf = NULL;
    rc = 0;

done:
    if (fd >= 0) close(fd);
    if (buf != NULL) cv_secret_arena_free(arena, buf);
    return rc;
}

static int write_file_atomic(const char *path, const unsigned char *data,
                             size_t len, unsigned int mode,
                             int preserve_existing, char *err,
                             size_t err_size)
{
    char *tmp_path = NULL;
    int fd = -1;
    size_t off = 0;
    unsigned int final_mode = mode;
    int rc = -1;
#ifndef _WIN32
    struct stat st;
    if (preserve_existing && stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
        final_mode = (unsigned int)(st.st_mode & 0777);
    } else if (path != NULL && preserve_existing) {
        final_mode = 0600;
    }
#else
    (void)preserve_existing;
#endif
    if (final_mode == 0) final_mode = 0600;
    fd = cv_open_temp(path, &tmp_path);
    if (fd < 0) {
        snprintf(err, err_size, "cannot create temporary file for %s: %s",
                 path, strerror(errno));
        return -1;
    }
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            snprintf(err, err_size, "cannot write %s: %s", path,
                     strerror(errno));
            goto done;
        }
        if (n == 0) {
            errno = EIO;
            snprintf(err, err_size, "cannot write %s: %s", path,
                     strerror(errno));
            goto done;
        }
        off += (size_t)n;
    }
    if (cv_fsync(fd) != 0) {
        snprintf(err, err_size, "cannot sync %s: %s", path, strerror(errno));
        goto done;
    }
#ifndef _WIN32
    if (fchmod(fd, (mode_t)final_mode) != 0) {
        snprintf(err, err_size, "cannot set mode on %s: %s", path,
                 strerror(errno));
        goto done;
    }
#endif
    if (close(fd) != 0) {
        fd = -1;
        snprintf(err, err_size, "cannot close %s: %s", path, strerror(errno));
        goto done;
    }
    fd = -1;
    if (cv_rename_replace(tmp_path, path) != 0) {
        snprintf(err, err_size, "cannot replace %s: %s", path,
                 strerror(errno));
        goto done;
    }
    if (cv_fsync_parent(path) != 0) {
        snprintf(err, err_size, "cannot sync directory for %s: %s", path,
                 strerror(errno));
        goto done;
    }
    rc = 0;

done:
    if (fd >= 0) close(fd);
    if (rc != 0 && tmp_path != NULL) {
        (void)cv_wipe_and_remove_file(tmp_path, len);
    }
    free(tmp_path);
    return rc;
}

static int prompt_vault_empty(const char *request, const cv_entry *context,
                              char *out, size_t out_size, char *err,
                              size_t err_size)
{
    char prompt[4096];

    build_prompt(prompt, sizeof(prompt), request, "Vault Passphrase", context);
    return cv_prompt_secret_allow_empty(prompt, out, out_size, err, err_size);
}

static int prompt_age_password(const char *request, const cv_entry *context,
                               int confirm, char *out, size_t out_size,
                               char *err, size_t err_size)
{
    char prompt[4096];
    char confirm_prompt[4096];

    build_prompt(prompt, sizeof(prompt), request, "Age Password", context);
    build_prompt(confirm_prompt, sizeof(confirm_prompt), request,
                 "Confirm Age Password", context);
    return cv_prompt_secret(prompt, confirm ? confirm_prompt : NULL, out,
                            out_size, err, err_size);
}

static int generate_age_password(cv_secret_arena *arena, char *out,
                                 size_t out_size, char *err, size_t err_size)
{
    static const char tab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    unsigned char *bytes = NULL;
    size_t pos = 0;

    if (out_size < 44) {
        snprintf(err, err_size, "age password buffer is too small");
        return -1;
    }
    if (cv_secret_arena_alloc(arena, 32, (void **)&bytes, err, err_size) != 0) {
        return -1;
    }
    if (cv_random_bytes(bytes, 32) != 0) {
        cv_cleanse(bytes, 32);
        cv_secret_arena_free(arena, bytes);
        snprintf(err, err_size, "cannot generate age password");
        return -1;
    }
    for (size_t i = 0; i < 30; i += 3) {
        out[pos++] = tab[bytes[i] >> 2];
        out[pos++] = tab[((bytes[i] & 0x03u) << 4) |
                          (bytes[i + 1] >> 4)];
        out[pos++] = tab[((bytes[i + 1] & 0x0fu) << 2) |
                          (bytes[i + 2] >> 6)];
        out[pos++] = tab[bytes[i + 2] & 0x3fu];
    }
    out[pos++] = tab[bytes[30] >> 2];
    out[pos++] = tab[((bytes[30] & 0x03u) << 4) | (bytes[31] >> 4)];
    out[pos++] = tab[(bytes[31] & 0x0fu) << 2];
    out[pos] = '\0';
    cv_cleanse(bytes, 32);
    cv_secret_arena_free(arena, bytes);
    return 0;
}

static int build_file_entry(const char *age_path, cv_entry *entry, char *err,
                            size_t err_size)
{
    memset(entry, 0, sizeof(*entry));
    memcpy(entry->protocol, "file", 5);
    if (cv_file_path_encode(age_path, entry->path, sizeof(entry->path), err,
                            err_size) != 0) {
        return -1;
    }
    if (!cv_file_path_key_valid(entry->path)) {
        snprintf(err, err_size, "invalid file path key");
        return -1;
    }
    return 0;
}

static int vault_file_is_uninitialized(const char *path)
{
    int fd = cv_open_read_safe(path);
    long long size = -1;
    int uninitialized = 0;

    if (fd < 0) {
        return 0;
    }
    if (cv_fd_size(fd, &size) == 0 && size == 0) {
        uninitialized = 1;
    }
    close(fd);
    return uninitialized;
}

static int resolve_age_password(const char *vault_path, const char *request,
                                const cv_entry *entry, int confirm_new,
                                int generate_new, cv_secret_arena *arena,
                                char **age_pass_out, char **vault_pass_out,
                                int *need_store_out, int *already_stored_out,
                                int *generated_out, char *err,
                                size_t err_size)
{
    char *age_pass = NULL;
    char *vault_pass = NULL;
    cv_agent_client_result agent_res;
    int need_store = 0;

    *age_pass_out = NULL;
    *vault_pass_out = NULL;
    *need_store_out = 0;
    if (already_stored_out != NULL) {
        *already_stored_out = 0;
    }
    if (generated_out != NULL) {
        *generated_out = 0;
    }
    if (cv_secret_arena_alloc(arena, CV_PASSPHRASE_MAX, (void **)&age_pass,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(arena, CV_PASSPHRASE_MAX, (void **)&vault_pass,
                              err, err_size) != 0) {
        return -1;
    }
    age_pass[0] = '\0';
    vault_pass[0] = '\0';
    cv_agent_client_init(&agent_res);
    if (execute_agent_command(CV_AGENT_OP_GET, vault_path, entry,
                              &agent_res) == 0) {
        if (agent_res.status == CV_AGENT_CLIENT_CRED ||
            agent_res.status == CV_AGENT_CLIENT_NONE ||
            agent_res.status == CV_AGENT_CLIENT_OK) {
            const char *granted_user = NULL;

            if (agent_res.status == CV_AGENT_CLIENT_CRED &&
                agent_res.credential != NULL) {
                granted_user = agent_res.credential->username;
            }
            print_request_context(request, entry, granted_user);
        }
        if (agent_res.status == CV_AGENT_CLIENT_CRED &&
            agent_res.credential != NULL &&
            agent_res.credential->password[0] != '\0') {
            size_t len = strlen(agent_res.credential->password);
            if (len < CV_PASSPHRASE_MAX && cv_field_clean(
                    agent_res.credential->password)) {
                memcpy(age_pass, agent_res.credential->password, len + 1);
                cv_agent_client_clear(&agent_res);
                *age_pass_out = age_pass;
                *vault_pass_out = vault_pass;
                if (already_stored_out != NULL) {
                    *already_stored_out = 1;
                }
                return 0;
            }
        }
        cv_agent_client_clear(&agent_res);
    }
    {
        int exists = cv_path_exists(vault_path);
        if (exists < 0) {
            snprintf(err, err_size, "cannot inspect %s: %s", vault_path,
                     strerror(errno));
            return -1;
        }
        if (exists == 1 && !vault_file_is_uninitialized(vault_path)) {
            for (;;) {
                cv_vault *vault = NULL;
                long index;
                int wrong_pass = 0;

                if (prompt_vault_empty(request, entry, vault_pass,
                                       CV_PASSPHRASE_MAX, err,
                                       err_size) != 0) {
                    return -1;
                }
                if (vault_pass[0] == '\0') {
                    if (generate_new) {
                        snprintf(err, err_size,
                                 "enc needs a vault passphrase to store the "
                                 "generated age password");
                        return -1;
                    }
                    break;
                }
                if (open_vault_read_status(vault_path, vault_pass, &vault,
                                           &wrong_pass, err,
                                           err_size) != 0) {
                    if (wrong_pass) {
                        err_line(err);
                        cv_cleanse(vault_pass, CV_PASSPHRASE_MAX);
                        err[0] = '\0';
                        continue;
                    }
                    cv_cleanse(vault_pass, CV_PASSPHRASE_MAX);
                    return -1;
                }
                index = cv_vault_find(vault, entry);
                if (index >= 0) {
                    const char *pw = vault->entries[index].password;
                    if (strlen(pw) >= CV_PASSPHRASE_MAX ||
                        !cv_field_clean(pw) || pw[0] == '\0') {
                        cv_vault_clear(vault);
                        free(vault);
                        snprintf(err, err_size,
                                 "invalid stored file password");
                        return -1;
                    }
                    memcpy(age_pass, pw, strlen(pw) + 1);
                    cv_vault_clear(vault);
                    free(vault);
                    *age_pass_out = age_pass;
                    *vault_pass_out = vault_pass;
                    *need_store_out = 0;
                    if (already_stored_out != NULL) {
                        *already_stored_out = 1;
                    }
                    return 0;
                }
                cv_vault_clear(vault);
                free(vault);
                need_store = 1;
                break;
            }
        } else if (generate_new) {
            snprintf(err, err_size,
                     "cannot generate an age password without an initialized "
                     "vault; run valletty init");
            return -1;
        }
    }
    if (generate_new) {
        if (generate_age_password(arena, age_pass, CV_PASSPHRASE_MAX, err,
                                  err_size) != 0) {
            cv_cleanse(vault_pass, CV_PASSPHRASE_MAX);
            return -1;
        }
        *age_pass_out = age_pass;
        *vault_pass_out = vault_pass;
        *need_store_out = 1;
        if (generated_out != NULL) {
            *generated_out = 1;
        }
        return 0;
    }
    if (prompt_age_password(request, entry, confirm_new, age_pass,
                            CV_PASSPHRASE_MAX, err, err_size) != 0) {
        cv_cleanse(vault_pass, CV_PASSPHRASE_MAX);
        return -1;
    }
    *age_pass_out = age_pass;
    *vault_pass_out = vault_pass;
    *need_store_out = (need_store && vault_pass[0] != '\0') ? 1 : 0;
    return 0;
}

static int store_file_password(const char *vault_path,
                               const char *vault_pass, const cv_entry *entry,
                               const char *age_pass, char *err,
                               size_t err_size)
{
    cv_secret_arena work;
    cv_entry *stored = NULL;
    cv_vault *vault = NULL;
    int lock_fd = -1;
    int rc = -1;

    if (vault_pass == NULL || vault_pass[0] == '\0') return 0;
    cv_secret_arena_init(&work);
    if (cv_secret_arena_alloc(&work, sizeof(*stored), (void **)&stored, err,
                              err_size) != 0) {
        goto done;
    }
    memcpy(stored, entry, sizeof(*stored));
    if (strlen(age_pass) >= sizeof(stored->password)) {
        snprintf(err, err_size, "age password is too long");
        goto done;
    }
    memcpy(stored->password, age_pass, strlen(age_pass) + 1);
    if (open_vault_write_locked(vault_path, vault_pass, &lock_fd, &vault, err,
                                err_size) != 0) {
        goto done;
    }
    if (cv_vault_put(vault, stored) != 0) {
        snprintf(err, err_size, "vault has too many entries");
        goto done;
    }
    if (stop_agent_checked(err, err_size) != 0) {
        goto done;
    }
    if (cv_vault_save(vault_path, vault_pass, strlen(vault_pass), vault, err,
                      err_size) != 0) {
        goto done;
    }
    rc = 0;

done:
    if (lock_fd >= 0) cv_vault_unlock(lock_fd);
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    cv_secret_arena_release(&work);
    return rc;
}

static int store_age_password_checked(const char *vault_path,
                                      const char *vault_pass,
                                      const cv_entry *entry,
                                      const char *age_pass, char *err,
                                      size_t err_size)
{
    if (store_file_password(vault_path, vault_pass, entry, age_pass, err,
                            err_size) != 0) {
        if (err[0] == '\0') {
            snprintf(err, err_size, "cannot store age password");
        }
        err_line(err);
        return -1;
    }
    return 0;
}

static int find_env_age(char *out, size_t out_size, char *err,
                        size_t err_size)
{
    char dir[4096];
    char candidate[4128];

    if (cv_getcwd(dir, sizeof(dir)) != 0) {
        snprintf(err, err_size, "cannot determine current directory: %s",
                 strerror(errno));
        return -1;
    }
    for (;;) {
        size_t len = strlen(dir);
        if (len > 0 && dir[len - 1] == '/') {
            snprintf(candidate, sizeof(candidate), "%s.env.age", dir);
        } else {
            snprintf(candidate, sizeof(candidate), "%s/.env.age", dir);
        }
        if (cv_path_exists(candidate) == 1 &&
            cv_is_regular(candidate) == 1) {
            return cv_canonical_path(candidate, out, out_size, err,
                                     err_size);
        }
        if (strcmp(dir, "/") == 0) break;
        {
            char *slash = strrchr(dir, '/');
            if (slash == NULL) break;
            if (slash == dir) {
                dir[1] = '\0';
            } else {
                *slash = '\0';
            }
        }
    }
    snprintf(err, err_size, "no .env.age file found in ancestors");
    return -1;
}

static int parse_keep_delete_choice(const char *text, int *delete_out)
{
    size_t len = strlen(text);
    char buf[8];

    while (len > 0 && (text[len - 1] == '\r' || text[len - 1] == '\n')) {
        len--;
    }
    if (len == 0 || len >= sizeof(buf)) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        buf[i] = (char)tolower((unsigned char)text[i]);
    }
    buf[len] = '\0';
    if (strcmp(buf, "keep") == 0) {
        *delete_out = 0;
        return 0;
    }
    if (strcmp(buf, "delete") == 0) {
        *delete_out = 1;
        return 0;
    }
    return -1;
}

static int prompt_keep_or_delete(int *delete_out, char *err,
                                 size_t err_size)
{
    char prompt[128];
    char answer[1024];

    snprintf(prompt, sizeof(prompt),
             "%s: enc: no stored key; type keep or delete: ", prog);
    for (;;) {
        if (cv_prompt_line(prompt, answer, sizeof(answer), err, err_size) !=
            0) {
            return -1;
        }
        if (parse_keep_delete_choice(answer, delete_out) == 0) {
            return 0;
        }
    }
}

static int remove_enc_plaintext(const char *path, char *err, size_t err_size)
{
    if (cv_remove_file(path) != 0) {
        snprintf(err, err_size, "cannot remove %s: %s", path,
                 strerror(errno));
        return -1;
    }
    return 0;
}

static int cmd_enc(const char *vault_path, int argc, char **argv)
{
    const char *file = NULL;
    unsigned int log_n = CV_AGE_DEFAULT_LOG_N;
    int force = 0;
    int manual_password = 0;
    cv_secret_arena arena;
    unsigned char *plain = NULL;
    unsigned char *blob = NULL;
    size_t plain_len = 0;
    size_t blob_len = 0;
    char src_canon[4096];
    char out_path[4128];
    char err[CV_ERR_MAX] = {0};
    cv_entry entry;
    char *age_pass = NULL;
    char *vault_pass = NULL;
    int need_store = 0;
    int existing_entry = 0;
    int generated = 0;
    int rc = 1;

    cv_secret_arena_init(&arena);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--force") == 0) {
            force = 1;
        } else if (strcmp(argv[i], "--manual-password") == 0) {
            manual_password = 1;
        } else if (strcmp(argv[i], "--scrypt-log-n") == 0 ||
                   strncmp(argv[i], "--scrypt-log-n=", 15) == 0) {
            const char *value;
            if (strncmp(argv[i], "--scrypt-log-n=", 15) == 0) {
                value = argv[i] + 15;
            } else {
                if (i + 1 >= argc) {
                    fprintf(stderr, "%s: --scrypt-log-n needs a value\n",
                            prog);
                    goto done;
                }
                value = argv[++i];
            }
            if (parse_log_n_text(value, &log_n) != 0) {
                fprintf(stderr, "%s: invalid scrypt logN\n", prog);
                goto done;
            }
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "%s: invalid enc argument\n", prog);
            goto done;
        } else if (file == NULL) {
            file = argv[i];
        } else {
            fprintf(stderr, "%s: enc takes one file argument\n", prog);
            goto done;
        }
    }
    if (file == NULL) {
        fprintf(stderr, "%s: enc needs a file\n", prog);
        goto done;
    }
    if (cv_has_age_suffix(file)) {
        fprintf(stderr, "%s: enc input must not end in .age\n", prog);
        goto done;
    }
    {
        int is_link = cv_is_symlink_path(file);
        if (is_link < 0) {
            fprintf(stderr, "%s: cannot inspect %s\n", prog, file);
            goto done;
        }
        if (is_link == 1) {
            fprintf(stderr, "%s: enc input must not be a symlink\n", prog);
            goto done;
        }
    }
    if (cv_canonical_path(file, src_canon, sizeof(src_canon), err,
                          sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (strlen(src_canon) + 4 >= sizeof(out_path)) {
        fprintf(stderr, "%s: file path is too long\n", prog);
        goto done;
    }
    snprintf(out_path, sizeof(out_path), "%s.age", src_canon);
    {
        int exists = cv_path_exists(out_path);
        if (exists < 0) {
            snprintf(err, sizeof(err), "cannot inspect %s: %s", out_path,
                     strerror(errno));
            err_line(err);
            goto done;
        }
        if (exists == 1 && !force) {
            fprintf(stderr, "%s: %s exists; use --force\n", prog, out_path);
            goto done;
        }
    }
    if (read_file_bytes(src_canon, &arena, 1, &plain, &plain_len, err,
                        sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (build_file_entry(out_path, &entry, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (resolve_age_password(vault_path, "enc", &entry,
                             manual_password ? 1 : 0,
                             manual_password ? 0 : 1, &arena, &age_pass,
                             &vault_pass, &need_store, &existing_entry,
                             &generated, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_age_encrypt(&arena, age_pass, strlen(age_pass), log_n, plain,
                       plain_len, &blob, &blob_len, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (generated &&
        store_age_password_checked(vault_path, vault_pass, &entry, age_pass,
                                   err, sizeof(err)) != 0) {
        goto done;
    }
    if (write_file_atomic(out_path, blob, blob_len, 0600, 1, err,
                          sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (!generated && need_store &&
        store_age_password_checked(vault_path, vault_pass, &entry, age_pass,
                                   err, sizeof(err)) != 0) {
        goto done;
    }
    if (existing_entry || need_store) {
        if (remove_enc_plaintext(src_canon, err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
    } else {
        int do_delete = 0;
        if (prompt_keep_or_delete(&do_delete, err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        if (do_delete &&
            remove_enc_plaintext(src_canon, err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
    }
    rc = 0;

done:
    cv_secret_arena_release(&arena);
    return rc;
}

static int cmd_dec(const char *vault_path, int argc, char **argv)
{
    const char *file = NULL;
    int force = 0;
    cv_secret_arena arena;
    unsigned char *cipher = NULL;
    unsigned char *plain = NULL;
    size_t cipher_len = 0;
    size_t plain_len = 0;
    char age_canon[4096];
    char out_path[4096];
    char err[CV_ERR_MAX] = {0};
    cv_entry entry;
    char *age_pass = NULL;
    char *vault_pass = NULL;
    int need_store = 0;
    unsigned int log_n = 0;
    int rc = 1;

    cv_secret_arena_init(&arena);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--force") == 0) {
            force = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "%s: invalid dec argument\n", prog);
            goto done;
        } else if (file == NULL) {
            file = argv[i];
        } else {
            fprintf(stderr, "%s: dec takes one file argument\n", prog);
            goto done;
        }
    }
    if (file == NULL || !cv_has_age_suffix(file)) {
        fprintf(stderr, "%s: dec needs an .age file\n", prog);
        goto done;
    }
    if (cv_canonical_path(file, age_canon, sizeof(age_canon), err,
                          sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (!cv_has_age_suffix(age_canon) || strlen(age_canon) <= 4 ||
        strlen(age_canon) >= sizeof(out_path)) {
        fprintf(stderr, "%s: invalid .age file path\n", prog);
        goto done;
    }
    memcpy(out_path, age_canon, strlen(age_canon) - 4);
    out_path[strlen(age_canon) - 4] = '\0';
    {
        int exists = cv_path_exists(out_path);
        if (exists < 0) {
            snprintf(err, sizeof(err), "cannot inspect %s: %s", out_path,
                     strerror(errno));
            err_line(err);
            goto done;
        }
        if (exists == 1 && !force) {
            fprintf(stderr, "%s: %s exists; use --force\n", prog, out_path);
            goto done;
        }
    }
    if (read_file_bytes(age_canon, &arena, 0, &cipher, &cipher_len, err,
                        sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (build_file_entry(age_canon, &entry, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (resolve_age_password(vault_path, "dec", &entry, 0, 0, &arena,
                             &age_pass, &vault_pass, &need_store, NULL, NULL,
                             err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_age_decrypt(&arena, age_pass, strlen(age_pass), cipher, cipher_len,
                       &plain, &plain_len, &log_n, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (write_file_atomic(out_path, plain, plain_len, 0600, 0, err,
                          sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (need_store &&
        store_age_password_checked(vault_path, vault_pass, &entry, age_pass,
                                   err, sizeof(err)) != 0) {
        goto done;
    }
    rc = 0;

done:
    cv_secret_arena_release(&arena);
    return rc;
}

static int cmd_env(const char *vault_path, int argc, char **argv)
{
    cv_secret_arena arena;
    unsigned char *cipher = NULL;
    unsigned char *plain = NULL;
    size_t cipher_len = 0;
    size_t plain_len = 0;
    char age_canon[4096];
    char err[CV_ERR_MAX] = {0};
    cv_entry entry;
    cv_env_var *vars = NULL;
    size_t var_count = 0;
    char *age_pass = NULL;
    char *vault_pass = NULL;
    int need_store = 0;
    unsigned int log_n = 0;
    int cmd_index = 0;
    int explicit_file = 0;
    int rc = 1;

    cv_secret_arena_init(&arena);
    if (argc < 1) {
        fprintf(stderr, "%s: env needs a command\n", prog);
        goto done;
    }
    if (strcmp(argv[0], "--") == 0) {
        cmd_index = 1;
    } else if (cv_has_age_suffix(argv[0])) {
        explicit_file = 1;
        cmd_index = 1;
        if (cmd_index < argc && strcmp(argv[cmd_index], "--") == 0) {
            cmd_index++;
        }
    }
    if (cmd_index >= argc) {
        fprintf(stderr, "%s: env needs a command\n", prog);
        goto done;
    }
    if (explicit_file) {
        if (cv_canonical_path(argv[0], age_canon, sizeof(age_canon), err,
                              sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
    } else if (find_env_age(age_canon, sizeof(age_canon), err,
                            sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (read_file_bytes(age_canon, &arena, 0, &cipher, &cipher_len, err,
                        sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (build_file_entry(age_canon, &entry, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (resolve_age_password(vault_path, "env", &entry, 0, 0, &arena,
                             &age_pass, &vault_pass, &need_store, NULL, NULL,
                             err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_age_decrypt(&arena, age_pass, strlen(age_pass), cipher, cipher_len,
                       &plain, &plain_len, &log_n, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_dotenv_parse(&arena, plain, plain_len, &vars, &var_count, err,
                        sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (need_store &&
        store_age_password_checked(vault_path, vault_pass, &entry, age_pass,
                                   err, sizeof(err)) != 0) {
        goto done;
    }
    {
        int exec_rc = cv_exec_command_with_env(argv + cmd_index, vars,
                                               var_count, err, sizeof(err));
        if (exec_rc < 0) {
            err_line(err);
            goto done;
        }
        rc = exec_rc;
    }

done:
    cv_secret_arena_release(&arena);
    return rc;
}

static const char *edit_editor_command(void)
{
    const char *editor = getenv("VISUAL");
    if (editor == NULL || editor[0] == '\0') {
        editor = getenv("EDITOR");
    }
    return (editor != NULL && editor[0] != '\0') ? editor : NULL;
}

static int cmd_edit_vault(const char *pass_file, int argc, char **argv)
{
    const char *file = NULL;
    char target[4096];
    char tmp_base[4128];
    char *tmp_path = NULL;
    char err[CV_ERR_MAX] = {0};
    cv_secret_arena arena;
    char *pass = NULL;
    cv_vault *vault = NULL;
    cv_vault edited_vault;
    unsigned char *rendered = NULL;
    unsigned char *edited = NULL;
    size_t rendered_len = 0;
    size_t edited_len = 0;
    const char *editor;
    int lock_fd = -1;
    int fd = -1;
    int unchanged;
    int exists;
    int prompted;
    int rc = 1;

    cv_secret_arena_init(&arena);
    memset(&edited_vault, 0, sizeof(edited_vault));
    if (argc == 2 && strcmp(argv[0], "--vault") == 0) {
        file = argv[1];
    } else if (argc == 1 && strncmp(argv[0], "--vault=", 8) == 0) {
        file = argv[0] + 8;
    }
    if (file == NULL || file[0] == '\0') {
        fprintf(stderr, "%s: edit --vault needs one vault file\n", prog);
        goto done;
    }
    if (strlen(file) >= sizeof(target) || has_control_chars(file)) {
        fprintf(stderr, "%s: vault path is too long or contains control "
                        "characters\n", prog);
        goto done;
    }
    strcpy(target, file);
    cv_path_forward_slashes(target);
    exists = cv_path_exists(target);
    if (exists == 0) {
        fprintf(stderr, "%s: vault %s does not exist; run init first\n", prog,
                target);
        goto done;
    }
    if (exists < 0) {
        fprintf(stderr, "%s: cannot inspect %s: %s\n", prog, target,
                strerror(errno));
        goto done;
    }
    editor = edit_editor_command();
    if (editor == NULL) {
        err_line("set VISUAL or EDITOR to edit");
        goto done;
    }
    prompted = !pass_source_explicit(pass_file);
    if (get_passphrase_arena(&arena, "edit", pass_file, 0, NULL, &pass, err,
                             sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    {
        int open_rc = open_vault_write_locked_retry(
            target, "edit", pass_file, prompted, NULL, pass, &lock_fd, &vault,
            err, sizeof(err));
        if (open_rc > 0) {
            rc = 0;
            goto done;
        }
        if (open_rc < 0) {
            err_line(err);
            goto done;
        }
    }
    if (cv_secret_arena_alloc_fallback(&arena, CV_VAULT_MAX_PLAIN,
                                       (void **)&rendered, err,
                                       sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_vault_serialize_plaintext(vault, (char *)rendered,
                                     CV_VAULT_MAX_PLAIN,
                                     &rendered_len) != 0) {
        err_line("vault is too large or has invalid fields");
        goto done;
    }
    if (strlen(target) + 16 >= sizeof(tmp_base)) {
        fprintf(stderr, "%s: vault path is too long\n", prog);
        goto done;
    }
    snprintf(tmp_base, sizeof(tmp_base), "%s.edit", target);
    fd = cv_open_temp(tmp_base, &tmp_path);
    if (fd < 0) {
        snprintf(err, sizeof(err), "cannot create edit temp file: %s",
                 strerror(errno));
        err_line(err);
        goto done;
    }
    {
        size_t off = 0;
        while (off < rendered_len) {
            ssize_t n = write(fd, rendered + off, rendered_len - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                err_line("cannot write edit temp file");
                goto done;
            }
            off += (size_t)n;
        }
    }
    if (close(fd) != 0) {
        fd = -1;
        err_line("cannot close edit temp file");
        goto done;
    }
    fd = -1;
    if (cv_run_editor(editor, tmp_path, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (read_file_bytes(tmp_path, &arena, 1, &edited, &edited_len, err,
                        sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (edited_len > CV_VAULT_MAX_PLAIN) {
        err_line("vault plaintext is too large");
        goto done;
    }
    unchanged = (edited_len == rendered_len &&
                 (rendered_len == 0 ||
                  memcmp(edited, rendered, rendered_len) == 0));
    if (!unchanged) {
        if (cv_vault_parse_plaintext((char *)edited, edited_len,
                                     &edited_vault, err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        edited_vault.format_version = vault->format_version;
        edited_vault.scrypt_log_n = vault->scrypt_log_n;
        edited_vault.scrypt_r = vault->scrypt_r;
        edited_vault.scrypt_p = vault->scrypt_p;
        if (stop_agent_checked(err, sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        if (cv_vault_save(target, pass, strlen(pass), &edited_vault, err,
                          sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
    }
    rc = 0;

done:
    if (fd >= 0) close(fd);
    cv_vault_clear(&edited_vault);
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    if (lock_fd >= 0) cv_vault_unlock(lock_fd);
    if (tmp_path != NULL) {
        size_t wipe_len = edited_len > rendered_len ? edited_len : rendered_len;
        int wfd = cv_open_read_safe(tmp_path);
        if (wfd >= 0) {
            long long actual = 0;
            if (cv_fd_size(wfd, &actual) == 0 && actual > 0 &&
                (unsigned long long)actual <= (unsigned long long)SIZE_MAX) {
                wipe_len = (size_t)actual;
            }
            close(wfd);
        }
        if (wipe_len > 0) {
            (void)cv_wipe_and_remove_file(tmp_path, wipe_len);
        } else {
            (void)cv_remove_file(tmp_path);
        }
        free(tmp_path);
    }
    cv_secret_arena_release(&arena);
    return rc;
}

static int cmd_edit(const char *vault_path, const char *pass_file, int argc,
                    char **argv)
{
    const char *file = NULL;
    cv_secret_arena arena;
    unsigned char *cipher = NULL;
    unsigned char *plain = NULL;
    unsigned char *edited = NULL;
    size_t cipher_len = 0;
    size_t plain_len = 0;
    size_t edited_len = 0;
    char age_canon[4096];
    char tmp_base[4128];
    char *tmp_path = NULL;
    char err[CV_ERR_MAX] = {0};
    cv_entry entry;
    char *age_pass = NULL;
    char *vault_pass = NULL;
    int need_store = 0;
    unsigned int log_n = 0;
    const char *editor;
    int fd = -1;
    int unchanged;
    int rc = 1;

    if (argc >= 1 &&
        (strcmp(argv[0], "--vault") == 0 ||
         strncmp(argv[0], "--vault=", 8) == 0)) {
        return cmd_edit_vault(pass_file, argc, argv);
    }
    cv_secret_arena_init(&arena);
    if (argc != 1 || argv[0][0] == '-') {
        fprintf(stderr, "%s: edit needs one .age file\n", prog);
        goto done;
    }
    file = argv[0];
    if (!cv_has_age_suffix(file)) {
        fprintf(stderr, "%s: edit needs an .age file\n", prog);
        goto done;
    }
    if (cv_path_exists(file) == 0) {
        fprintf(stderr, "%s: %s does not exist; use valletty enc\n", prog,
                file);
        goto done;
    }
    if (cv_canonical_path(file, age_canon, sizeof(age_canon), err,
                          sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (strlen(age_canon) + 16 >= sizeof(tmp_base)) {
        fprintf(stderr, "%s: file path is too long\n", prog);
        goto done;
    }
    snprintf(tmp_base, sizeof(tmp_base), "%s.edit", age_canon);
    editor = edit_editor_command();
    if (editor == NULL) {
        err_line("set VISUAL or EDITOR to edit");
        goto done;
    }
    if (read_file_bytes(age_canon, &arena, 0, &cipher, &cipher_len, err,
                        sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (build_file_entry(age_canon, &entry, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (resolve_age_password(vault_path, "edit", &entry, 0, 0, &arena,
                             &age_pass, &vault_pass, &need_store, NULL, NULL,
                             err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (cv_age_decrypt(&arena, age_pass, strlen(age_pass), cipher, cipher_len,
                       &plain, &plain_len, &log_n, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    fd = cv_open_temp(tmp_base, &tmp_path);
    if (fd < 0) {
        snprintf(err, sizeof(err), "cannot create edit temp file: %s",
                 strerror(errno));
        err_line(err);
        goto done;
    }
    {
        size_t off = 0;
        while (off < plain_len) {
            ssize_t n = write(fd, plain + off, plain_len - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                err_line("cannot write edit temp file");
                goto done;
            }
            off += (size_t)n;
        }
    }
    if (close(fd) != 0) {
        fd = -1;
        err_line("cannot close edit temp file");
        goto done;
    }
    fd = -1;
    if (cv_run_editor(editor, tmp_path, err, sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    if (read_file_bytes(tmp_path, &arena, 1, &edited, &edited_len, err,
                        sizeof(err)) != 0) {
        err_line(err);
        goto done;
    }
    unchanged = (edited_len == plain_len &&
                 (plain_len == 0 ||
                  memcmp(edited, plain, plain_len) == 0));
    if (!unchanged) {
        unsigned char *blob = NULL;
        size_t blob_len = 0;
        if (cv_age_encrypt(&arena, age_pass, strlen(age_pass), log_n, edited,
                           edited_len, &blob, &blob_len, err,
                           sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
        if (write_file_atomic(age_canon, blob, blob_len, 0600, 1, err,
                              sizeof(err)) != 0) {
            err_line(err);
            goto done;
        }
    }
    if (need_store &&
        store_age_password_checked(vault_path, vault_pass, &entry, age_pass,
                                   err, sizeof(err)) != 0) {
        goto done;
    }
    rc = 0;

done:
    if (fd >= 0) close(fd);
    if (tmp_path != NULL) {
        size_t wipe_len = edited_len > plain_len ? edited_len : plain_len;
        int wfd = cv_open_read_safe(tmp_path);
        if (wfd >= 0) {
            long long actual = 0;
            if (cv_fd_size(wfd, &actual) == 0 && actual > 0 &&
                (unsigned long long)actual <= (unsigned long long)SIZE_MAX) {
                wipe_len = (size_t)actual;
            }
            close(wfd);
        }
        if (wipe_len > 0) {
            (void)cv_wipe_and_remove_file(tmp_path, wipe_len);
        } else {
            (void)cv_remove_file(tmp_path);
        }
        free(tmp_path);
    }
    cv_secret_arena_release(&arena);
    return rc;
}

int main(int argc, char **argv)
{
    const char *vault_opt = NULL;
    const char *pass_file = NULL;
    const char *command;
    char vault_path[4096];
    char pass_file_buf[4096];
    char err[CV_ERR_MAX] = {0};
    int i = 1;

    cv_platform_init();
    if (cv_secure_harden_process(err, sizeof(err)) != 0) {
        err_line(err);
        return 1;
    }
#ifdef _WIN32
    if (argc >= 2 && strcmp(argv[1], "__agent-daemon") == 0) {
        return cv_agent_daemon_main(argc, argv);
    }
#endif
    {
        char self_err[128];
        if (cv_self_path(help_prog_buf, sizeof(help_prog_buf), self_err,
                         sizeof(self_err)) == 0 &&
            help_prog_buf[0] != '\0') {
            help_prog = help_prog_buf;
        }
    }

    while (i < argc) {
        if (strcmp(argv[i], "--vault") == 0 && i + 1 < argc) {
            vault_opt = argv[++i];
            i++;
        } else if (strncmp(argv[i], "--vault=", 8) == 0) {
            vault_opt = argv[i] + 8;
            i++;
        } else if (strcmp(argv[i], "--passphrase-file") == 0 &&
                   i + 1 < argc) {
            pass_file = argv[++i];
            i++;
        } else if (strncmp(argv[i], "--passphrase-file=", 18) == 0) {
            pass_file = argv[i] + 18;
            i++;
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(argv[i], "--version") == 0) {
            printf("%s\n", CV_BUILD_VERSION);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "%s: unknown option\n", prog);
            return 2;
        } else {
            break;
        }
    }
    if (i >= argc) {
        usage(stderr);
        return 2;
    }
    command = argv[i];
    if (strcmp(command, "help") == 0) {
        usage(stdout);
        return 0;
    }
    if (pass_file != NULL) {
        if (strlen(pass_file) >= sizeof(pass_file_buf) ||
            has_control_chars(pass_file)) {
            fprintf(stderr, "%s: passphrase file path is too long or contains "
                            "control characters\n", prog);
            return 2;
        }
        strcpy(pass_file_buf, pass_file);
        cv_path_forward_slashes(pass_file_buf);
        pass_file = pass_file_buf;
    }
    if (vault_opt != NULL) {
        if (strlen(vault_opt) >= sizeof(vault_path) ||
            has_control_chars(vault_opt)) {
            fprintf(stderr, "%s: vault path is too long or contains control "
                            "characters\n", prog);
            return 2;
        }
        strcpy(vault_path, vault_opt);
        cv_path_forward_slashes(vault_path);
    } else if (cv_vault_default_path(vault_path, sizeof(vault_path), err,
                                     sizeof(err)) != 0) {
        err_line(err);
        return 2;
    }
    if (has_control_chars(vault_path)) {
        fprintf(stderr, "%s: vault path contains control characters\n",
                prog);
        return 2;
    }

    if (strcmp(command, "init") == 0) {
        return cmd_init(vault_path, pass_file, argc - i - 1, argv + i + 1);
    }
    if (strcmp(command, "set") == 0) {
        return cmd_set(vault_path, pass_file, argc - i - 1, argv + i + 1);
    }
    if (strcmp(command, "list") == 0) {
        if (i + 1 != argc) {
            fprintf(stderr, "%s: list takes no arguments\n", prog);
            return 2;
        }
        return cmd_list(vault_path, pass_file);
    }
    if (strcmp(command, "remove") == 0) {
        return cmd_remove(vault_path, pass_file, argc - i - 1, argv + i + 1);
    }
    if (strcmp(command, "enc") == 0) {
        return cmd_enc(vault_path, argc - i - 1, argv + i + 1);
    }
    if (strcmp(command, "dec") == 0) {
        return cmd_dec(vault_path, argc - i - 1, argv + i + 1);
    }
    if (strcmp(command, "env") == 0) {
        return cmd_env(vault_path, argc - i - 1, argv + i + 1);
    }
    if (strcmp(command, "edit") == 0) {
        return cmd_edit(vault_path, pass_file, argc - i - 1, argv + i + 1);
    }
    if (strcmp(command, "get") == 0 || strcmp(command, "store") == 0 ||
        strcmp(command, "erase") == 0) {
        if (i + 1 != argc) {
            fprintf(stderr, "%s: %s takes no arguments\n", prog, command);
            return 2;
        }
        return cmd_helper(vault_path, pass_file, command);
    }
    if (strcmp(command, "unlock") == 0) {
        return cmd_unlock(vault_path, pass_file, argc - i - 1, argv + i + 1);
    }
    if (strcmp(command, "lock") == 0) {
        if (i + 1 != argc) {
            fprintf(stderr, "%s: lock takes no arguments\n", prog);
            return 2;
        }
        return cmd_lock();
    }
    fprintf(stderr, "%s: unknown command\n", prog);
    usage(stderr);
    return 2;
}
