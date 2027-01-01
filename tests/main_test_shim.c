/* In-process CLI tests. Includes the CLI translation unit with a renamed main
 * so static command helpers are testable without spawning a helper process. */
#define cv_prompt_secret cv_test_cli_prompt_secret
#define cv_prompt_secret_allow_empty cv_test_cli_prompt_secret_allow_empty
#define cv_prompt_secret_allow_empty_confirm \
    cv_test_cli_prompt_secret_allow_empty_confirm
#define cv_prompt_line cv_test_cli_prompt_line
#define main cv_test_hidden_cli_main
#include "../src/main.c"
#undef main
#undef cv_prompt_line
#undef cv_prompt_secret_allow_empty_confirm
#undef cv_prompt_secret_allow_empty
#undef cv_prompt_secret

#include <stdio.h>
#ifdef _WIN32
#include <io.h>
#include <malloc.h>
#else
#include <unistd.h>
#include <sys/stat.h>
#include <stdlib.h>
#endif

#define CHK(cond, msg)                                                       \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "main_test line %d: %s\n", __LINE__, msg);       \
            return 1;                                                        \
        }                                                                    \
    } while (0)

#define TEST_PROMPT_QUEUE_MAX 32
#define TEST_PROMPT_MAX 1024
static char test_prompt_queue[TEST_PROMPT_QUEUE_MAX][TEST_PROMPT_MAX];
static int test_prompt_fail_queue[TEST_PROMPT_QUEUE_MAX];
static char test_prompt_last[TEST_PROMPT_MAX];
static char test_prompt_last_confirm[TEST_PROMPT_MAX];
static size_t test_prompt_head;
static size_t test_prompt_tail;
static int test_prompt_active;

void cv_test_prompt_reset(void)
{
    test_prompt_head = 0;
    test_prompt_tail = 0;
    test_prompt_last[0] = '\0';
    test_prompt_last_confirm[0] = '\0';
    test_prompt_active = 1;
}

int cv_test_prompt_push(const char *value)
{
    size_t len;

    if (value == NULL || test_prompt_tail >= TEST_PROMPT_QUEUE_MAX) {
        return -1;
    }
    len = strlen(value);
    if (len >= TEST_PROMPT_MAX) {
        return -1;
    }
    memcpy(test_prompt_queue[test_prompt_tail], value, len + 1);
    test_prompt_fail_queue[test_prompt_tail] = 0;
    test_prompt_tail++;
    return 0;
}

int cv_test_prompt_push_fail(void)
{
    if (test_prompt_tail >= TEST_PROMPT_QUEUE_MAX) {
        return -1;
    }
    test_prompt_queue[test_prompt_tail][0] = '\0';
    test_prompt_fail_queue[test_prompt_tail] = 1;
    test_prompt_tail++;
    return 0;
}

void cv_test_prompt_end(void)
{
    test_prompt_active = 0;
    test_prompt_head = 0;
    test_prompt_tail = 0;
}

int cv_test_prompt_remaining(void)
{
    return test_prompt_active ? (int)(test_prompt_tail - test_prompt_head) : 0;
}

static int test_prompt_pop(char *out, size_t out_size, char *err,
                           size_t err_size)
{
    size_t len;

    if (!test_prompt_active) {
        if (err_size > 0) {
            snprintf(err, err_size, "inactive test prompt");
        }
        return -1;
    }
    if (test_prompt_head >= test_prompt_tail) {
        if (err_size > 0) {
            snprintf(err, err_size, "injected prompt EOF");
        }
        return -1;
    }
    if (test_prompt_fail_queue[test_prompt_head]) {
        test_prompt_head++;
        if (err_size > 0) {
            snprintf(err, err_size, "injected prompt failure");
        }
        return -1;
    }
    len = strlen(test_prompt_queue[test_prompt_head]);
    if (len >= out_size) {
        test_prompt_head++;
        if (err_size > 0) {
            snprintf(err, err_size, "value is too long");
        }
        return -1;
    }
    memcpy(out, test_prompt_queue[test_prompt_head], len + 1);
    test_prompt_head++;
    return 0;
}

int cv_test_cli_prompt_secret(const char *prompt, const char *confirm_prompt,
                              char *out, size_t out_size, char *err,
                              size_t err_size)
{
    if (prompt != NULL) {
        snprintf(test_prompt_last, sizeof(test_prompt_last), "%s", prompt);
    } else {
        test_prompt_last[0] = '\0';
    }
    if (confirm_prompt != NULL) {
        snprintf(test_prompt_last_confirm, sizeof(test_prompt_last_confirm),
                 "%s", confirm_prompt);
    } else {
        test_prompt_last_confirm[0] = '\0';
    }
    return test_prompt_pop(out, out_size, err, err_size);
}

int cv_test_cli_prompt_secret_allow_empty(const char *prompt, char *out,
                                          size_t out_size, char *err,
                                          size_t err_size)
{
    if (prompt != NULL) {
        snprintf(test_prompt_last, sizeof(test_prompt_last), "%s", prompt);
    } else {
        test_prompt_last[0] = '\0';
    }
    test_prompt_last_confirm[0] = '\0';
    return test_prompt_pop(out, out_size, err, err_size);
}

int cv_test_cli_prompt_secret_allow_empty_confirm(
    const char *prompt, const char *confirm_prompt, char *out, size_t out_size,
    char *err, size_t err_size)
{
    int rc;

    (void)prompt;
    rc = test_prompt_pop(out, out_size, err, err_size);
    if (rc != 0) {
        return rc;
    }
    if (confirm_prompt != NULL && out[0] != '\0') {
        char second[TEST_PROMPT_MAX];

        rc = test_prompt_pop(second, sizeof(second), err, err_size);
        if (rc == 0) {
            if (second[0] == '\0') {
                out[0] = '\0';
            } else if (strcmp(out, second) != 0) {
                if (err_size > 0) {
                    snprintf(err, err_size, "passphrases do not match");
                }
                rc = -1;
            }
        }
        cv_cleanse(second, sizeof(second));
    }
    return rc;
}

int cv_test_cli_prompt_line(const char *prompt, char *out, size_t out_size,
                            char *err, size_t err_size)
{
    (void)prompt;
    return test_prompt_pop(out, out_size, err, err_size);
}

#ifndef _WIN32
static int capture_stderr_begin(FILE *tmp, int *saved_fd)
{
    int tfd = fileno(tmp);
    if (tfd < 0) {
        return -1;
    }
    fflush(stderr);
    *saved_fd = dup(STDERR_FILENO);
    if (*saved_fd < 0) {
        return -1;
    }
    if (dup2(tfd, STDERR_FILENO) < 0) {
        close(*saved_fd);
        *saved_fd = -1;
        return -1;
    }
    return 0;
}

static int capture_stderr_end(FILE *tmp, int saved_fd, char *out,
                              size_t out_size)
{
    size_t len;
    fflush(stderr);
    (void)dup2(saved_fd, STDERR_FILENO);
    close(saved_fd);
    rewind(tmp);
    len = fread(out, 1, out_size - 1, tmp);
    out[len] = '\0';
    return 0;
}
#endif

int cv_unit_cli_error_redaction(void)
{
#ifndef _WIN32
    static const char secret[] = "SECRET-TOKEN-9f3a";
    char out[2048];
    char url[256];
    char err[256];
    cv_entry entry;
    int saved_fd = -1;
    FILE *tmp;
    char *argv_set[] = {"--url", url, "--bogus"};
    char *argv_remove[] = {"--url", url, "--bogus"};
    char *argv_unlock[] = {"--bogus-SECRET-TOKEN-9f3a"};
    char *argv_main_badopt[] = {"valletty",
                                "--vault", "/tmp/nonexistent-cv-vault",
                                "--SECRET-TOKEN-9f3a"};
    char *argv_main_badcmd[] = {"valletty",
                                "--vault", "/tmp/nonexistent-cv-vault",
                                "SECRET-TOKEN-9f3a"};

    snprintf(url, sizeof(url), "https://user:%s@example.com/path", secret);
    tmp = tmpfile();
    CHK(tmp != NULL, "stderr temp file");
    CHK(capture_stderr_begin(tmp, &saved_fd) == 0, "capture stderr");
    CHK(cmd_set("/tmp/nonexistent-cv-vault", NULL, 3, argv_set) == 2,
        "invalid set argument exit code");
    capture_stderr_end(tmp, saved_fd, out, sizeof(out));
    CHK(strstr(out, secret) == NULL && strstr(out, "bogus") == NULL,
        "invalid set argument redacts argv values");
    fclose(tmp);

    tmp = tmpfile();
    CHK(tmp != NULL, "stderr temp file 2");
    CHK(capture_stderr_begin(tmp, &saved_fd) == 0, "capture stderr 2");
    CHK(cmd_remove("/tmp/nonexistent-cv-vault", NULL, 3, argv_remove) == 2,
        "invalid remove argument exit code");
    capture_stderr_end(tmp, saved_fd, out, sizeof(out));
    CHK(strstr(out, secret) == NULL && strstr(out, "bogus") == NULL,
        "invalid remove argument redacts argv values");
    fclose(tmp);

    tmp = tmpfile();
    CHK(tmp != NULL, "stderr temp file 3");
    CHK(capture_stderr_begin(tmp, &saved_fd) == 0, "capture stderr 3");
    CHK(cmd_unlock("/tmp/nonexistent-cv-vault", NULL, 1, argv_unlock) == 2,
        "invalid unlock argument exit code");
    capture_stderr_end(tmp, saved_fd, out, sizeof(out));
    CHK(strstr(out, "SECRET-TOKEN-9f3a") == NULL,
        "invalid unlock argument redacts value");
    fclose(tmp);

    tmp = tmpfile();
    CHK(tmp != NULL, "stderr temp file 4");
    CHK(capture_stderr_begin(tmp, &saved_fd) == 0, "capture stderr 4");
    CHK(cv_test_hidden_cli_main(4, argv_main_badopt) == 2,
        "unknown option exit code");
    capture_stderr_end(tmp, saved_fd, out, sizeof(out));
    CHK(strstr(out, "SECRET-TOKEN-9f3a") == NULL &&
            strstr(out, "unknown option") != NULL,
        "unknown option does not echo raw value");
    fclose(tmp);

    tmp = tmpfile();
    CHK(tmp != NULL, "stderr temp file 5");
    CHK(capture_stderr_begin(tmp, &saved_fd) == 0, "capture stderr 5");
    CHK(cv_test_hidden_cli_main(4, argv_main_badcmd) == 2,
        "unknown command exit code");
    capture_stderr_end(tmp, saved_fd, out, sizeof(out));
    CHK(strstr(out, "SECRET-TOKEN-9f3a") == NULL &&
            strstr(out, "unknown command") != NULL,
        "unknown command does not echo positional value");
    fclose(tmp);

    CHK(parse_common_url("https://example.com/path", "user", &entry, err,
                         sizeof(err)) == 0,
        "valid URL still parses");
    CHK(write_credential_output("alice", "pw\ninjected", 0, NULL) != 0,
        "final credential serializer rejects control fields");
#else
    (void)0;
#endif
    return 0;
}

int cv_unit_cli_env_file_precedence(void)
{
#ifndef _WIN32
    char dir[] = "/tmp/opencode/cv-envfile-XXXXXX";
    char path[512];
    char out[256];
    char err[256];
    int fd;
    const char *bad_env = "bad\r\nenv";
    FILE *f;

    CHK(mkdtemp(dir) != NULL, "create passphrase temp dir");
    CHK(chmod(dir, 0700) == 0, "chmod passphrase temp dir 700");
    snprintf(path, sizeof(path), "%s/pass-XXXXXX", dir);
    fd = mkstemp(path);
    CHK(fd >= 0, "create passphrase temp file");
    f = fdopen(fd, "w");
    CHK(f != NULL, "fdopen passphrase temp");
    fputs("file-passphrase\n", f);
    fclose(f);
    CHK(chmod(path, 0600) == 0, "chmod passphrase file 600");
    CHK(setenv("VALLETTY_PASSPHRASE", bad_env, 1) == 0,
        "set invalid passphrase env");
    memset(out, 0, sizeof(out));
    memset(err, 0, sizeof(err));
    CHK(get_passphrase("test", path, 0, NULL, out, sizeof(out), err,
                       sizeof(err)) == 0 &&
            strcmp(out, "file-passphrase") == 0,
        "passphrase file takes precedence over invalid env");
    {
        const char *env = getenv("VALLETTY_PASSPHRASE");
        CHK(env != NULL && strcmp(env, bad_env) == 0,
            "passphrase file does not consume env variable");
    }
    CHK(unsetenv("VALLETTY_PASSPHRASE") == 0, "unset env");
    remove(path);
    rmdir(dir);
    CHK(setenv("VALLETTY_PASSPHRASE", bad_env, 1) == 0,
        "set invalid env again");
    memset(err, 0, sizeof(err));
    CHK(get_passphrase("test", NULL, 0, NULL, out, sizeof(out), err,
                       sizeof(err)) != 0 &&
            strstr(err, "CR or LF") != NULL,
        "environment selected source rejects CR/LF");
    CHK(getenv("VALLETTY_PASSPHRASE") == NULL,
        "environment source scrubbed on error");
    (void)setenv;
#endif
    return 0;
}

int cv_unit_cli_anchor_capture_failure(void)
{
    /* Capturing an anchor from a process whose parent is init/unavailable is
     * covered by the pure anchor helper tests; verify the exported capture
     * API fails closed on null output. */
#ifndef _WIN32
    char err[128] = {0};
    CHK(cv_agent_capture_anchor(NULL, err, sizeof(err)) != 0,
        "null anchor capture rejected");
#endif
    return 0;
}

#ifndef _WIN32
#include <sys/wait.h>
#include <fcntl.h>
#include <stdint.h>
#include "crypto_backend.h"

static char test_fail_dir[512];

static int test_write_all_fd(int fd, const unsigned char *data, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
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

static int test_write_file(const char *path, const unsigned char *data,
                           size_t len, unsigned mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)mode);
    int rc;

    if (fd < 0) {
        return -1;
    }
    (void)fchmod(fd, (mode_t)mode);
    rc = test_write_all_fd(fd, data, len);
    if (close(fd) != 0) {
        return -1;
    }
    return rc;
}

static int test_read_file(const char *path, unsigned char *buf, size_t cap,
                          size_t *len_out)
{
    int fd = open(path, O_RDONLY);
    size_t got = 0;

    *len_out = 0;
    if (fd < 0) {
        return -1;
    }
    while (got < cap) {
        ssize_t n = read(fd, buf + got, cap - got);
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
        got += (size_t)n;
    }
    close(fd);
    *len_out = got;
    return 0;
}

static int test_write_legacy_header(const char *path, const char *magic,
                                    unsigned char version)
{
    unsigned char blob[68];
    size_t len = 0;

    memset(blob, 0, sizeof(blob));
    memcpy(blob, magic, 8);
    blob[11] = version;
    blob[43] = 8;
    len = sizeof(blob);
    return test_write_file(path, blob, len, 0600);
}

int cv_unit_cli_legacy_vault_rejected(void)
{
    char dir[] = "/tmp/opencode/cv-legacy-XXXXXX";
    char vault_path[512];
    char pass_path[512];
    unsigned char before[4096];
    unsigned char after[4096];
    size_t before_len = 0;
    size_t after_len = 0;
    char *unlock_args[] = {"--allow-all"};
    static const char *const magics[] = {
        "GCVAULT1", "GCVAULT2", "GCVAULT3", "GCVAULT4",
    };
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    test_fail_dir[0] = '\0';
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(pass_path, sizeof(pass_path), "%s/pass", dir);
    CHK(test_write_file(pass_path, (const unsigned char *)"legacy-pass\n",
                        12, 0600) == 0,
        "write legacy pass file");

    for (size_t i = 0; i < sizeof(magics) / sizeof(magics[0]); i++) {
        CHK(test_write_legacy_header(vault_path, magics[i],
                                     (unsigned char)(i + 1)) == 0,
            "write legacy vault header");
        CHK(test_read_file(vault_path, before, sizeof(before), &before_len) ==
                0 &&
                before_len == 68 && memcmp(before, magics[i], 8) == 0,
            "read original legacy vault");

        rc = cmd_unlock(vault_path, pass_path, 1, unlock_args);
        CHK(rc != 0, "legacy unlock is rejected");
        CHK(test_read_file(vault_path, after, sizeof(after), &after_len) == 0 &&
                after_len == before_len &&
                memcmp(after, before, before_len) == 0,
            "rejected legacy unlock leaves vault unchanged");

        rc = cmd_list(vault_path, pass_path);
        CHK(rc != 0, "legacy list is rejected");
        CHK(test_read_file(vault_path, after, sizeof(after), &after_len) == 0 &&
                after_len == before_len &&
                memcmp(after, before, before_len) == 0,
            "rejected legacy list leaves vault unchanged");
    }

    remove(vault_path);
    remove(pass_path);
    rmdir(dir);
    return 0;
}

int cv_unit_cli_write_lock_failure(void)
{
    char dir[] = "/tmp/opencode/cv-write-XXXXXX";
    char vault_path[512];
    char pass_path[512];
    unsigned char before[4096];
    unsigned char after[4096];
    size_t before_len = 0;
    size_t after_len = 0;
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(pass_path, sizeof(pass_path), "%s/pass", dir);
    CHK(test_write_file(pass_path, (const unsigned char *)"write-pass\n",
                        11, 0600) == 0,
        "write pass file");

    cv_test_agent_set_lock_mode(1);
    rc = cmd_init(vault_path, pass_path, 0, NULL);
    CHK(rc != 0, "init fails when agent cannot be stopped");
    {
        struct stat st;
        CHK(lstat(vault_path, &st) != 0,
            "failed init leaves no vault file");
    }

    cv_test_agent_set_lock_mode(3);
    rc = cmd_init(vault_path, pass_path, 0, NULL);
    CHK(rc == 0, "init succeeds when agent stop succeeds");
    CHK(test_read_file(vault_path, before, sizeof(before), &before_len) == 0 &&
            memcmp(before, "VALLETTY", 8) == 0 && before_len > 56,
        "init writes v5 vault");
    CHK(before[8] == 0 && before[9] == 0 && before[10] == 0 &&
            before[11] == 5 && before[12] == 0 && before[13] == 0 &&
            before[14] == 0 && before[15] == 18 && before[16] == 0 &&
            before[17] == 0 && before[18] == 0 && before[19] == 8 &&
            before[20] == 0 && before[21] == 0 && before[22] == 0 &&
            before[23] == 1,
        "init writes default v5 logN/r/p header");

    {
        int pipefd[2];
        int saved_stdin = dup(STDIN_FILENO);
        char *set_args[] = {"--url", "https://example.com", "--username",
                            "alice", "--password-stdin"};

        CHK(saved_stdin >= 0 && pipe(pipefd) == 0, "create stdin pipe");
        CHK(test_write_all_fd(pipefd[1], (const unsigned char *)"secret\n",
                              7) == 0,
            "write set password to pipe");
        close(pipefd[1]);
        CHK(dup2(pipefd[0], STDIN_FILENO) >= 0, "redirect stdin");
        close(pipefd[0]);
        cv_test_agent_set_lock_mode(1);
        rc = cmd_set(vault_path, pass_path, 5, set_args);
        (void)dup2(saved_stdin, STDIN_FILENO);
        close(saved_stdin);
        CHK(rc != 0, "set fails when running agent cannot be stopped");
        CHK(test_read_file(vault_path, after, sizeof(after), &after_len) == 0 &&
                after_len == before_len &&
                memcmp(after, before, before_len) == 0,
            "failed set leaves vault unchanged");
    }

    cv_test_agent_set_lock_mode(0);
    remove(vault_path);
    remove(pass_path);
    rmdir(dir);
    return 0;
}

int cv_unit_cli_init_scrypt_override(void)
{
    char dir[] = "/tmp/opencode/cv-initlog-XXXXXX";
    char vault_path[512];
    char pass_path[512];
    unsigned char header[64];
    size_t header_len = 0;
    char *init_args[] = {"--scrypt-log-n", "11"};
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(pass_path, sizeof(pass_path), "%s/pass", dir);
    CHK(test_write_file(pass_path, (const unsigned char *)"write-pass\n",
                        11, 0600) == 0,
        "write override pass file");
    cv_test_agent_set_lock_mode(0);
    rc = cmd_init(vault_path, pass_path, 2, init_args);
    CHK(rc == 0, "init --scrypt-log-n 11 succeeds");
    CHK(test_read_file(vault_path, header, sizeof(header), &header_len) == 0 &&
            header_len > 56 && memcmp(header, "VALLETTY", 8) == 0 &&
            header[11] == 5 && header[15] == 11 && header[19] == 8 &&
            header[23] == 1,
        "init --scrypt-log-n stores requested logN");
    {
        int pipefd[2];
        int saved_stdin = dup(STDIN_FILENO);
        char *set_args[] = {"--url", "https://example.com", "--username",
                            "alice", "--password-stdin"};

        CHK(saved_stdin >= 0 && pipe(pipefd) == 0, "create override stdin pipe");
        CHK(test_write_all_fd(pipefd[1], (const unsigned char *)"secret\n",
                              7) == 0,
            "write override set password");
        close(pipefd[1]);
        CHK(dup2(pipefd[0], STDIN_FILENO) >= 0, "redirect override stdin");
        close(pipefd[0]);
        rc = cmd_set(vault_path, pass_path, 5, set_args);
        (void)dup2(saved_stdin, STDIN_FILENO);
        close(saved_stdin);
        CHK(rc == 0, "set succeeds on custom-logn vault");
        CHK(test_read_file(vault_path, header, sizeof(header), &header_len) ==
                    0 &&
                header_len > 56 && memcmp(header, "VALLETTY", 8) == 0 &&
                header[15] == 11 && header[19] == 8 && header[23] == 1,
            "write reuses stored logN/r/p");
    }
    remove(vault_path);
    remove(pass_path);
    rmdir(dir);
    return 0;
}

static int test_path_is_regular(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int test_path_absent(const char *path)
{
    struct stat st;

    return lstat(path, &st) != 0 && errno == ENOENT;
}

static int test_read_stored_age_password(const char *vault_path,
                                         const char *vault_pass,
                                         const char *age_path, char *out,
                                         size_t out_size)
{
    cv_vault *vault = NULL;
    cv_entry entry;
    char err[256];
    int wrong = 0;
    long index;
    int rc = -1;

    if (out_size == 0) {
        return -1;
    }
    out[0] = '\0';
    if (open_vault_read_status(vault_path, vault_pass, &vault, &wrong, err,
                               sizeof(err)) != 0) {
        return -1;
    }
    if (build_file_entry(age_path, &entry, err, sizeof(err)) == 0) {
        index = cv_vault_find(vault, &entry);
        if (index >= 0 &&
            strlen(vault->entries[index].password) < out_size) {
            strcpy(out, vault->entries[index].password);
            rc = 0;
        }
    }
    cv_vault_clear(vault);
    free(vault);
    return rc;
}

static int test_valid_base64url_32(const char *text)
{
    size_t len = strlen(text);

    if (len != 43) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)text[i];

        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return 0;
        }
    }
    return 1;
}

int cv_unit_cli_enc_removes_after_store(void)
{
    char dir[] = "/tmp/opencode/cv-enc-rm-XXXXXX";
    char vault_path[512];
    char pass_path[512];
    char src_path[512];
    char age_path[512];
    char fail_src[512];
    char fail_age[512];
    char failrm_src[512];
    char failrm_age[512];
    char link_path[512];
    char real_src[512];
    char real_dir[512];
    char link_dir[512];
    char linked_src[512];
    char linked_age[512];
    char stored_pw[128];
    unsigned char vault_before[4096];
    unsigned char vault_after[4096];
    size_t vault_before_len = 0;
    size_t vault_after_len = 0;
    char *enc_args[] = {"--scrypt-log-n", "8", src_path};
    char *dec_args[] = {age_path};
    char *dec_force_args[] = {"--force", failrm_age};
    char *fail_args[] = {"--scrypt-log-n", "8", fail_src};
    char *failrm_args[] = {"--scrypt-log-n", "8", failrm_src};
    char *link_args[] = {"--scrypt-log-n", "8", link_path};
    char *linked_args[] = {"--scrypt-log-n", "8", linked_src};
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(pass_path, sizeof(pass_path), "%s/pass", dir);
    snprintf(src_path, sizeof(src_path), "%s/.env", dir);
    snprintf(age_path, sizeof(age_path), "%s.age", src_path);
    snprintf(fail_src, sizeof(fail_src), "%s/fail.env", dir);
    snprintf(fail_age, sizeof(fail_age), "%s.age", fail_src);
    snprintf(failrm_src, sizeof(failrm_src), "%s/failrm.env", dir);
    snprintf(failrm_age, sizeof(failrm_age), "%s.age", failrm_src);
    snprintf(link_path, sizeof(link_path), "%s/link.env", dir);
    snprintf(real_src, sizeof(real_src), "%s/real.env", dir);
    snprintf(real_dir, sizeof(real_dir), "%s/realdir", dir);
    snprintf(link_dir, sizeof(link_dir), "%s/linkdir", dir);
    snprintf(linked_src, sizeof(linked_src), "%s/.env", link_dir);
    snprintf(linked_age, sizeof(linked_age), "%s/.env.age", real_dir);

    CHK(test_write_file(pass_path, (const unsigned char *)"vault-pass\n", 11,
                        0600) == 0,
        "write vault passphrase file");
    CHK(setenv("XDG_RUNTIME_DIR", dir, 1) == 0, "set runtime dir");
    cv_test_agent_set_lock_mode(2);
    CHK(cmd_init(vault_path, pass_path, 0, NULL) == 0, "init vault");

    CHK(test_write_file(src_path, (const unsigned char *)"A=1\n", 4, 0600) == 0,
        "write plaintext env");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue enc vault prompt");
    rc = cmd_enc(vault_path, 3, enc_args);
    CHK(cv_test_prompt_remaining() == 0, "enc consumes all prompts");
    CHK(strstr(test_prompt_last, "Vault Passphrase") != NULL,
        "enc prompts for the vault passphrase");
    cv_test_prompt_end();
    CHK(rc == 0, "enc with generated password succeeds");
    CHK(test_path_absent(src_path), "enc removes source after store");
    CHK(test_path_is_regular(age_path), "enc writes age file");
    CHK(test_read_stored_age_password(vault_path, "vault-pass", age_path,
                                      stored_pw, sizeof(stored_pw)) == 0 &&
            test_valid_base64url_32(stored_pw),
        "enc stores a 43-char base64url age password");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0, "queue dec prompt");
    rc = cmd_dec(vault_path, 1, dec_args);
    CHK(cv_test_prompt_remaining() == 0, "dec consumes vault prompt");
    CHK(strstr(test_prompt_last, "Vault Passphrase") != NULL,
        "dec prompts for the vault passphrase");
    cv_test_prompt_end();
    CHK(rc == 0, "dec with stored key succeeds");
    CHK(test_path_is_regular(age_path), "dec keeps age file");
    CHK(test_path_is_regular(src_path), "dec writes plaintext file");

    remove(age_path);
    CHK(test_read_file(vault_path, vault_before, sizeof(vault_before),
                       &vault_before_len) == 0,
        "read vault before existing-entry enc");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue enc prompt for existing key");
    rc = cmd_enc(vault_path, 3, enc_args);
    CHK(cv_test_prompt_remaining() == 0,
        "existing entry needs no age prompt");
    cv_test_prompt_end();
    CHK(rc == 0, "enc with existing vault key succeeds");
    CHK(test_path_absent(src_path), "existing vault key removes source");
    CHK(test_path_is_regular(age_path), "existing vault key writes age");
    CHK(test_read_file(vault_path, vault_after, sizeof(vault_after),
                       &vault_after_len) == 0 &&
            vault_after_len == vault_before_len &&
            memcmp(vault_before, vault_after, vault_before_len) == 0,
        "existing entry reuse does not rewrite the vault");

    remove(age_path);
    CHK(test_write_file(src_path, (const unsigned char *)"F=6\n", 4, 0600) == 0,
        "write retry-vault-passphrase source");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("wrong-vault-pass") == 0 &&
            cv_test_prompt_push("vault-pass") == 0,
        "queue wrong then correct vault passphrase prompts");
    rc = cmd_enc(vault_path, 3, enc_args);
    CHK(cv_test_prompt_remaining() == 0,
        "wrong vault passphrase re-prompts and consumes both answers");
    cv_test_prompt_end();
    CHK(rc == 0, "enc retries after wrong vault passphrase");
    CHK(test_path_absent(src_path), "retry with correct passphrase removes source");
    CHK(test_path_is_regular(age_path),
        "retry with correct passphrase writes age file");

    CHK(test_write_file(fail_src, (const unsigned char *)"B=2\n", 4, 0600) ==
            0,
        "write store-failure source");
    CHK(test_read_file(vault_path, vault_before, sizeof(vault_before),
                       &vault_before_len) == 0,
        "read vault before store failure");
    cv_test_agent_set_lock_mode(1);
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue store-failure prompt");
    rc = cmd_enc(vault_path, 3, fail_args);
    CHK(cv_test_prompt_remaining() == 0, "store-failure prompts consumed");
    cv_test_prompt_end();
    cv_test_agent_set_lock_mode(2);
    CHK(rc != 0, "vault store failure returns nonzero");
    CHK(test_path_is_regular(fail_src), "store failure keeps source");
    CHK(test_path_absent(fail_age), "store failure writes no age file");
    CHK(test_read_file(vault_path, vault_after, sizeof(vault_after),
                       &vault_after_len) == 0 &&
            vault_after_len == vault_before_len &&
            memcmp(vault_before, vault_after, vault_before_len) == 0,
        "store failure leaves the vault unchanged");

    CHK(test_write_file(failrm_src, (const unsigned char *)"C=3\n", 4,
                        0600) == 0,
        "write unlink-failure source");
    cv_test_remove_set_fail_path(failrm_src);
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue unlink-failure prompt");
    rc = cmd_enc(vault_path, 3, failrm_args);
    cv_test_remove_set_fail_path(NULL);
    CHK(cv_test_prompt_remaining() == 0, "unlink-failure prompts consumed");
    cv_test_prompt_end();
    CHK(rc != 0, "unlink failure returns nonzero");
    CHK(test_path_is_regular(failrm_src), "unlink failure keeps source");
    CHK(test_path_is_regular(failrm_age), "unlink failure leaves age file");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue dec prompt after unlink failure");
    rc = cmd_dec(vault_path, 2, dec_force_args);
    CHK(cv_test_prompt_remaining() == 0,
        "dec after unlink failure consumes prompt");
    cv_test_prompt_end();
    CHK(rc == 0, "stored vault entry remains valid after unlink failure");

    CHK(test_write_file(real_src, (const unsigned char *)"D=4\n", 4, 0600) ==
            0,
        "write symlink target");
    CHK(symlink(real_src, link_path) == 0, "create symlink input");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0, "queue symlink prompt");
    rc = cmd_enc(vault_path, 3, link_args);
    CHK(cv_test_prompt_remaining() == 1, "symlink input rejected before prompts");
    cv_test_prompt_end();
    CHK(rc != 0, "symlink input is rejected");
    CHK(test_path_is_regular(real_src), "symlink rejection keeps target");
    CHK(lstat(link_path, &(struct stat){0}) == 0, "symlink remains");

    CHK(mkdir(real_dir, 0700) == 0, "create symlinked parent target");
    CHK(symlink(real_dir, link_dir) == 0, "create symlinked parent");
    CHK(test_write_file(linked_src, (const unsigned char *)"E=5\n", 4, 0600) ==
            0,
        "write file via symlinked parent");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue symlinked-parent prompt");
    rc = cmd_enc(vault_path, 3, linked_args);
    CHK(cv_test_prompt_remaining() == 0,
        "symlinked-parent enc consumes prompt");
    cv_test_prompt_end();
    CHK(rc == 0, "symlinked parent is accepted");
    CHK(test_path_absent(linked_src), "symlinked-parent canonical target removed");
    CHK(test_path_is_regular(linked_age), "symlinked-parent age written");
    CHK(lstat(link_dir, &(struct stat){0}) == 0, "symlink dir remains");
    CHK(test_path_is_regular(real_src), "unrelated symlink target remains");
    CHK(lstat(link_path, &(struct stat){0}) == 0, "symlink input remains");

    cv_test_agent_set_lock_mode(0);
    (void)unsetenv("XDG_RUNTIME_DIR");
    remove(age_path);
    remove(fail_src);
    remove(fail_age);
    remove(failrm_src);
    remove(failrm_age);
    remove(real_src);
    remove(link_path);
    remove(linked_age);
    (void)rmdir(real_dir);
    (void)unlink(link_dir);
    remove(vault_path);
    remove(pass_path);
    (void)rmdir(dir);
    return 0;
}

int cv_unit_cli_enc_generated_errors(void)
{
    char dir[] = "/tmp/opencode/cv-enc-gen-XXXXXX";
    char vault_path[512];
    char missing_vault[512];
    char uninit_vault[512];
    char pass_path[512];
    char src_path[512];
    char age_path[512];
    char ro_dir[512];
    char ro_src[512];
    char ro_age[512];
    char stored_before[128];
    char stored_after[128];
    unsigned char vault_before[4096];
    unsigned char vault_after[4096];
    unsigned char vault_after_first[4096];
    unsigned char cipher[32];
    unsigned char plain[32];
    size_t vault_before_len = 0;
    size_t vault_after_len = 0;
    size_t vault_after_first_len = 0;
    size_t cipher_len = 0;
    size_t plain_len = 0;
    char *args[] = {"--scrypt-log-n", "8", src_path};
    char *ro_args[] = {"--scrypt-log-n", "8", "--force", ro_src};
    char *dec_ro_args[] = {"--force", ro_age};
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(missing_vault, sizeof(missing_vault), "%s/missing-vault", dir);
    snprintf(uninit_vault, sizeof(uninit_vault), "%s/uninit-vault", dir);
    snprintf(pass_path, sizeof(pass_path), "%s/pass", dir);
    snprintf(src_path, sizeof(src_path), "%s/generated.env", dir);
    snprintf(age_path, sizeof(age_path), "%s.age", src_path);
    snprintf(ro_dir, sizeof(ro_dir), "%s/readonly", dir);
    snprintf(ro_src, sizeof(ro_src), "%s/ro.env", ro_dir);
    snprintf(ro_age, sizeof(ro_age), "%s.age", ro_src);

    CHK(test_write_file(pass_path, (const unsigned char *)"vault-pass\n", 11,
                        0600) == 0,
        "write generated-errors vault passphrase");
    CHK(setenv("XDG_RUNTIME_DIR", dir, 1) == 0,
        "set generated-errors runtime dir");
    cv_test_agent_set_lock_mode(2);
    CHK(cmd_init(vault_path, pass_path, 0, NULL) == 0,
        "init generated-errors vault");

    CHK(test_write_file(src_path, (const unsigned char *)"G=1\n", 4, 0600) ==
            0,
        "write missing-vault source");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue sentinel prompt for missing vault");
    rc = cmd_enc(missing_vault, 3, args);
    CHK(rc != 0, "default enc requires an existing vault");
    CHK(cv_test_prompt_remaining() == 1,
        "missing vault fails before prompting");
    cv_test_prompt_end();
    CHK(test_path_is_regular(src_path), "missing vault keeps source");
    CHK(test_path_absent(age_path), "missing vault writes no age file");
    CHK(test_path_absent(missing_vault), "missing vault is not created");

    CHK(test_write_file(uninit_vault, (const unsigned char *)"", 0, 0600) ==
            0,
        "write uninitialized vault");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue sentinel prompt for uninitialized vault");
    rc = cmd_enc(uninit_vault, 3, args);
    CHK(rc != 0, "default enc rejects an uninitialized vault");
    CHK(cv_test_prompt_remaining() == 1,
        "uninitialized vault fails before prompting");
    cv_test_prompt_end();
    CHK(test_path_is_regular(src_path), "uninitialized vault keeps source");
    CHK(test_path_absent(age_path),
        "uninitialized vault writes no age file");
    CHK(test_read_file(uninit_vault, vault_after, sizeof(vault_after),
                       &vault_after_len) == 0 &&
            vault_after_len == 0,
        "uninitialized vault remains empty");

    CHK(test_read_file(vault_path, vault_before, sizeof(vault_before),
                       &vault_before_len) == 0,
        "read vault before empty passphrase");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("") == 0, "queue empty vault passphrase");
    rc = cmd_enc(vault_path, 3, args);
    CHK(rc != 0, "default enc rejects an empty vault passphrase");
    CHK(cv_test_prompt_remaining() == 0,
        "empty vault passphrase prompt consumed");
    cv_test_prompt_end();
    CHK(test_path_is_regular(src_path), "empty vault passphrase keeps source");
    CHK(test_path_absent(age_path),
        "empty vault passphrase writes no age file");
    CHK(test_read_file(vault_path, vault_after, sizeof(vault_after),
                       &vault_after_len) == 0 &&
            vault_after_len == vault_before_len &&
            memcmp(vault_before, vault_after, vault_before_len) == 0,
        "empty vault passphrase leaves vault unchanged");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue vault passphrase for RNG failure");
    cv_test_random_set_mode(2);
    rc = cmd_enc(vault_path, 3, args);
    cv_test_random_set_mode(0);
    CHK(rc != 0, "CSPRNG failure fails enc");
    CHK(cv_test_prompt_remaining() == 0,
        "CSPRNG failure prompt consumed");
    cv_test_prompt_end();
    CHK(test_path_is_regular(src_path), "CSPRNG failure keeps source");
    CHK(test_path_absent(age_path), "CSPRNG failure writes no age file");
    CHK(test_read_file(vault_path, vault_after, sizeof(vault_after),
                       &vault_after_len) == 0 &&
            vault_after_len == vault_before_len &&
            memcmp(vault_before, vault_after, vault_before_len) == 0,
        "CSPRNG failure leaves vault unchanged");

    CHK(mkdir(ro_dir, 0700) == 0, "create read-only output directory");
    CHK(test_write_file(ro_src, (const unsigned char *)"R=7\n", 4, 0600) == 0,
        "write age-write-failure source");
    CHK(test_write_file(ro_age, (const unsigned char *)"OLDAGE", 6, 0600) == 0,
        "write existing age output");
    CHK(chmod(ro_dir, 0500) == 0, "make output directory read-only");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue vault passphrase for age-write failure");
    rc = cmd_enc(vault_path, 4, ro_args);
    CHK(rc != 0, "age write failure returns nonzero");
    CHK(cv_test_prompt_remaining() == 0,
        "age write failure prompt consumed");
    cv_test_prompt_end();
    CHK(test_path_is_regular(ro_src), "age write failure keeps source");
    CHK(test_read_file(ro_age, cipher, sizeof(cipher), &cipher_len) == 0 &&
            cipher_len == 6 && memcmp(cipher, "OLDAGE", 6) == 0,
        "age write failure preserves existing age file");
    CHK(test_read_stored_age_password(vault_path, "vault-pass", ro_age,
                                      stored_before,
                                      sizeof(stored_before)) == 0 &&
            test_valid_base64url_32(stored_before),
        "age write failure leaves reusable stored age password");
    CHK(test_read_file(vault_path, vault_after_first,
                       sizeof(vault_after_first),
                       &vault_after_first_len) == 0,
        "read vault after first generated store");
    CHK(chmod(ro_dir, 0700) == 0, "restore output directory mode");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue retry prompt for orphan entry");
    rc = cmd_enc(vault_path, 4, ro_args);
    CHK(rc == 0, "retry reuses orphan vault entry");
    CHK(cv_test_prompt_remaining() == 0, "retry prompt consumed");
    cv_test_prompt_end();
    CHK(test_path_absent(ro_src), "retry removes plaintext after write");
    CHK(test_path_is_regular(ro_age), "retry writes age file");
    CHK(test_read_stored_age_password(vault_path, "vault-pass", ro_age,
                                      stored_after, sizeof(stored_after)) ==
                0 &&
            strcmp(stored_before, stored_after) == 0,
        "retry reuses same generated age password");
    CHK(test_read_file(vault_path, vault_after, sizeof(vault_after),
                       &vault_after_len) == 0 &&
            vault_after_len == vault_after_first_len &&
            memcmp(vault_after_first, vault_after, vault_after_first_len) == 0,
        "retry does not rewrite vault");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue decrypt prompt for retried file");
    rc = cmd_dec(vault_path, 2, dec_ro_args);
    CHK(cv_test_prompt_remaining() == 0, "decrypt prompt consumed");
    cv_test_prompt_end();
    CHK(rc == 0, "retried age file decrypts with stored password");
    CHK(test_read_file(ro_src, plain, sizeof(plain), &plain_len) == 0 &&
            plain_len == 4 && memcmp(plain, "R=7\n", 4) == 0,
        "decrypted retried content matches original");

    cv_test_agent_set_lock_mode(0);
    (void)unsetenv("XDG_RUNTIME_DIR");
    remove(src_path);
    remove(age_path);
    remove(ro_src);
    remove(ro_age);
    remove(uninit_vault);
    remove(vault_path);
    remove(pass_path);
    (void)rmdir(ro_dir);
    (void)rmdir(dir);
    return 0;
}

int cv_unit_cli_age_password_prompts(void)
{
    char dir[] = "/tmp/opencode/cv-age-prompt-XXXXXX";
    char vault_path[512];
    char age_path[512];
    char plain_path[512];
    char err[256] = {0};
    cv_secret_arena arena;
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    const char *pass = "manual-age";
    const char *text = "P=1\n";
    char *dec_args[] = {age_path};
    char *env_args[] = {age_path, "--", "/nonexistent-cv-command"};
    char *edit_args[] = {age_path};
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(age_path, sizeof(age_path), "%s/some.env.age", dir);
    snprintf(plain_path, sizeof(plain_path), "%s/some.env", dir);
    CHK(setenv("XDG_RUNTIME_DIR", dir, 1) == 0,
        "set age-prompt runtime dir");
    cv_test_agent_set_lock_mode(2);
    cv_secret_arena_init(&arena);
    CHK(cv_age_encrypt(&arena, pass, strlen(pass), 8,
                       (const unsigned char *)text, strlen(text), &blob,
                       &blob_len, err, sizeof(err)) == 0,
        "encrypt age file for prompt test");
    CHK(test_write_file(age_path, blob, blob_len, 0600) == 0,
        "write age file for prompt test");
    cv_secret_arena_release(&arena);

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("manual-age") == 0,
        "queue dec manual age password prompt");
    rc = cmd_dec(vault_path, 1, dec_args);
    CHK(cv_test_prompt_remaining() == 0, "dec consumes age password prompt");
    CHK(strstr(test_prompt_last, "Age Password") != NULL &&
            test_prompt_last_confirm[0] == '\0',
        "dec uses single Age Password prompt");
    cv_test_prompt_end();
    CHK(rc == 0, "dec with missing vault prompts age password");
    CHK(test_path_is_regular(plain_path),
        "dec writes plaintext after age password prompt");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("manual-age") == 0,
        "queue env manual age password prompt");
    rc = cmd_env(vault_path, 3, env_args);
    CHK(cv_test_prompt_remaining() == 0, "env consumes age password prompt");
    CHK(strstr(test_prompt_last, "Age Password") != NULL &&
            test_prompt_last_confirm[0] == '\0',
        "env uses single Age Password prompt");
    cv_test_prompt_end();
    CHK(rc != 0, "env fails after prompting for age password");

    CHK(setenv("EDITOR", "/usr/bin/true", 1) == 0 &&
            unsetenv("VISUAL") == 0,
        "set no-op editor for age prompt test");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("manual-age") == 0,
        "queue edit manual age password prompt");
    rc = cmd_edit(vault_path, NULL, 1, edit_args);
    CHK(cv_test_prompt_remaining() == 0, "edit consumes age password prompt");
    CHK(strstr(test_prompt_last, "Age Password") != NULL &&
            test_prompt_last_confirm[0] == '\0',
        "edit uses single Age Password prompt");
    cv_test_prompt_end();
    CHK(rc == 0, "edit with missing vault prompts age password");

    cv_test_agent_set_lock_mode(0);
    (void)unsetenv("EDITOR");
    (void)unsetenv("XDG_RUNTIME_DIR");
    remove(age_path);
    remove(plain_path);
    (void)rmdir(dir);
    return 0;
}

int cv_unit_cli_enc_keep_delete_prompt(void)
{
    char dir[] = "/tmp/opencode/cv-enc-keep-XXXXXX";
    char vault_path[512];
    char pass_path[512];
    char src_del[512];
    char age_del[512];
    char src_keep[512];
    char age_keep[512];
    char src_eof[512];
    char age_eof[512];
    char src_uninit[512];
    char age_uninit[512];
    char src_empty[512];
    char age_empty[512];
    char src_manual[512];
    char age_manual[512];
    char stored[128];
    char before[4096];
    char after[4096];
    size_t before_len = 0;
    size_t after_len = 0;
    char *del_args[] = {"--manual-password", "--scrypt-log-n", "8", src_del};
    char *keep_args[] = {"--manual-password", "--scrypt-log-n", "8",
                         src_keep};
    char *eof_args[] = {"--manual-password", "--scrypt-log-n", "8", src_eof};
    char *uninit_args[] = {"--manual-password", "--scrypt-log-n", "8",
                           src_uninit};
    char *empty_args[] = {"--manual-password", "--scrypt-log-n", "8",
                          src_empty};
    char *manual_args[] = {"--manual-password", "--scrypt-log-n", "8",
                           src_manual};
    char *dec_manual_args[] = {"--manual-password", age_manual};
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(pass_path, sizeof(pass_path), "%s/pass", dir);
    snprintf(src_del, sizeof(src_del), "%s/del.env", dir);
    snprintf(age_del, sizeof(age_del), "%s.age", src_del);
    snprintf(src_keep, sizeof(src_keep), "%s/keep.env", dir);
    snprintf(age_keep, sizeof(age_keep), "%s.age", src_keep);
    snprintf(src_eof, sizeof(src_eof), "%s/eof.env", dir);
    snprintf(age_eof, sizeof(age_eof), "%s.age", src_eof);
    snprintf(src_uninit, sizeof(src_uninit), "%s/uninit.env", dir);
    snprintf(age_uninit, sizeof(age_uninit), "%s.age", src_uninit);
    snprintf(src_empty, sizeof(src_empty), "%s/empty.env", dir);
    snprintf(age_empty, sizeof(age_empty), "%s.age", src_empty);
    snprintf(src_manual, sizeof(src_manual), "%s/manual.env", dir);
    snprintf(age_manual, sizeof(age_manual), "%s.age", src_manual);

    CHK(setenv("XDG_RUNTIME_DIR", dir, 1) == 0, "set runtime dir");
    cv_test_agent_set_lock_mode(2);

    CHK(test_write_file(src_del, (const unsigned char *)"A=1\n", 4, 0600) ==
            0,
        "write delete prompt source");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("age-pass") == 0 &&
            cv_test_prompt_push("maybe") == 0 &&
            cv_test_prompt_push("DeLeTe\r\n") == 0,
        "queue delete retry prompts");
    rc = cmd_enc(vault_path, 4, del_args);
    CHK(cv_test_prompt_remaining() == 0, "delete prompt consumes answers");
    cv_test_prompt_end();
    CHK(rc == 0, "keep/delete prompt accepts case-insensitive delete");
    CHK(test_path_absent(src_del), "delete choice removes source");
    CHK(test_path_is_regular(age_del), "delete choice leaves age file");
    CHK(test_path_absent(vault_path), "missing vault is not created");

    CHK(test_write_file(src_keep, (const unsigned char *)"B=2\n", 4, 0600) ==
            0,
        "write keep prompt source");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("age-pass") == 0 &&
            cv_test_prompt_push("KeEp\r\n") == 0,
        "queue keep prompts");
    rc = cmd_enc(vault_path, 4, keep_args);
    CHK(cv_test_prompt_remaining() == 0, "keep prompt consumes answers");
    cv_test_prompt_end();
    CHK(rc == 0, "keep choice succeeds");
    CHK(test_path_is_regular(src_keep), "keep choice keeps source");
    CHK(test_path_is_regular(age_keep), "keep choice writes age file");
    CHK(test_path_absent(vault_path), "keep choice does not create vault");

    CHK(test_write_file(src_eof, (const unsigned char *)"C=3\n", 4, 0600) ==
            0,
        "write EOF prompt source");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("age-pass") == 0 &&
            cv_test_prompt_push_fail() == 0,
        "queue EOF prompt");
    rc = cmd_enc(vault_path, 4, eof_args);
    CHK(cv_test_prompt_remaining() == 0, "EOF prompt consumes answers");
    cv_test_prompt_end();
    CHK(rc != 0, "EOF prompt fails nonzero");
    CHK(test_path_is_regular(src_eof), "EOF prompt keeps source");
    CHK(test_path_is_regular(age_eof), "EOF prompt leaves age file");
    CHK(test_path_absent(vault_path), "EOF prompt does not create vault");

    CHK(test_write_file(vault_path, (const unsigned char *)"", 0, 0600) == 0,
        "create uninitialized vault file");
    CHK(test_write_file(src_uninit, (const unsigned char *)"E=5\n", 4, 0600) ==
            0,
        "write uninitialized-vault source");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("age-pass") == 0 &&
            cv_test_prompt_push("KEEP\r\n") == 0,
        "queue uninitialized-vault prompts");
    rc = cmd_enc(vault_path, 4, uninit_args);
    CHK(cv_test_prompt_remaining() == 0,
        "uninitialized vault consumes only age and keep prompts");
    cv_test_prompt_end();
    CHK(rc == 0, "uninitialized vault is treated as store-unavailable");
    CHK(test_path_is_regular(src_uninit),
        "uninitialized-vault keep leaves source");
    CHK(test_path_is_regular(age_uninit),
        "uninitialized-vault keep leaves age file");
    CHK(test_read_file(vault_path, (unsigned char *)after, sizeof(after),
                       &after_len) == 0 &&
            after_len == 0,
        "uninitialized vault remains empty");
    remove(vault_path);

    CHK(test_write_file(pass_path, (const unsigned char *)"vault-pass\n", 11,
                        0600) == 0,
        "write empty-skip vault passphrase");
    CHK(cmd_init(vault_path, pass_path, 0, NULL) == 0,
        "init vault for empty passphrase test");
    CHK(test_read_file(vault_path, (unsigned char *)before, sizeof(before),
                       &before_len) == 0,
        "read vault before empty-passphrase enc");
    CHK(test_write_file(src_empty, (const unsigned char *)"D=4\n", 4, 0600) ==
            0,
        "write empty-passphrase source");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("wrong-vault-pass") == 0 &&
            cv_test_prompt_push("") == 0 &&
            cv_test_prompt_push("age-pass") == 0 &&
            cv_test_prompt_push("delete") == 0,
        "queue wrong then empty vault passphrase prompts");
    rc = cmd_enc(vault_path, 4, empty_args);
    CHK(cv_test_prompt_remaining() == 0,
        "wrong then empty vault passphrase consumes prompts");
    cv_test_prompt_end();
    CHK(rc == 0, "empty vault passphrase skips vault after wrong retry");
    CHK(test_path_absent(src_empty), "empty-passphrase delete removes source");
    CHK(test_path_is_regular(age_empty),
        "empty-passphrase delete leaves age file");
    CHK(test_read_file(vault_path, (unsigned char *)after, sizeof(after),
                       &after_len) == 0 &&
            after_len == before_len &&
            memcmp(before, after, before_len) == 0,
        "empty vault passphrase leaves vault unchanged");

    CHK(test_write_file(src_manual, (const unsigned char *)"M=9\n", 4, 0600) ==
            0,
        "write manual-password source");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0 &&
            cv_test_prompt_push("age-pass") == 0,
        "queue manual-password prompts");
    rc = cmd_enc(vault_path, 4, manual_args);
    CHK(cv_test_prompt_remaining() == 0,
        "manual-password with vault consumes prompts");
    CHK(strstr(test_prompt_last, "Age Password") != NULL &&
            strstr(test_prompt_last_confirm, "Confirm Age Password") != NULL,
        "manual-password uses age password labels");
    cv_test_prompt_end();
    CHK(rc == 0, "manual-password with vault succeeds");
    CHK(test_path_is_regular(age_manual), "manual-password writes age file");
    CHK(test_path_absent(src_manual), "manual-password removes source");
    CHK(test_read_stored_age_password(vault_path, "vault-pass", age_manual,
                                      stored, sizeof(stored)) == 0 &&
            strcmp(stored, "age-pass") == 0,
        "manual-password stores entered age password");

    CHK(test_write_file(src_manual, (const unsigned char *)"N=8\n", 4, 0600) ==
            0,
        "write manual existing-entry source");
    remove(age_manual);
    CHK(test_read_file(vault_path, (unsigned char *)before, sizeof(before),
                       &before_len) == 0,
        "read vault before manual existing-entry enc");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("vault-pass") == 0,
        "queue manual existing-entry prompt");
    rc = cmd_enc(vault_path, 4, manual_args);
    CHK(cv_test_prompt_remaining() == 0,
        "manual existing entry consumes only vault prompt");
    cv_test_prompt_end();
    CHK(rc == 0, "manual existing entry succeeds");
    CHK(test_path_is_regular(age_manual),
        "manual existing entry writes age file");
    CHK(test_path_absent(src_manual), "manual existing entry removes source");
    CHK(test_read_file(vault_path, (unsigned char *)after, sizeof(after),
                       &after_len) == 0 &&
            after_len == before_len &&
            memcmp(before, after, before_len) == 0,
        "manual existing entry does not rewrite vault");

    cv_test_prompt_reset();
    rc = cmd_dec(vault_path, 2, dec_manual_args);
    cv_test_prompt_end();
    CHK(rc != 0, "dec rejects --manual-password");

    cv_test_agent_set_lock_mode(0);
    (void)unsetenv("XDG_RUNTIME_DIR");
    remove(age_del);
    remove(src_keep);
    remove(age_keep);
    remove(src_eof);
    remove(age_eof);
    remove(src_uninit);
    remove(age_uninit);
    remove(age_empty);
    remove(age_manual);
    remove(src_manual);
    remove(vault_path);
    remove(pass_path);
    (void)rmdir(dir);
    return 0;
}

static int test_write_editor_script(const char *path, const char *content)
{
    char buf[2048];
    int n = snprintf(buf, sizeof(buf),
                     "#!/bin/sh\ncat > \"$1\" <<'EOF'\n%sEOF\n", content);

    if (n < 0 || (size_t)n >= sizeof(buf)) {
        return -1;
    }
    return test_write_file(path, (const unsigned char *)buf, (size_t)n, 0700);
}

int cv_unit_cli_vault_edit(void)
{
    char dir[] = "/tmp/opencode/cv-vault-edit-XXXXXX";
    char vault_path[512];
    char pass_path[512];
    char script_path[512];
    char age_path[512];
    char lock_path[544];
    char err[256] = {0};
    char *init_args[] = {"--scrypt-log-n", "8"};
    char *edit_args[] = {"--vault", vault_path};
    char *age_args[] = {age_path};
    char *short_args[] = {"--vault"};
    const char *entry_text =
        "vault 1\n"
        "entry\n"
        "protocol=https\n"
        "host=example.com\n"
        "path=repo\n"
        "username=alice\n"
        "password=new-secret\n";
    const char *changed_text =
        "vault 1\n"
        "entry\n"
        "protocol=https\n"
        "host=example.com\n"
        "path=repo\n"
        "username=alice\n"
        "password=changed-again\n";
    unsigned char before[4096];
    unsigned char after[4096];
    size_t before_len = 0;
    size_t after_len = 0;
    cv_vault loaded;
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(pass_path, sizeof(pass_path), "%s/pass", dir);
    snprintf(script_path, sizeof(script_path), "%s/editor.sh", dir);
    snprintf(age_path, sizeof(age_path), "%s/values.env.age", dir);
    snprintf(lock_path, sizeof(lock_path), "%s.lock", vault_path);
    CHK(test_write_file(pass_path, (const unsigned char *)"vault-pass\n", 11,
                        0600) == 0,
        "write edit vault pass file");
    CHK(setenv("EDITOR", script_path, 1) == 0 && unsetenv("VISUAL") == 0,
        "set editor environment");
    cv_test_agent_set_lock_mode(2);
    CHK(cmd_init(vault_path, pass_path, 2, init_args) == 0,
        "init vault for edit");

    CHK(test_write_editor_script(script_path, entry_text) == 0,
        "write editor script for entry");

    CHK(unsetenv("EDITOR") == 0 && unsetenv("VISUAL") == 0,
        "clear editor environment for preflight");
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("unused-vault-pass") == 0,
        "queue unused vault edit passphrase");
    rc = cmd_edit(vault_path, NULL, 2, edit_args);
    CHK(rc != 0, "edit --vault fails without editor");
    CHK(cv_test_prompt_remaining() == 1,
        "edit --vault checks editor before passphrase prompt");
    cv_test_prompt_end();
    {
        cv_secret_arena arena;
        unsigned char *blob = NULL;
        size_t blob_len = 0;
        cv_secret_arena_init(&arena);
        CHK(cv_age_encrypt(&arena, "age-pass", 8, 8,
                           (const unsigned char *)"A=1\n", 4, &blob,
                           &blob_len, err, sizeof(err)) == 0,
            "encrypt edit age fixture");
        CHK(test_write_file(age_path, blob, blob_len, 0600) == 0,
            "write edit age fixture");
        cv_secret_arena_release(&arena);
    }
    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("unused-age-pass") == 0,
        "queue unused age edit passphrase");
    rc = cmd_edit(vault_path, NULL, 1, age_args);
    CHK(rc != 0, "edit age fails without editor");
    CHK(cv_test_prompt_remaining() == 1,
        "edit age checks editor before passphrase prompt");
    cv_test_prompt_end();
    CHK(setenv("EDITOR", script_path, 1) == 0,
        "restore edit editor after preflight");

    rc = cmd_edit(vault_path, pass_path, 2, edit_args);
    CHK(rc == 0, "edit --vault writes edited vault");
    memset(&loaded, 0, sizeof(loaded));
    CHK(cv_vault_load(vault_path, "vault-pass", 10, &loaded, err,
                      sizeof(err)) == 0 &&
            loaded.count == 1 &&
            strcmp(loaded.entries[0].protocol, "https") == 0 &&
            strcmp(loaded.entries[0].host, "example.com") == 0 &&
            strcmp(loaded.entries[0].path, "repo") == 0 &&
            strcmp(loaded.entries[0].username, "alice") == 0 &&
            strcmp(loaded.entries[0].password, "new-secret") == 0,
        "edited vault decrypts with new entry");
    cv_vault_clear(&loaded);

    CHK(cmd_edit(vault_path, pass_path, 1, short_args) != 0,
        "edit --vault without file is rejected");
    cv_test_agent_set_lock_mode(2);
    CHK(test_read_file(vault_path, before, sizeof(before), &before_len) == 0,
        "read vault before unchanged edit");
    CHK(setenv("EDITOR", "/usr/bin/true", 1) == 0, "set no-op editor");
    cv_test_agent_set_lock_mode(1);
    CHK(cmd_edit(vault_path, pass_path, 2, edit_args) == 0,
        "unchanged edit succeeds without stopping agent");
    CHK(test_read_file(vault_path, after, sizeof(after), &after_len) == 0 &&
            after_len == before_len &&
            memcmp(before, after, before_len) == 0,
        "unchanged edit leaves vault untouched");

    cv_test_agent_set_lock_mode(2);
    CHK(setenv("EDITOR", script_path, 1) == 0, "restore edit script");
    CHK(test_write_editor_script(script_path, "not a vault\n") == 0,
        "write invalid editor script output");
    CHK(cmd_edit(vault_path, pass_path, 2, edit_args) != 0,
        "invalid vault plaintext is rejected");
    CHK(test_read_file(vault_path, after, sizeof(after), &after_len) == 0 &&
            after_len == before_len &&
            memcmp(before, after, before_len) == 0,
        "invalid edit leaves vault unchanged");

    CHK(test_write_editor_script(script_path, changed_text) == 0,
        "write changed editor script output");
    cv_test_agent_set_lock_mode(1);
    CHK(cmd_edit(vault_path, pass_path, 2, edit_args) != 0,
        "changed edit fails when agent cannot be stopped");
    CHK(test_read_file(vault_path, after, sizeof(after), &after_len) == 0 &&
            after_len == before_len &&
            memcmp(before, after, before_len) == 0,
        "failed agent stop leaves vault unchanged");

    cv_test_agent_set_lock_mode(0);
    (void)unsetenv("EDITOR");
    (void)unsetenv("VISUAL");
    (void)remove(script_path);
    (void)remove(age_path);
    (void)remove(lock_path);
    (void)remove(vault_path);
    (void)remove(pass_path);
    (void)rmdir(dir);
    return 0;
}

int cv_unit_cli_prompt_retry_commands(void)
{
    char dir[] = "/tmp/opencode/cv-retry-XXXXXX";
    char vault_path[512];
    char pass_path[512];
    char wrong_pass_path[512];
    char init_vault_path[512];
    char init_lock_path[544];
    char init_skip_path[512];
    char *edit_args[2];
    char *init_args[] = {"--scrypt-log-n", "8"};
    char *set_args[] = {"--url", "https://example.com", "--username", "alice"};
    cv_vault loaded;
    char err[256] = {0};
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(vault_path, sizeof(vault_path), "%s/vault", dir);
    snprintf(pass_path, sizeof(pass_path), "%s/pass", dir);
    snprintf(wrong_pass_path, sizeof(wrong_pass_path), "%s/wrong", dir);
    snprintf(init_vault_path, sizeof(init_vault_path), "%s/init-vault", dir);
    snprintf(init_lock_path, sizeof(init_lock_path), "%s.lock",
             init_vault_path);
    snprintf(init_skip_path, sizeof(init_skip_path), "%s/init-skip", dir);
    edit_args[0] = "--vault";
    edit_args[1] = vault_path;

    CHK(test_write_file(pass_path, (const unsigned char *)"vault-pass\n", 11,
                        0600) == 0,
        "write retry vault pass file");
    CHK(test_write_file(wrong_pass_path, (const unsigned char *)"bad-pass\n",
                        9, 0600) == 0,
        "write wrong retry pass file");
    (void)unsetenv("VALLETTY_PASSPHRASE");
    cv_test_agent_set_lock_mode(2);
    cv_test_agent_set_capture_mode(2);
    cv_test_agent_set_start_mode(2);
    CHK(cmd_init(vault_path, pass_path, 0, NULL) == 0,
        "init vault for prompt retry");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("wrong-vault-pass") == 0 &&
            cv_test_prompt_push("vault-pass") == 0,
        "queue list wrong then correct prompts");
    rc = cmd_list(vault_path, NULL);
    CHK(cv_test_prompt_remaining() == 0,
        "list wrong passphrase consumes retry prompts");
    cv_test_prompt_end();
    CHK(rc == 0, "list retries after wrong vault passphrase");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("wrong-vault-pass") == 0 &&
            cv_test_prompt_push("vault-pass") == 0,
        "queue edit wrong then correct prompts");
    CHK(setenv("EDITOR", "/usr/bin/true", 1) == 0 && unsetenv("VISUAL") == 0,
        "set no-op editor for retry");
    rc = cmd_edit(vault_path, NULL, 2, edit_args);
    CHK(cv_test_prompt_remaining() == 0,
        "edit wrong passphrase consumes retry prompts");
    cv_test_prompt_end();
    CHK(rc == 0, "edit retries after wrong vault passphrase");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("wrong-vault-pass") == 0 &&
            cv_test_prompt_push("vault-pass") == 0,
        "queue unlock wrong then correct prompts");
    rc = cmd_unlock(vault_path, NULL, 0, NULL);
    CHK(cv_test_prompt_remaining() == 0,
        "unlock wrong passphrase consumes retry prompts");
    cv_test_prompt_end();
    CHK(rc == 0, "unlock retries after wrong vault passphrase");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("first-pass") == 0 &&
            cv_test_prompt_push("second-pass") == 0 &&
            cv_test_prompt_push("init-pass") == 0 &&
            cv_test_prompt_push("init-pass") == 0,
        "queue init mismatch then matching prompts");
    rc = cmd_init(init_vault_path, NULL, 2, init_args);
    CHK(cv_test_prompt_remaining() == 0,
        "init confirmation mismatch consumes retry prompts");
    cv_test_prompt_end();
    CHK(rc == 0, "init retries after confirmation mismatch");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("wrong-vault-pass") == 0 &&
            cv_test_prompt_push("") == 0,
        "queue list wrong then empty prompts");
    rc = cmd_list(vault_path, NULL);
    CHK(cv_test_prompt_remaining() == 0,
        "list wrong then empty consumes prompts");
    cv_test_prompt_end();
    CHK(rc == 0, "list empty passphrase skips vault after wrong retry");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("") == 0, "queue unlock empty prompt");
    rc = cmd_unlock(vault_path, NULL, 0, NULL);
    CHK(cv_test_prompt_remaining() == 0, "unlock empty consumes prompt");
    cv_test_prompt_end();
    CHK(rc == 0, "unlock empty passphrase skips vault");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("") == 0, "queue edit empty prompt");
    rc = cmd_edit(vault_path, NULL, 2, edit_args);
    CHK(cv_test_prompt_remaining() == 0, "edit empty consumes prompt");
    cv_test_prompt_end();
    CHK(rc == 0, "edit empty passphrase skips vault");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("") == 0, "queue init empty prompt");
    rc = cmd_init(init_skip_path, NULL, 2, init_args);
    CHK(cv_test_prompt_remaining() == 0,
        "init empty consumes prompt without confirmation");
    cv_test_prompt_end();
    CHK(rc == 0, "init empty passphrase skips vault");
    CHK(test_path_absent(init_skip_path), "init skip creates no vault");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("first-secret") == 0 &&
            cv_test_prompt_push("second-secret") == 0 &&
            cv_test_prompt_push("secret") == 0 &&
            cv_test_prompt_push("secret") == 0,
        "queue set password mismatch then matching prompts");
    rc = cmd_set(vault_path, pass_path, 4, set_args);
    CHK(cv_test_prompt_remaining() == 0,
        "set password mismatch consumes retry prompts");
    cv_test_prompt_end();
    CHK(rc == 0, "set retries after credential password mismatch");
    memset(&loaded, 0, sizeof(loaded));
    CHK(cv_vault_load(vault_path, "vault-pass", 10, &loaded, err,
                      sizeof(err)) == 0 &&
            loaded.count == 1 &&
            strcmp(loaded.entries[0].password, "secret") == 0,
        "set stores matching credential password");
    cv_vault_clear(&loaded);

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("") == 0, "queue empty set password prompt");
    rc = cmd_set(vault_path, pass_path, 4, set_args);
    CHK(cv_test_prompt_remaining() == 0,
        "set empty password consumes prompt");
    cv_test_prompt_end();
    CHK(rc != 0, "set empty password stops with error");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("secret") == 0 &&
            cv_test_prompt_push("") == 0,
        "queue empty set confirmation prompt");
    rc = cmd_set(vault_path, pass_path, 4, set_args);
    CHK(cv_test_prompt_remaining() == 0,
        "set empty confirmation consumes prompts");
    cv_test_prompt_end();
    CHK(rc != 0, "set empty confirmation stops with error");

    cv_test_prompt_reset();
    CHK(cv_test_prompt_push("should-not-prompt") == 0,
        "queue unused explicit-source prompt");
    rc = cmd_list(vault_path, wrong_pass_path);
    CHK(cv_test_prompt_remaining() == 1,
        "explicit wrong passphrase does not prompt again");
    cv_test_prompt_end();
    CHK(rc != 0, "explicit wrong passphrase still fails");

    cv_test_agent_set_start_mode(0);
    cv_test_agent_set_capture_mode(0);
    cv_test_agent_set_lock_mode(0);
    (void)unsetenv("EDITOR");
    (void)unsetenv("VISUAL");
    (void)remove(vault_path);
    (void)remove(pass_path);
    (void)remove(wrong_pass_path);
    (void)remove(init_vault_path);
    (void)remove(init_lock_path);
    (void)rmdir(dir);
    return 0;
}

int cv_unit_cli_request_context_output(void)
{
    cv_entry entry;
    char out[2048];
    char line[4096];
    char err[256] = {0};
    int saved_fd = -1;
    FILE *tmp;

    memset(&entry, 0, sizeof(entry));
    memcpy(entry.protocol, "https", 6);
    memcpy(entry.host, "example.com", 12);
    memcpy(entry.path, "repo", 5);
    memcpy(entry.username, "alice", 6);
    memcpy(entry.password, "SECRET-TOKEN-9f3a", 18);

    tmp = tmpfile();
    CHK(tmp != NULL, "context stderr temp file");
    CHK(capture_stderr_begin(tmp, &saved_fd) == 0, "capture context stderr");
    print_request_context("get", &entry, NULL);
    capture_stderr_end(tmp, saved_fd, out, sizeof(out));
    fclose(tmp);
    CHK(strcmp(out, "valletty: get: PROTOCOL=https "
                     "URL=https://example.com/repo USER=alice\n") == 0,
        "agent response prints request context");
    memset(out, 0, sizeof(out));
    tmp = tmpfile();
    CHK(tmp != NULL, "granted user stderr temp file");
    CHK(capture_stderr_begin(tmp, &saved_fd) == 0,
        "capture granted user stderr");
    print_request_context("get", &entry, "bob");
    capture_stderr_end(tmp, saved_fd, out, sizeof(out));
    fclose(tmp);
    CHK(strcmp(out, "valletty: get: PROTOCOL=https "
                     "URL=https://example.com/repo USER=bob\n") == 0,
        "agent response uses granted username with request URL");
    CHK(strstr(out, "SECRET-TOKEN-9f3a") == NULL,
        "request context omits password");

    build_prompt(line, sizeof(line), "get", "Vault Passphrase", &entry);
    CHK(strcmp(line, "valletty: get: PROTOCOL=https "
                     "URL=https://example.com/repo USER=alice: "
                     "Vault Passphrase: ") == 0,
        "password prompt includes request context");
    build_prompt(line, sizeof(line), "init", "Vault Passphrase", NULL);
    CHK(strcmp(line, "valletty: init: Vault Passphrase: ") == 0,
        "prompt without context keeps existing format");

    memset(entry.username, 0, sizeof(entry.username));
    build_prompt(line, sizeof(line), "get", "Vault Passphrase", &entry);
    CHK(strcmp(line, "valletty: get: PROTOCOL=https "
                     "URL=https://example.com/repo: "
                     "Vault Passphrase: ") == 0,
        "password prompt omits empty username");

    memset(&entry, 0, sizeof(entry));
    memcpy(entry.protocol, "file", 5);
    memcpy(entry.path, "/tmp/secret.env", 16);
    tmp = tmpfile();
    CHK(tmp != NULL, "file context stderr temp file");
    CHK(capture_stderr_begin(tmp, &saved_fd) == 0,
        "capture file context stderr");
    print_request_context("env", &entry, "env");
    capture_stderr_end(tmp, saved_fd, out, sizeof(out));
    fclose(tmp);
    CHK(strcmp(out, "valletty: env: PROTOCOL=file "
                     "URL=file:///tmp/secret.env\n") == 0,
        "env response prints file context without user");
    build_prompt(line, sizeof(line), "env", "Vault Passphrase", &entry);
    CHK(strcmp(line, "valletty: env: PROTOCOL=file "
                     "URL=file:///tmp/secret.env: "
                     "Vault Passphrase: ") == 0,
        "env prompt omits user for file protocol");

    memset(&entry, 0, sizeof(entry));
    entry.password[0] = '\0';
    (void)err;
    return 0;
}

#endif

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/un.h>
#if defined(__linux__)
#include <sys/xattr.h>
#endif

int cv_unit_cli_posix_stale_socket(void)
{
    char dir[] = "/tmp/opencode/cv-run-XXXXXX";
    char agent_dir[512];
    char sock_path[512];
    char err[256] = {0};
    struct sockaddr_un addr;
    int fd;
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    CHK(setenv("XDG_RUNTIME_DIR", dir, 1) == 0, "set XDG_RUNTIME_DIR");
    snprintf(agent_dir, sizeof(agent_dir), "%s/valletty", dir);
    snprintf(sock_path, sizeof(sock_path), "%s/agent.sock", agent_dir);

    CHK(cv_agent_lock(err, sizeof(err)) == 0,
        "lock with no agent succeeds");
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHK(fd >= 0, "create stale unix socket");
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    CHK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0,
        "bind stale unix socket");
    close(fd);
    CHK(chmod(sock_path, 0600) == 0, "chmod stale socket");
    err[0] = '\0';
    rc = cv_agent_lock(err, sizeof(err));
    CHK(rc == 0, "lock recovers verified stale socket as no-agent");
    {
        struct stat st;
        CHK(lstat(sock_path, &st) != 0 && errno == ENOENT,
            "stale socket removed");
    }
    CHK(unsetenv("XDG_RUNTIME_DIR") == 0, "unset XDG_RUNTIME_DIR");
    (void)remove(sock_path);
    (void)rmdir(agent_dir);
    (void)rmdir(dir);
    return 0;
}

int cv_unit_cli_posix_file_privacy(void)
{
    char dir[] = "/tmp/opencode/cv-priv-XXXXXX";
    char file_path[512];
    char link_path[512];
    char err[256] = {0};
    char out[128] = {0};
    int fd;
    int is_private = 0;
    int rc;

    if (mkdtemp(dir) == NULL) {
        return 1;
    }
    (void)chmod(dir, 0700);
    snprintf(file_path, sizeof(file_path), "%s/pass", dir);
    fd = open(file_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHK(fd >= 0, "create private file");
    CHK(write(fd, "secret\n", 7) == 7, "write private file");
    close(fd);
    CHK(chmod(file_path, 0600) == 0, "chmod private file");
    fd = cv_open_read_safe(file_path);
    CHK(fd >= 0, "open private file safely");
    CHK(cv_fd_mode_private(fd, &is_private) == 0 && is_private,
        "private file accepted");
    close(fd);
    CHK(cv_validate_parent_dir(file_path, err, sizeof(err)) == 0,
        "valid parent dir accepted");
    CHK(passphrase_from_file(file_path, out, sizeof(out), err,
                             sizeof(err)) == 0 &&
            strcmp(out, "secret") == 0,
        "private passphrase file accepted");

    CHK(chmod(file_path, 0644) == 0, "make file permissive");
    fd = cv_open_read_safe(file_path);
    CHK(fd >= 0, "open permissive file for check");
    CHK(cv_fd_mode_private(fd, &is_private) == 0 && !is_private,
        "group/other readable file rejected");
    close(fd);
    CHK(passphrase_from_file(file_path, out, sizeof(out), err,
                             sizeof(err)) != 0,
        "permissive passphrase file rejected");
    CHK(chmod(file_path, 0600) == 0, "restore private mode");

    snprintf(link_path, sizeof(link_path), "%s/private-dir", dir);
    CHK(mkdir(link_path, 0700) == 0, "create real parent dir");
    {
        char child[600];
        char link[600];
        snprintf(child, sizeof(child), "%s/file", link_path);
        fd = open(child, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        CHK(fd >= 0, "create file in real dir");
        close(fd);
        snprintf(link, sizeof(link), "%s/link-dir", dir);
        CHK(symlink(link_path, link) == 0, "create symlink parent");
        snprintf(child, sizeof(child), "%s/file", link);
        rc = cv_validate_parent_dir(child, err, sizeof(err));
        CHK(rc != 0 && strstr(err, "symlink") != NULL,
            "symlink parent rejected");
        CHK(chmod(link_path, 0777) == 0, "make parent world writable");
        snprintf(child, sizeof(child), "%s/file", link_path);
        rc = cv_validate_parent_dir(child, err, sizeof(err));
        CHK(rc != 0, "world-writable parent rejected");
        CHK(chmod(link_path, 0700) == 0, "restore parent mode");
        (void)unlink(child);
        (void)unlink(link);
        (void)rmdir(link_path);
    }

#if defined(__linux__)
    /* Install a valid permissive POSIX ACL on the file when the filesystem
     * supports system.posix_acl_access. */
    {
        unsigned char acl[28];
        uint32_t ver = 2;
        uint16_t e[4 * 4] = {
            1, 6, 0xffff, 0xffff, /* USER_OBJ rw */
            2, 4, 0, 0,           /* named USER (other) read */
            0x10, 7, 0xfffe, 0xfffe, /* MASK rwx */
            0x20, 1, 0xfffe, 0xfffe, /* OTHER x */
        };
        memcpy(acl, &ver, 4);
        memcpy(acl + 4, e, 16);
        /* It is enough to write a user entry; kernel normalizes ids. Use
         * fsetxattr through the file descriptor. */
        fd = open(file_path, O_RDWR);
        if (fd >= 0) {
            ssize_t xrc = fsetxattr(fd, "system.posix_acl_access", acl, 20, 0);
            if (xrc == 0) {
                CHK(cv_fd_mode_private(fd, &is_private) == 0 && !is_private,
                    "permissive extended ACL rejected");
                (void)fremovexattr(fd, "system.posix_acl_access");
            }
            close(fd);
        }
    }
#endif

    CHK(unsetenv("VALLETTY_PASSPHRASE") == 0,
        "clear passphrase env");
    (void)unlink(file_path);
    (void)rmdir(dir);
    return 0;
}
#endif

int cv_unit_build_version_format(void)
{
    const char *v = CV_BUILD_VERSION;
    const char *dash;
    size_t hash_len;

    CHK(v != NULL && v[0] == 'v', "version starts with v");
    dash = strchr(v + 1, '-');
    CHK(dash != NULL && dash > v + 1, "version has zon version separator");
    if (strncmp(dash + 1, "unknown", 7) == 0) {
        CHK(dash[8] == '\0' || strcmp(dash + 1, "unknown-dirty") == 0,
            "unknown version form");
        return 0;
    }
    for (const char *p = v + 1; p < dash; p++) {
        CHK((*p >= '0' && *p <= '9') || *p == '.', "version numeric");
    }
    hash_len = strlen(dash + 1);
    if (hash_len >= 6 && strcmp(dash + 1 + hash_len - 6, "-dirty") == 0) {
        hash_len -= 6;
    }
    CHK(hash_len == 40, "version includes full 40-hex git hash");
    for (size_t i = 0; i < hash_len; i++) {
        char c = dash[1 + i];
        CHK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'),
            "version hash is lowercase hex");
    }
    return 0;
}

int cv_unit_rng_fallback_and_failure(void)
{
#if defined(__linux__)
    unsigned char buf[32];
    memset(buf, 0, sizeof(buf));
    cv_test_random_set_mode(1);
    CHK(cv_random_bytes(buf, sizeof(buf)) == 0, "urandom fallback succeeds");
    {
        int nonzero = 0;
        for (size_t i = 0; i < sizeof(buf); i++) {
            if (buf[i] != 0) {
                nonzero = 1;
            }
        }
        CHK(nonzero, "urandom fallback returns bytes");
    }
    cv_test_random_set_mode(2);
    CHK(cv_random_bytes(buf, sizeof(buf)) != 0, "RNG failure fails closed");
    cv_test_random_set_mode(0);
    CHK(cv_random_bytes(buf, sizeof(buf)) == 0, "normal getrandom succeeds");
#endif
    return 0;
}
