/* In-process unit tests for the pure vault, crypto, credential, and agent
 * protocol modules. Each function returns 0 on success and 1 on failure.
 * File, process, pty, and socket behavior stays in the CLI suites. */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/vault.c"

#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#else
#include <windows.h>
#include <sddl.h>
int cv_test_win_verify_pipe_server(HANDLE pipe, int mode,
                                   const cv_win_identity *override_identity,
                                   DWORD *server_pid_out, char *err,
                                   size_t err_size);
int cv_test_win_peer_identity_ok(const cv_win_identity *peer,
                                 const cv_win_identity *daemon,
                                 int shell_grant);
#endif

#include "age.h"
#include "agent_core.h"
#include "credential.h"
#include "crypto.h"
#include "env_block.h"
#include "envfile.h"
#include "pathkey.h"
#include "platform.h"
#include "secure.h"

#define CHECK(cond, msg)                                                    \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "inmemory line %d: %s\n", __LINE__, msg);       \
            return 1;                                                       \
        }                                                                   \
    } while (0)

static int contains_bytes(const unsigned char *haystack, size_t haystack_len,
                          const unsigned char *needle, size_t needle_len)
{
    if (needle_len == 0) {
        return 1;
    }
    if (haystack_len < needle_len) {
        return 0;
    }
    for (size_t i = 0; i + needle_len <= haystack_len; i++) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int memlock_error(const char *err)
{
    if (err == NULL) {
        return 0;
    }
    return strstr(err, "RLIMIT_MEMLOCK") != NULL ||
           strstr(err, "working-set") != NULL ||
           strstr(err, "mlock") != NULL || strstr(err, "VirtualLock") != NULL;
}

static int set_env_value(const char *name, const char *value)
{
#ifdef _WIN32
    return _putenv_s(name, value == NULL ? "" : value);
#else
    if (value == NULL) {
        return unsetenv(name);
    }
    return setenv(name, value, 1);
#endif
}

static void put_entry(cv_entry *entry, const char *protocol, const char *host,
                      const char *path, const char *username,
                      const char *password)
{
    memset(entry, 0, sizeof(*entry));
    snprintf(entry->protocol, sizeof(entry->protocol), "%s", protocol);
    snprintf(entry->host, sizeof(entry->host), "%s", host);
    snprintf(entry->path, sizeof(entry->path), "%s", path);
    snprintf(entry->username, sizeof(entry->username), "%s", username);
    snprintf(entry->password, sizeof(entry->password), "%s", password);
}

static int setup_memory_vault(cv_vault *vault)
{
    void *entries = NULL;
    char err[128] = {0};

    memset(vault, 0, sizeof(*vault));
    cv_secret_arena_init(&vault->arena);
    if (cv_secret_arena_alloc_fallback(&vault->arena,
                                       sizeof(cv_entry) *
                                           CV_VAULT_MAX_ENTRIES,
                                       &entries, err, sizeof(err)) != 0) {
        return -1;
    }
    memset(entries, 0, sizeof(cv_entry) * CV_VAULT_MAX_ENTRIES);
    vault->entries = (cv_entry *)entries;
    vault->format_version = 5;
    return 0;
}

int cv_unit_parse_url_and_normalize(void)
{
    cv_entry e;
    char err[256] = {0};
    char out[1024] = {0};

    put_entry(&e, "x", "x", "x", "x", "x");
    CHECK(cv_parse_url("https://EXAMPLE.COM/vibe/", &e, err, sizeof(err)) == 0,
          "parse valid url");
    CHECK(strcmp(e.protocol, "https") == 0, "protocol normalized");
    CHECK(strcmp(e.host, "example.com") == 0, "host normalized");
    CHECK(strcmp(e.path, "vibe") == 0, "path trailing slash trimmed");
    CHECK(e.username[0] == '\0' && e.password[0] == '\0',
          "url carries no secret fields");

    CHECK(cv_parse_url("https://host", &e, err, sizeof(err)) == 0,
          "host-only url");
    CHECK(e.path[0] == '\0', "host-only url path empty");

    const struct {
        const char *url;
        const char *needle;
    } invalid[] = {
        {"not-a-url", "missing scheme"},
        {"https://user@host/path", "host"},
        {"https://host/path?query=1", "query or fragment"},
        {"https://host/path#frag", "query or fragment"},
        {"https:///path", "host"},
        {"https://host/pa th", "whitespace or control"},
        {"https://host/vibe\\repo", "path"},
        {"https://host/vibe/./repo", "path"},
        {"https://host/vibe/../repo", "path"},
        {"https://host/vibe/%2e/repo", "path"},
        {"https://host/vibe/%2E%2E/repo", "path"},
        {"https://host/vibe%2frepo", "path"},
        {"https://host/vibe%5crepo", "path"},
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        memset(&e, 0x5a, sizeof(e));
        memset(err, 0x5a, sizeof(err));
        CHECK(cv_parse_url(invalid[i].url, &e, err, sizeof(err)) != 0,
              "invalid url rejected");
        CHECK(strstr(err, "invalid URL") != NULL,
              "invalid url error text");
        CHECK(strstr(err, invalid[i].needle) != NULL,
              "invalid url error detail");
        CHECK(strstr(err, invalid[i].url) == NULL,
              "invalid url error omits raw url");
        CHECK(e.protocol[0] == '\0' && e.host[0] == '\0' &&
                  e.path[0] == '\0' && e.username[0] == '\0' &&
                  e.password[0] == '\0',
              "failed parse cleans entry");
    }

    const char *token = "dummy-url-token-must-not-leak";
    const char *secret_urls[] = {
        "https://user:dummy-url-token-must-not-leak@host/path",
        "https://host/path?token=dummy-url-token-must-not-leak",
        "https://host/path#dummy-url-token-must-not-leak",
        "https://host/dummy-url-token-must-not-leak/../secret",
        "not-a-url-dummy-url-token-must-not-leak",
    };
    for (size_t i = 0; i < sizeof(secret_urls) / sizeof(secret_urls[0]);
         i++) {
        CHECK(cv_parse_url(secret_urls[i], &e, err, sizeof(err)) != 0,
              "secret url rejected");
        CHECK(strstr(err, token) == NULL, "url error redacts token");
        CHECK(strstr(err, secret_urls[i]) == NULL,
              "url error omits raw input");
    }

    CHECK(cv_normalize_protocol("HTTPS", out, sizeof(out)) == 0 &&
              strcmp(out, "https") == 0,
          "protocol lowercased");
    CHECK(cv_normalize_protocol("ht/tp", out, sizeof(out)) != 0,
          "protocol rejects slash");
    CHECK(cv_normalize_host("Example.COM", out, sizeof(out)) == 0 &&
              strcmp(out, "example.com") == 0,
          "host lowercased");
    CHECK(cv_normalize_host("a@b", out, sizeof(out)) != 0,
          "host rejects userinfo");
    CHECK(cv_normalize_host("a/b", out, sizeof(out)) != 0,
          "host rejects slash");
    CHECK(cv_normalize_path("/vibe/", out, sizeof(out)) == 0 &&
              strcmp(out, "vibe") == 0,
          "path slashes trimmed");
    CHECK(cv_normalize_path_span("/a/b/", 5, out, sizeof(out)) == 0 &&
              strcmp(out, "a/b") == 0,
          "span path normalized");

    const char *unsafe_paths[] = {
        "vibe/./repo",
        "vibe/../repo",
        "vibe/.",
        "vibe/..",
        "vibe/%2e/repo",
        "vibe/%2E%2E/repo",
        "vibe/.%2e/repo",
        "vibe/%2e%2e/repo",
        "vibe%2frepo",
        "vibe%2Frepo",
        "vibe%5crepo",
        "vibe%5Crepo",
        "vibe\\repo",
        "vibe/..\\other",
        "vibe\\..",
    };
    for (size_t i = 0; i < sizeof(unsafe_paths) / sizeof(unsafe_paths[0]);
         i++) {
        CHECK(cv_normalize_path(unsafe_paths[i], out, sizeof(out)) != 0,
              "unsafe path rejected");
    }

    CHECK(cv_field_clean("plain value") == 1, "field clean accepts spaces");
    CHECK(cv_field_clean("bad\nvalue") == 0, "field clean rejects LF");
    CHECK(cv_field_clean("bad\rvalue") == 0, "field clean rejects CR");
    return 0;
}

int cv_unit_matching_and_selection(void)
{
    cv_vault v;
    cv_entry request;
    long index = -1;

    CHECK(setup_memory_vault(&v) == 0, "memory vault setup");
    cv_entry *x = &v.entries[v.count++];
    put_entry(x, "https", "example.com", "", "alice", "pw0");
    x = &v.entries[v.count++];
    put_entry(x, "https", "example.com", "vibe", "bob", "pw1");
    x = &v.entries[v.count++];
    put_entry(x, "https", "gitlab.com", "team/repo", "carol", "pw2");
    x = &v.entries[v.count++];
    put_entry(x, "https", "example.com", "vibe", "dave", "pw3");

    CHECK(cv_path_matches("", "anything") == 1, "empty path matches all");
    CHECK(cv_path_matches("vibe", "vibe") == 1, "exact path matches");
    CHECK(cv_path_matches("vibe", "vibe/sub") == 1, "segment prefix matches");
    CHECK(cv_path_matches("vibe", "vibes") == 0, "non-segment prefix fails");
    CHECK(cv_path_matches("vibe/", "vibe/sub") == 0, "path is exact stored");

    put_entry(&request, "https", "example.com", "vibe", "", "");
    CHECK(cv_vault_select_match(&v, &request, &index) == -1,
          "equal path different usernames is ambiguous");
    put_entry(&request, "https", "example.com", "vibe", "dave", "");
    CHECK(cv_vault_select_match(&v, &request, &index) == 0 && index == 3,
          "username selects entry");
    put_entry(&request, "https", "example.com", "vibe/sub", "", "");
    CHECK(cv_vault_select_match(&v, &request, &index) == -1,
          "longest path tie remains ambiguous");
    put_entry(&request, "https", "example.com", "other", "", "");
    CHECK(cv_vault_select_match(&v, &request, &index) == 0 && index == 0,
          "host default matches");
    put_entry(&request, "https", "example.com", "", "", "");
    CHECK(cv_vault_select_match(&v, &request, &index) == 0 && index == 0,
          "empty request path matches host entry");
    put_entry(&request, "https", "example.com", "vibes", "", "");
    CHECK(cv_vault_select_match(&v, &request, &index) == 0 && index == 0,
          "non-segment path falls back to host entry");
    put_entry(&request, "https", "gitlab.com", "team/repo/sub", "carol",
              "");
    CHECK(cv_vault_select_match(&v, &request, &index) == 0 && index == 2,
          "path specific overrides host");
    put_entry(&request, "https", "gitlab.com", "team/repo", "frank", "");
    CHECK(cv_vault_select_match(&v, &request, &index) == 1,
          "username mismatch reports no match");
    put_entry(&request, "https", "missing.com", "x", "", "");
    CHECK(cv_vault_select_match(&v, &request, &index) == 1,
          "unknown host reports no match");

    CHECK(cv_vault_find(&v, &v.entries[1]) == 1, "find exact key");
    cv_entry replacement;
    put_entry(&replacement, "https", "example.com", "vibe", "bob", "new-pw");
    CHECK(cv_vault_put(&v, &replacement) == 0, "put replaces same key");
    CHECK(v.count == 4, "replace keeps count");
    CHECK(strcmp(v.entries[1].password, "new-pw") == 0,
          "replace updates password");
    cv_entry added;
    put_entry(&added, "https", "example.com", "repo", "grace", "p");
    CHECK(cv_vault_put(&v, &added) == 0 && v.count == 5, "put inserts entry");
    cv_vault_remove_at(&v, 4);
    CHECK(v.count == 4 && v.entries[4].protocol[0] == '\0',
          "remove clears last entry");
    cv_vault_clear(&v);
    return 0;
}

int cv_unit_git_input_parse(void)
{
    cv_secret_arena arena;
    cv_entry *entry = NULL;
    char err[256] = {0};
    const char *input =
        "protocol=HTTPS\r\n"
        "host=Example.COM\r\n"
        "path=/team/repo/\r\n"
        "username=alice smith\r\n"
        "password=secret with spaces\r\n"
        "unknown=ignored\r\n"
        "\r\n";

    cv_secret_arena_init(&arena);
    CHECK(cv_git_read_mem_arena((const unsigned char *)input, strlen(input),
                                &arena, &entry, err, sizeof(err)) == 0,
          "parse git input");
    CHECK(strcmp(entry->protocol, "https") == 0, "git input protocol");
    CHECK(strcmp(entry->host, "example.com") == 0, "git input host");
    CHECK(strcmp(entry->path, "team/repo") == 0, "git input path");
    CHECK(strcmp(entry->username, "alice smith") == 0,
          "git input username preserves spaces");
    CHECK(strcmp(entry->password, "secret with spaces") == 0,
          "git input password preserves spaces");
    cv_secret_arena_release(&arena);
    entry = NULL;

    const char *missing_host = "protocol=https\nusername=alice\n\n";
    cv_secret_arena_init(&arena);
    CHECK(cv_git_read_mem_arena((const unsigned char *)missing_host,
                                strlen(missing_host), &arena, &entry, err,
                                sizeof(err)) != 0 &&
              entry == NULL,
          "git input requires host");

    const char *file_empty_host =
        "protocol=file\nhost=\npath=/home/a/.env.age\nusername=env\n\n";
    CHECK(cv_git_read_mem_arena((const unsigned char *)file_empty_host,
                                strlen(file_empty_host), &arena, &entry,
                                err, sizeof(err)) == 0 &&
              entry != NULL && entry->protocol[0] != '\0' &&
              strcmp(entry->protocol, "file") == 0 &&
              entry->host[0] == '\0' &&
              strcmp(entry->path, "/home/a/.env.age") == 0,
          "git input accepts empty host for file protocol");
    cv_secret_arena_release(&arena);
    entry = NULL;

    const char *https_empty_host = "protocol=https\nhost=\n\n";
    cv_secret_arena_init(&arena);
    CHECK(cv_git_read_mem_arena((const unsigned char *)https_empty_host,
                                strlen(https_empty_host), &arena, &entry,
                                err, sizeof(err)) != 0 &&
              entry == NULL,
          "git input rejects empty host for non-file protocol");
    cv_secret_arena_release(&arena);
    entry = NULL;

    const char *bad_path = "protocol=https\nhost=h\npath=../x\n\n";
    CHECK(cv_git_read_mem_arena((const unsigned char *)bad_path,
                                strlen(bad_path), &arena, &entry, err,
                                sizeof(err)) != 0,
          "git input rejects unsafe path");

    const unsigned char with_nul[] =
        "protocol=https\nhost=h\nusername=alice\0bob\n\n";
    CHECK(cv_git_read_mem_arena(with_nul, sizeof(with_nul) - 1, &arena,
                                &entry, err, sizeof(err)) != 0,
          "git input rejects NUL");

    const char const_cr[] = "protocol=https\nhost=h\nusername=alice\rbob\n\n";
    CHECK(cv_git_read_mem_arena((const unsigned char *)const_cr,
                                strlen(const_cr), &arena, &entry, err,
                                sizeof(err)) != 0,
          "git input rejects embedded CR");

    static unsigned char long_input[9000];
    memset(long_input, 'a', sizeof(long_input));
    long_input[sizeof(long_input) - 1] = '\n';
    CHECK(cv_git_read_mem_arena(long_input, sizeof(long_input), &arena,
                                &entry, err, sizeof(err)) != 0 &&
              strstr(err, "too long") != NULL,
          "git input rejects overlong line");
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_helper_state(void)
{
    cv_secret_arena arena;
    cv_git_input *input = NULL;
    cv_entry request;
    cv_entry changed;
    cv_helper_state_input states;
    char *token = NULL;
    char *token2 = NULL;
    char *no_match = NULL;
    char *empty_no_match = NULL;
    char bad[CV_HELPER_STATE_MAX];
    char err[256] = {0};
    const char *raw =
        "protocol=HTTPS\n"
        "host=Example.COM\n"
        "path=/Team/Repo/\n"
        "username=alice smith\n"
        "capability[]=other\n"
        "capability[]=state\n"
        "state[]=other.token\n"
        "state[]=vlh1.m.deadbeef\n"
        "state[]=broken\n"
        "unknown=ignored\n"
        "\n";

    cv_secret_arena_init(&arena);
    CHECK(cv_git_read_mem_arena_input((const unsigned char *)raw,
                                      strlen(raw), &arena, &input, err,
                                      sizeof(err)) == 0 &&
              input != NULL,
          "parse extended git input");
    CHECK(strcmp(input->entry.protocol, "https") == 0 &&
              strcmp(input->entry.host, "example.com") == 0 &&
              strcmp(input->entry.path, "Team/Repo") == 0 &&
              strcmp(input->entry.username, "alice smith") == 0,
          "extended input still normalizes entry");
    CHECK(input->helper.state_capable == 1, "state capability captured");
    CHECK(input->helper.state_count == 3, "all state values captured");
    CHECK(strcmp(input->helper.states[0], "other.token") == 0 &&
              strcmp(input->helper.states[1], "vlh1.m.deadbeef") == 0 &&
              strcmp(input->helper.states[2], "broken") == 0,
          "state values in order");
    cv_secret_arena_release(&arena);
    cv_secret_arena_init(&arena);

    const char *other_cap =
        "protocol=https\nhost=example.com\ncapability[]=other\n\n";
    CHECK(cv_git_read_mem_arena_input((const unsigned char *)other_cap,
                                      strlen(other_cap), &arena, &input, err,
                                      sizeof(err)) == 0 &&
              input->helper.state_capable == 0 &&
              input->helper.state_count == 0,
          "other capability ignored");

    put_entry(&request, "https", "example.com", "Team/Repo", "alice smith",
              "secret pw");
    CHECK(cv_helper_state_format(&arena, &request, "alice smith", 1,
                                 "secret pw", &token, err, sizeof(err)) == 0 &&
              token != NULL && strlen(token) < CV_HELPER_STATE_MAX &&
              strncmp(token, "vlh1.m.", 7) == 0,
          "format matched token");
    CHECK(strstr(token, "secret pw") == NULL &&
              strstr(token, "alice smith") == NULL &&
              strstr(token, "correct horse") == NULL,
          "token has no plaintext credential");
    CHECK(cv_helper_state_format(&arena, &request, "alice smith", 1,
                                 "secret pw", &token2, err, sizeof(err)) == 0 &&
              token2 != NULL && strcmp(token, token2) != 0,
          "matched token salt is fresh");

    memset(&states, 0, sizeof(states));
    states.state_capable = 1;
    states.state_count = 1;
    snprintf(states.states[0], sizeof(states.states[0]), "%s", token);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 1,
          "matching matched token is a no-op");
    states.state_capable = 0;
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "matched state token without negotiation is ignored");
    states.state_capable = 1;

    changed = request;
    snprintf(changed.password, sizeof(changed.password), "%s", "other pw");
    CHECK(cv_helper_state_store_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "changed password is not a no-op");
    changed = request;
    snprintf(changed.username, sizeof(changed.username), "%s", "other user");
    CHECK(cv_helper_state_store_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "changed username is not a no-op");
    changed = request;
    snprintf(changed.path, sizeof(changed.path), "%s", "Team/Repo/sub");
    CHECK(cv_helper_state_store_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "changed path context is not a no-op");
    changed = request;
    snprintf(changed.host, sizeof(changed.host), "%s", "other.example.com");
    CHECK(cv_helper_state_store_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "changed host context is not a no-op");

    CHECK(cv_helper_state_format(&arena, &request, "alice smith", 0, NULL,
                                 &no_match, err, sizeof(err)) == 0 &&
              no_match != NULL && strncmp(no_match, "vlh1.n.", 7) == 0,
          "format no-match token");
    snprintf(states.states[0], sizeof(states.states[0]), "%s", no_match);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "no-match token never skips store");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 1,
          "matching named no-match token skips erase");
    states.state_capable = 0;
    CHECK(cv_helper_state_erase_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "no-match state token without negotiation is ignored");
    states.state_capable = 1;
    changed = request;
    snprintf(changed.username, sizeof(changed.username), "%s", "other user");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "named no-match token falls back for another erase username");
    changed = request;
    changed.username[0] = '\0';
    CHECK(cv_helper_state_erase_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "named no-match token falls back for empty erase username");
    changed = request;
    snprintf(changed.path, sizeof(changed.path), "%s", "Team/Repo/sub");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "erase no-match token rejects another path context");
    changed = request;
    snprintf(changed.host, sizeof(changed.host), "%s", "other.example.com");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "erase no-match token rejects another host context");
    changed = request;
    snprintf(changed.protocol, sizeof(changed.protocol), "%s", "http");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "erase no-match token rejects another protocol context");

    snprintf(states.states[0], sizeof(states.states[0]), "%s", token);
    CHECK(cv_helper_state_erase_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "matched token never skips erase");
    snprintf(states.states[0], sizeof(states.states[0]), "%s", no_match);
    changed = request;
    snprintf(changed.password, sizeof(changed.password), "%s", "ignored");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 1,
          "erase ignores password for no-match token");

    CHECK(cv_helper_state_format(&arena, &request, "", 0, NULL,
                                 &empty_no_match, err, sizeof(err)) == 0 &&
              empty_no_match != NULL &&
              empty_no_match[strlen(empty_no_match) - 1] == '.',
          "empty no-match username is canonical");
    snprintf(states.states[0], sizeof(states.states[0]), "%s",
             empty_no_match);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "empty no-match token never skips store");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 1,
          "empty no-match token skips erase");
    changed = request;
    snprintf(changed.username, sizeof(changed.username), "%s", "any user");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 1,
          "empty no-match token covers any erase username");
    changed = request;
    snprintf(changed.path, sizeof(changed.path), "%s", "Team/Repo/sub");
    CHECK(cv_helper_state_erase_noop(&arena, &states, &changed, err,
                                     sizeof(err)) == 0,
          "empty no-match token still binds erase context");

    snprintf(bad, sizeof(bad), "%s", token);
    bad[0] = 'x';
    snprintf(states.states[0], sizeof(states.states[0]), "%s", bad);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "wrong prefix rejected");
    snprintf(bad, sizeof(bad), "cvh1.%s", token + 5);
    snprintf(states.states[0], sizeof(states.states[0]), "%s", bad);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "legacy cvh1 token prefix rejected");
    snprintf(bad, sizeof(bad), "vlh1.M.%s", token + 7);
    snprintf(states.states[0], sizeof(states.states[0]), "%s", bad);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "uppercase mode rejected");
    snprintf(bad, sizeof(bad), "%s.00", token);
    snprintf(states.states[0], sizeof(states.states[0]), "%s", bad);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "trailing token data rejected");
    snprintf(bad, sizeof(bad), "%s", token);
    bad[strlen(bad) - 1] = '\0';
    snprintf(states.states[0], sizeof(states.states[0]), "%s", bad);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 0,
          "truncated token rejected");

    memset(&states, 0, sizeof(states));
    states.state_capable = 1;
    states.state_count = 3;
    snprintf(states.states[0], sizeof(states.states[0]), "%s", "other.token");
    snprintf(states.states[1], sizeof(states.states[1]), "%s",
             "vlh1.m.deadbeef");
    snprintf(states.states[2], sizeof(states.states[2]), "%s", token);
    CHECK(cv_helper_state_store_noop(&arena, &states, &request, err,
                                     sizeof(err)) == 1,
          "valid token among ignored states matches");

    const char *bad_path =
        "protocol=https\nhost=example.com\npath=../bad\n"
        "capability[]=state\nstate[]=vlh1.m.deadbeef\n\n";
    input = NULL;
    CHECK(cv_git_read_mem_arena_input((const unsigned char *)bad_path,
                                      strlen(bad_path), &arena, &input, err,
                                      sizeof(err)) != 0 &&
              input == NULL,
          "malformed input fails before state fast path");

    {
        cv_secret_arena nested;
        char *fresh = NULL;

        cv_secret_arena_init(&nested);
        cv_secret_arena_fail_alloc_after(0);
        CHECK(cv_helper_state_format(&nested, &request, "alice smith", 1,
                                     "secret pw", &fresh, err,
                                     sizeof(err)) != 0 &&
                  fresh == NULL && cv_secret_arena_used(&nested) == 0,
              "helper state format failure releases arena slots");
        cv_secret_arena_fail_alloc_after(-1);
        for (int fail = 0; fail < 8; fail++) {
            int noop;
            cv_secret_arena_fail_alloc_after(fail);
            noop = cv_helper_state_store_noop(&nested, &states, &request, err,
                                              sizeof(err));
            cv_secret_arena_fail_alloc_after(-1);
            CHECK(cv_secret_arena_used(&nested) == 0 &&
                      (noop == -1 || noop == 1),
                  "helper state store check releases arena slots on failure");
        }
        cv_secret_arena_release(&nested);
    }

    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_erase_token_selection(void)
{
    cv_secret_arena arena;
    cv_vault vault;
    cv_entry request;
    cv_entry e;
    cv_helper_state_input states;
    char *token = NULL;
    char err[256] = {0};
    long index = -1;
    int rc;

    cv_secret_arena_init(&arena);
    CHECK(setup_memory_vault(&vault) == 0, "erase token vault setup");
    put_entry(&request, "https", "example.com", "vibe/sub", "alice", "");
    put_entry(&e, "https", "example.com", "vibe", "alice", "oldpw");
    CHECK(cv_vault_put(&vault, &e) == 0, "put original shorter entry");
    put_entry(&e, "https", "example.com", "vibe/sub", "alice", "newpw");
    CHECK(cv_vault_put(&vault, &e) == 0, "put newer longer entry");
    CHECK(cv_helper_state_format(&arena, &request, "alice", 1, "oldpw",
                                 &token, err, sizeof(err)) == 0 &&
              token != NULL,
          "format matched erase token");
    memset(&states, 0, sizeof(states));
    states.state_capable = 1;
    states.state_count = 1;
    snprintf(states.states[0], sizeof(states.states[0]), "%s", token);
    rc = cv_helper_state_erase_lookup(&arena, &states, &request, &vault,
                                      &index, err, sizeof(err));
    CHECK(rc == 1 && index == 0,
          "matched erase selects original entry not newer longer path");

    /* Changed password for the selected identity refuses instead of erasing
     * a different entry. */
    snprintf(vault.entries[0].password, sizeof(vault.entries[0].password),
             "%s", "changedpw");
    index = -1;
    rc = cv_helper_state_erase_lookup(&arena, &states, &request, &vault,
                                      &index, err, sizeof(err));
    CHECK(rc == -1 && index == -1 &&
              strstr(err, "changed since get") != NULL,
          "matched erase refuses when selected credential changed");

    /* If two entries match the token identity/content, refuse ambiguity. */
    snprintf(vault.entries[0].password, sizeof(vault.entries[0].password),
             "%s", "oldpw");
    snprintf(vault.entries[1].password, sizeof(vault.entries[1].password),
             "%s", "oldpw");
    index = -1;
    rc = cv_helper_state_erase_lookup(&arena, &states, &request, &vault,
                                      &index, err, sizeof(err));
    CHECK(rc == -1 && index == -1,
          "matched erase refuses ambiguous same-password entries");

    /* A different request context ignores the matched token (fallback). */
    put_entry(&request, "https", "other.example.com", "vibe/sub", "alice", "");
    index = -1;
    rc = cv_helper_state_erase_lookup(&arena, &states, &request, &vault,
                                      &index, err, sizeof(err));
    CHECK(rc == 0 && index == -1,
          "matched erase token ignores different context");
    states.state_capable = 0;
    rc = cv_helper_state_erase_lookup(&arena, &states, &request, &vault,
                                      &index, err, sizeof(err));
    CHECK(rc == 0, "unnegotiated state token ignored by erase lookup");

    cv_vault_clear(&vault);
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_vault_plaintext_codec(void)
{
    cv_vault v;
    cv_vault parsed;
    char text[8192];
    char err[256] = {0};
    size_t text_len = 0;
    cv_entry e;
    int rc;

    CHECK(setup_memory_vault(&v) == 0, "codec vault setup");
    put_entry(&e, "https", "example.com", "vibe", "alice", "secret");
    CHECK(cv_vault_put(&v, &e) == 0, "codec put entry");
    put_entry(&e, "https", "example.com", "other", "bob", "secret2");
    CHECK(cv_vault_put(&v, &e) == 0, "codec put second entry");
    CHECK(serialize_vault(&v, text, sizeof(text), &text_len) == 0,
          "serialize vault");
    CHECK(text_len > 0 && text[text_len - 1] == '\n',
          "serialized vault ends in newline");
    CHECK(strstr(text, "vault 1\nentry\nprotocol=https\nhost=example.com\n") ==
              text,
          "serialized vault header");
    CHECK(strstr(text, "password=secret") != NULL, "serialized fields");

    memset(&parsed, 0, sizeof(parsed));
    rc = parse_vault(text, text_len, &parsed, err, sizeof(err));
    CHECK(rc == 0 && parsed.count == 2, "parse serialized vault");
    CHECK(strcmp(parsed.entries[0].username, "alice") == 0,
          "parsed username");
    CHECK(strcmp(parsed.entries[1].password, "secret2") == 0,
          "parsed password");
    cv_vault_clear(&parsed);

    const char *normalized =
        "vault 1\nentry\nprotocol=https\nhost=example.com\npath=/foo/\n"
        "username=alice\npassword=secret\n";
    memcpy(text, normalized, strlen(normalized) + 1);
    memset(&parsed, 0, sizeof(parsed));
    CHECK(parse_vault(text, strlen(normalized), &parsed, err, sizeof(err)) ==
              0 &&
              parsed.count == 1,
          "normalize stored path on parse");
    CHECK(strcmp(parsed.entries[0].path, "foo") == 0,
          "path normalized to foo");
    cv_vault_clear(&parsed);

    const char *unsafe =
        "vault 1\nentry\nprotocol=https\nhost=example.com\npath=../x\n"
        "username=alice\npassword=secret\n";
    memcpy(text, unsafe, strlen(unsafe) + 1);
    memset(&parsed, 0, sizeof(parsed));
    CHECK(parse_vault(text, strlen(unsafe), &parsed, err, sizeof(err)) != 0 &&
              strstr(err, "unsafe credential path") != NULL,
          "parse rejects unsafe path");
    CHECK(strstr(err, "secret") == NULL, "unsafe path error hides secret");
    cv_vault_clear(&parsed);

    const char *duplicate =
        "vault 1\nentry\nprotocol=https\nhost=example.com\npath=vibe\n"
        "username=alice\npassword=one\nentry\nprotocol=https\n"
        "host=example.com\npath=vibe\nusername=alice\npassword=two\n";
    memcpy(text, duplicate, strlen(duplicate) + 1);
    memset(&parsed, 0, sizeof(parsed));
    CHECK(parse_vault(text, strlen(duplicate), &parsed, err, sizeof(err)) !=
              0 &&
              strstr(err, "malformed") != NULL,
          "parse rejects duplicate entry");
    cv_vault_clear(&parsed);

    const char *missing_newline =
        "vault 1\nentry\nprotocol=https\nhost=example.com\npath=vibe\n"
        "username=alice\npassword=secret";
    memcpy(text, missing_newline, strlen(missing_newline) + 1);
    memset(&parsed, 0, sizeof(parsed));
    CHECK(parse_vault(text, strlen(missing_newline), &parsed, err,
                      sizeof(err)) != 0 &&
              strstr(err, "malformed") != NULL,
          "parse rejects missing trailing newline");
    cv_vault_clear(&parsed);

    memcpy(text, "vault 2\n", 9);
    memset(&parsed, 0, sizeof(parsed));
    CHECK(parse_vault(text, 8, &parsed, err, sizeof(err)) != 0 &&
              strstr(err, "unsupported vault version") != NULL,
          "parse rejects unknown vault version");
    cv_vault_clear(&parsed);

    memcpy(text, "vault 1\n", 9);
    memset(&parsed, 0, sizeof(parsed));
    CHECK(parse_vault(text, 8, &parsed, err, sizeof(err)) == 0 &&
              parsed.count == 0,
          "parse empty vault");
    cv_vault_clear(&parsed);

    put_entry(&e, "https", "example.com", "bad", "alice", "line\nbreak");
    cv_vault_clear(&v);
    CHECK(setup_memory_vault(&v) == 0, "codec vault setup 2");
    CHECK(cv_vault_put(&v, &e) == 0, "codec put bad field");
    CHECK(serialize_vault(&v, text, sizeof(text), &text_len) != 0,
          "serialize rejects newline field");
    cv_vault_clear(&v);
    return 0;
}

int cv_unit_vault_write_in_memory(const char *pass)
{
    cv_secret_arena arena;
    cv_secret_arena scratch;
    unsigned char salt1[CV_CRYPTO_SALT_LEN];
    unsigned char salt2[CV_CRYPTO_SALT_LEN];
    unsigned char k_enc1[CV_CRYPTO_KEY_LEN];
    unsigned char k_auth1[CV_CRYPTO_AUTH_KEY_LEN];
    unsigned char k_enc2[CV_CRYPTO_KEY_LEN];
    unsigned char k_auth2[CV_CRYPTO_AUTH_KEY_LEN];
    unsigned char *blob1 = NULL;
    unsigned char *blob2 = NULL;
    unsigned char *plain = NULL;
    size_t blob1_len = 0;
    size_t blob2_len = 0;
    size_t plain_len = 0;
    char text[8192];
    size_t text_len = 0;
    char err[256] = {0};
    cv_crypto_info info;
    cv_vault v;
    cv_vault parsed;
    cv_entry a;
    cv_entry b;
    long index;
    size_t plen = strlen(pass);
    int rc;

    memset(&info, 0, sizeof(info));
    memset(&parsed, 0, sizeof(parsed));
    cv_secret_arena_init(&arena);
    cv_secret_arena_init(&scratch);
    for (size_t i = 0; i < sizeof(salt1); i++) {
        salt1[i] = (unsigned char)(0x21 + i);
        salt2[i] = (unsigned char)(0x71 + i);
    }

    CHECK(setup_memory_vault(&v) == 0, "write test vault setup");
    put_entry(&a, "https", "example.com", "vibe", "alice", "first-secret");
    put_entry(&b, "https", "example.com", "other", "bob", "second-secret");
    CHECK(cv_vault_put(&v, &a) == 0, "write test put first entry");

    rc = cv_derive_v5_keys(&arena, pass, plen, salt1, 4, 8, 1, k_enc1,
                           k_auth1, err, sizeof(err));
    if (rc != CV_CRYPTO_OK) {
        int skip = memlock_error(err);
        cv_vault_clear(&v);
        cv_secret_arena_release(&arena);
        cv_secret_arena_release(&scratch);
        return skip ? 2 : 1;
    }
    CHECK(serialize_vault(&v, text, sizeof(text), &text_len) == 0,
          "write test serialize first vault");
    CHECK(cv_encrypt_v5(&arena, k_enc1, k_auth1, salt1, 4, 8, 1,
                        (const unsigned char *)text, text_len, &blob1,
                        &blob1_len, err, sizeof(err)) == CV_CRYPTO_OK,
          "write test encrypt first vault in memory");
    CHECK(blob1 != NULL && blob1_len == CV_CRYPTO_V5_OVERHEAD + text_len,
          "write test first blob size");
    CHECK(memcmp(blob1, "VALLETTY", 8) == 0, "write test v5 magic");
    CHECK(memcmp(blob1 + 24, salt1, sizeof(salt1)) == 0,
          "write test first salt in header");
    CHECK(!contains_bytes(blob1, blob1_len,
                          (const unsigned char *)"first-secret", 12),
          "write test hides first password");

    CHECK(cv_vault_put(&v, &b) == 0, "write test put second entry");
    index = cv_vault_find(&v, &a);
    CHECK(index >= 0, "write test find first entry");
    cv_vault_remove_at(&v, (size_t)index);
    CHECK(v.count == 1 &&
              strcmp(v.entries[0].username, "bob") == 0,
          "write test memory vault updated");

    rc = cv_derive_v5_keys(&arena, pass, plen, salt2, 4, 8, 1, k_enc2,
                           k_auth2, err, sizeof(err));
    CHECK(rc == CV_CRYPTO_OK, "write test derive fresh keys");
    CHECK(memcmp(k_enc1, k_enc2, sizeof(k_enc1)) != 0 &&
              memcmp(k_auth1, k_auth2, sizeof(k_auth1)) != 0,
          "write test fresh salt rotates both keys");
    text_len = 0;
    CHECK(serialize_vault(&v, text, sizeof(text), &text_len) == 0,
          "write test serialize second vault");
    CHECK(cv_encrypt_v5(&arena, k_enc2, k_auth2, salt2, 4, 8, 1,
                        (const unsigned char *)text, text_len, &blob2,
                        &blob2_len, err, sizeof(err)) == CV_CRYPTO_OK,
          "write test encrypt second vault in memory");
    CHECK(blob2 != NULL && blob2_len > 0, "write test second blob exists");
    CHECK(memcmp(blob1 + 24, blob2 + 24, 16) != 0 ||
              memcmp(blob1 + 40, blob2 + 40, 12) != 0,
          "write test fresh salt and nonce");
    CHECK(!contains_bytes(blob2, blob2_len,
                          (const unsigned char *)"second-secret", 13),
          "write test hides second password");

    rc = cv_decrypt(&scratch, pass, plen, blob1, blob1_len, &info, &plain,
                    &plain_len, err, sizeof(err));
    CHECK(rc == CV_CRYPTO_OK && plain != NULL,
          "write test first vault decrypts in process");
    CHECK(parse_vault((char *)plain, plain_len, &parsed, err, sizeof(err)) ==
              0 &&
              parsed.count == 1 &&
              strcmp(parsed.entries[0].username, "alice") == 0 &&
              strcmp(parsed.entries[0].password, "first-secret") == 0,
          "write test first vault parses");
    cv_vault_clear(&parsed);
    cv_secret_arena_release(&scratch);

    cv_secret_arena_init(&scratch);
    plain = NULL;
    plain_len = 0;
    rc = cv_decrypt(&scratch, pass, plen, blob2, blob2_len, &info, &plain,
                    &plain_len, err, sizeof(err));
    CHECK(rc == CV_CRYPTO_OK && plain != NULL,
          "write test second vault decrypts in process");
    CHECK(parse_vault((char *)plain, plain_len, &parsed, err, sizeof(err)) ==
              0 &&
              parsed.count == 1 &&
              strcmp(parsed.entries[0].username, "bob") == 0 &&
              strcmp(parsed.entries[0].password, "second-secret") == 0,
          "write test second vault parses updated entry");
    CHECK(memcmp(info.salt, salt2, sizeof(salt2)) == 0 &&
              memcmp(info.key, k_enc2, sizeof(k_enc2)) == 0 &&
              memcmp(info.auth_key, k_auth2, sizeof(k_auth2)) == 0,
          "write test second vault info matches fresh keys");
    cv_vault_clear(&parsed);
    cv_secret_arena_release(&scratch);

    cv_vault_clear(&v);
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_vault_blob_parse(const unsigned char *blob, size_t blob_len,
                             const char *pass, int *decrypt_rc,
                             int *parse_rc_out, size_t *count_out,
                             char *path, size_t path_size, char *user,
                             size_t user_size, char *password,
                             size_t password_size, char *err,
                             size_t err_size)
{
    cv_secret_arena arena;
    cv_crypto_info info;
    unsigned char *plain = NULL;
    size_t plain_len = 0;
    cv_vault parsed;
    int parse_rc;

    if (blob == NULL || pass == NULL || decrypt_rc == NULL ||
        parse_rc_out == NULL || count_out == NULL) {
        return -1;
    }
    *decrypt_rc = CV_CRYPTO_INTERNAL;
    *parse_rc_out = -1;
    *count_out = 0;
    if (path != NULL && path_size > 0) path[0] = '\0';
    if (user != NULL && user_size > 0) user[0] = '\0';
    if (password != NULL && password_size > 0) password[0] = '\0';
    if (err != NULL && err_size > 0) err[0] = '\0';

    memset(&info, 0, sizeof(info));
    memset(&parsed, 0, sizeof(parsed));
    cv_secret_arena_init(&arena);
    *decrypt_rc = cv_decrypt(&arena, pass, strlen(pass), blob, blob_len,
                             &info, &plain, &plain_len, err, err_size);
    if (*decrypt_rc != CV_CRYPTO_OK) {
        cv_secret_arena_release(&arena);
        return 0;
    }
    parse_rc = parse_vault((char *)plain, plain_len, &parsed, err, err_size);
    *parse_rc_out = parse_rc;
    if (parse_rc == 0) {
        *count_out = parsed.count;
        if (parsed.count > 0) {
            if (path != NULL && path_size > 0)
                snprintf(path, path_size, "%s", parsed.entries[0].path);
            if (user != NULL && user_size > 0)
                snprintf(user, user_size, "%s", parsed.entries[0].username);
            if (password != NULL && password_size > 0)
                snprintf(password, password_size, "%s",
                         parsed.entries[0].password);
        }
    }
    cv_vault_clear(&parsed);
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_crypto_salt_before_decrypt(void)
{
    cv_secret_arena arena;
    unsigned char key[CV_CRYPTO_KEY_LEN];
    unsigned char auth[CV_CRYPTO_AUTH_KEY_LEN];
    unsigned char salt[CV_CRYPTO_SALT_LEN];
    unsigned char wrong_salt[CV_CRYPTO_SALT_LEN];
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    cv_crypto_info info;
    unsigned char *plain = NULL;
    size_t plain_len = 0;
    char err[256] = {0};
    int rc;

    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (unsigned char)(0x10 + i);
    }
    for (size_t i = 0; i < sizeof(auth); i++) {
        auth[i] = (unsigned char)(0x60 + i);
    }
    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)(0x30 + i);
        wrong_salt[i] = (unsigned char)(0x30 + i);
    }
    wrong_salt[0] ^= 0x01;
    cv_secret_arena_init(&arena);
    rc = cv_encrypt_v5(&arena, key, auth, salt, 4, 8, 1,
                       (const unsigned char *)"vault 1\n", 8, &blob,
                       &blob_len, err, sizeof(err));
    if (rc != CV_CRYPTO_OK) {
        cv_secret_arena_release(&arena);
        return memlock_error(err) ? 2 : 1;
    }
    memset(&info, 0, sizeof(info));
    cv_test_crypto_decrypt_reset();
    CHECK(cv_decrypt_v5_key(&arena, key, wrong_salt, blob, blob_len, &info,
                            &plain, &plain_len, err, sizeof(err)) ==
              CV_CRYPTO_AUTH &&
              cv_test_crypto_decrypt_calls() == 0 && plain == NULL &&
              plain_len == 0,
          "salt mismatch rejected before ChaCha decrypt");
    CHECK(cv_decrypt_v5_key(&arena, key, salt, blob, blob_len, &info, &plain,
                            &plain_len, err, sizeof(err)) == CV_CRYPTO_OK &&
              cv_test_crypto_decrypt_calls() == 1 && plain != NULL &&
              plain_len == 8 && memcmp(plain, "vault 1\n", 8) == 0,
          "matching salt decrypts unchanged");
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_crypto_v5_format(void)
{
    cv_secret_arena arena;
    cv_secret_arena scratch;
    unsigned char salt[CV_CRYPTO_SALT_LEN];
    unsigned char wrong_salt[CV_CRYPTO_SALT_LEN];
    unsigned char k_enc[CV_CRYPTO_KEY_LEN];
    unsigned char k_auth[CV_CRYPTO_AUTH_KEY_LEN];
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    unsigned char *plain = NULL;
    size_t plain_len = 0;
    cv_crypto_info info;
    char err[256] = {0};
    const char *pass = "v5-passphrase";
    const char *text = "vault 1\n";
    unsigned int log_n = 10;
    unsigned int r = 8;
    unsigned int p = 1;
    int rc;

    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)(0x70 + i);
        wrong_salt[i] = (unsigned char)(0x70 + i);
    }
    wrong_salt[0] ^= 0x01;
    cv_secret_arena_init(&arena);
    cv_secret_arena_init(&scratch);
    rc = cv_derive_v5_keys(&arena, pass, strlen(pass), salt, log_n, r, p,
                           k_enc, k_auth, err, sizeof(err));
    CHECK(rc == CV_CRYPTO_OK, "derive v5 split keys");
    CHECK(memcmp(k_enc, k_auth, sizeof(k_enc)) != 0,
          "v5 split keys are distinct");
    CHECK(cv_encrypt_v5(&scratch, k_enc, k_auth, salt, log_n, r, p,
                        (const unsigned char *)text, strlen(text), &blob,
                        &blob_len, err, sizeof(err)) == CV_CRYPTO_OK,
          "encrypt v5");
    CHECK(blob_len == CV_CRYPTO_V5_OVERHEAD + strlen(text),
          "v5 blob size");
    CHECK(memcmp(blob, "VALLETTY", 8) == 0, "v5 magic");
    CHECK(blob[8] == 0 && blob[9] == 0 && blob[10] == 0 && blob[11] == 5,
          "v5 version");
    CHECK(blob[12] == 0 && blob[13] == 0 && blob[14] == 0 && blob[15] == 10,
          "v5 logN field");
    CHECK(blob[16] == 0 && blob[19] == 8 && blob[23] == 1,
          "v5 r/p fields");
    memset(&info, 0, sizeof(info));
    rc = cv_decrypt(&scratch, pass, strlen(pass), blob, blob_len, &info,
                    &plain, &plain_len, err, sizeof(err));
    CHECK(rc == CV_CRYPTO_OK && info.version == 5 && info.log_n == 10 &&
              info.r == 8 && info.p == 1 && plain != NULL &&
              plain_len == strlen(text) &&
              memcmp(plain, text, strlen(text)) == 0,
          "v5 decrypts with passphrase");
    CHECK(cv_decrypt(&scratch, "wrong", 5, blob, blob_len, &info, &plain,
                     &plain_len, err, sizeof(err)) == CV_CRYPTO_AUTH,
          "v5 rejects wrong passphrase");
    cv_test_crypto_decrypt_reset();
    CHECK(cv_decrypt_v5_key(&scratch, k_enc, wrong_salt, blob, blob_len,
                            &info, &plain, &plain_len, err, sizeof(err)) ==
                  CV_CRYPTO_AUTH &&
              cv_test_crypto_decrypt_calls() == 0,
          "v5 key decrypt checks salt before decrypt");
    CHECK(cv_decrypt_v5_key(&scratch, k_enc, salt, blob, blob_len, &info,
                            &plain, &plain_len, err, sizeof(err)) ==
                  CV_CRYPTO_OK &&
              info.version == 5 && plain_len == strlen(text) &&
              memcmp(plain, text, strlen(text)) == 0,
          "v5 agent key decrypt");
    {
        unsigned char legacy[CV_CRYPTO_V5_OVERHEAD + 4];
        memset(legacy, 0, sizeof(legacy));
        memcpy(legacy, "GCVAULT4", 8);
        legacy[11] = 4;
        CHECK(cv_decrypt(&scratch, pass, strlen(pass), legacy, sizeof(legacy),
                         &info, &plain, &plain_len, err, sizeof(err)) ==
                  CV_CRYPTO_FORMAT,
              "passphrase decrypt rejects unsupported format");
        CHECK(cv_decrypt_v5_key(&scratch, k_enc, salt, legacy,
                                sizeof(legacy), &info, &plain, &plain_len,
                                err, sizeof(err)) == CV_CRYPTO_FORMAT,
              "agent key decrypt rejects unsupported format");
    }
    {
        unsigned char j1[CV_CRYPTO_KEY_LEN];
        unsigned char j2[CV_CRYPTO_AUTH_KEY_LEN];
        memset(err, 0, sizeof(err));
        CHECK(cv_derive_v5_keys(&arena, pass, strlen(pass), salt, 63, 8, 1,
                                j1, j2, err, sizeof(err)) != CV_CRYPTO_OK &&
                  err[0] != '\0',
              "oversized scrypt logN fails allocation cleanly");
    }
    /* Tampered logN/header tag is rejected. */
    blob[15] = 11;
    CHECK(cv_decrypt(&scratch, pass, strlen(pass), blob, blob_len, &info,
                     &plain, &plain_len, err, sizeof(err)) == CV_CRYPTO_AUTH,
          "v5 header tamper rejected");
    blob[15] = 64;
    CHECK(cv_decrypt(&scratch, pass, strlen(pass), blob, blob_len, &info,
                     &plain, &plain_len, err, sizeof(err)) == CV_CRYPTO_FORMAT,
          "v5 out-of-range logN is invalid format");
    cv_secret_arena_release(&scratch);
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_secure_lock_range(void)
{
    char err[256] = {0};

    cv_test_secure_lock_range_reset();
    CHECK(cv_secure_lock_range(NULL, 0, err, sizeof(err)) != 0,
          "invalid lock range rejected");
#ifndef _WIN32
    {
        long page = sysconf(_SC_PAGESIZE);
        void *mem;

        if (page <= 0) {
            return 1;
        }
        mem = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            return 1;
        }
        memset(mem, 0x5a, (size_t)page);
        if (cv_secure_lock_range(mem, 64, err, sizeof(err)) != 0) {
            int skip = memlock_error(err) ? 2 : 1;
            munmap(mem, (size_t)page);
            return skip;
        }
        CHECK(cv_test_secure_lock_range_calls() >= 1,
              "lock range records call");
        cv_secure_unlock_range(mem, 64);
        munmap(mem, (size_t)page);
    }
#else
    CHECK(cv_secure_lock_range(NULL, 0, err, sizeof(err)) != 0,
          "invalid lock range rejected on Windows");
#endif
    return 0;
}

int cv_unit_stable_lock(void)
{
    cv_secret_arena arena;
    cv_agent_buffer buf;
    cv_agent_protocol conn;
    cv_agent_frame frame;
    uint16_t err_code = 0;
    cv_agent_server server;

    cv_secret_arena_init(&arena);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_stable_lock(&buf) == 0 &&
              buf.len == CV_AGENT_LOCK_MAGIC_LEN &&
              memcmp(buf.data, "VALOCK01", 8) == 0,
          "stable lock magic format");
    CHECK(cv_agent_protocol_starts_stable_lock(&buf) == 1,
          "complete stable lock detected");
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_buffer_append(&buf, "VAL", 3) == 0 &&
              cv_agent_protocol_starts_stable_lock(&buf) == 0,
          "partial stable lock waits for more bytes");
    CHECK(cv_agent_buffer_append(&buf, "OCK01extra", 10) == 0 &&
              cv_agent_protocol_starts_stable_lock(&buf) == 1,
          "stable lock ignores trailing extension bytes");
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_buffer_append(&buf, "VALLPROT", 8) == 0 &&
              cv_agent_protocol_starts_stable_lock(&buf) == -1,
          "protocol frame is not a stable lock");

    memset(&server, 0, sizeof(server));
    memset(&conn, 0, sizeof(conn));
    cv_agent_protocol_init(&conn, &arena, NULL);
    CHECK(cv_agent_protocol_handle_stable_lock(&conn) == 0 &&
              conn.lock_requested == 1 && conn.lock_stable == 1 &&
              conn.phase == CV_AGENT_PHASE_FINAL,
          "stable lock handler requests stop");
    cv_agent_protocol_clear(&conn);

    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_lock(&buf) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              frame.opcode == CV_AGENT_OPCODE_LOCK,
          "legacy protocol lock frame remains accepted");
    cv_agent_buffer_clear(&buf);
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_agent_wire_requests(void)
{
    cv_secret_arena arena;
    cv_agent_request req;
    cv_agent_request parsed;
    cv_agent_buffer buf;
    cv_agent_frame frame;
    cv_agent_field_reader reader;
    const unsigned char *field = NULL;
    size_t field_len = 0;
    uint16_t err_code = 0;
    cv_entry e;
    char err[256] = {0};

    cv_secret_arena_init(&arena);
    put_entry(&e, "https", "example.com", "vibe", "alice smith\twith tab", "pw 5:colon\tfield");
    CHECK(cv_agent_request_copy(&req, CV_AGENT_OP_GET, "/home/alice/vault", &e) ==
              0,
          "copy GET request");
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_request(&buf, &req) == 0, "format GET request");
    CHECK(buf.len >= CV_AGENT_FRAME_HEADER_SIZE && buf.len <= CV_AGENT_WIRE_MAX, "framed GET bounds");
    CHECK(cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                               &frame, &err_code) == 0 &&
              frame.proto_version == CV_AGENT_PROTO_VERSION &&
              frame.opcode == CV_AGENT_OPCODE_GET_REQUEST &&
              frame.flags == 0,
          "canonical GET frame header");
    CHECK(!contains_bytes((const unsigned char *)buf.data, buf.len,
                          (const unsigned char *)"pw 5:colon", 10),
          "GET request carries no password");
    cv_agent_field_reader_init(&reader, frame.payload, frame.payload_len);
    CHECK(cv_agent_field_reader_next(&reader, &field, &field_len) == 1 &&
              field_len == 5 && memcmp(field, "https", 5) == 0,
          "GET field protocol");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(cv_agent_parse_get_request(&frame, &parsed) == 0 &&
              parsed.op == CV_AGENT_OP_GET && parsed.has_vault_path &&
              strcmp(parsed.vault_path, "/home/alice/vault") == 0 &&
              parsed.entry != NULL &&
              strcmp(parsed.entry->protocol, "https") == 0 &&
              strcmp(parsed.entry->host, "example.com") == 0 &&
              strcmp(parsed.entry->path, "vibe") == 0 &&
              strcmp(parsed.entry->username, "alice smith\twith tab") == 0 &&
              parsed.entry->password[0] == '\0',
          "parse GET request roundtrip");
    cv_agent_request_clear(&parsed);

    put_entry(&e, "file", "", "/tmp/dir%20x/.env.age", "env", "");
    CHECK(cv_agent_request_copy(&req, CV_AGENT_OP_GET, "/home/alice/vault",
                                &e) == 0,
          "copy file GET request");
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_request(&buf, &req) == 0,
          "format file GET request with empty host");
    CHECK(cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                               &frame, &err_code) == 0,
          "parse file GET frame");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(cv_agent_parse_get_request(&frame, &parsed) == 0 &&
              parsed.entry != NULL &&
              strcmp(parsed.entry->protocol, "file") == 0 &&
              parsed.entry->host[0] == '\0' &&
              parsed.entry->username[0] == '\0' &&
              strcmp(parsed.entry->path, "/tmp/dir%20x/.env.age") == 0,
          "parse file GET request with empty host");
    cv_agent_request_clear(&parsed);
    cv_agent_buffer_clear(&buf);
    cv_agent_request_clear(&req);

    /* Four-field GET_REQUEST omits the optional vault path. */
    {
        cv_agent_buffer four;
        cv_agent_frame f4;

        cv_agent_buffer_init_arena(&four, CV_AGENT_REQUEST_MAX, &arena);
        CHECK(cv_agent_frame_begin(&four, CV_AGENT_OPCODE_GET_REQUEST) == 0 &&
                  cv_agent_frame_append_field(&four, "https", 5) == 0 &&
                  cv_agent_frame_append_field(&four, "example.com", 11) == 0 &&
                  cv_agent_frame_append_field(&four, "vibe", 4) == 0 &&
                  cv_agent_frame_append_field(&four, "alice", 5) == 0 &&
                  cv_agent_frame_finish(&four) == 0,
              "format four-field GET");
        CHECK(cv_agent_frame_parse((const unsigned char *)four.data,
                                   four.len, &f4, &err_code) == 0,
              "parse four-field frame");
        memset(&parsed, 0, sizeof(parsed));
        CHECK(cv_agent_parse_get_request(&f4, &parsed) == 0 &&
                  !parsed.has_vault_path &&
                  strcmp(parsed.entry->username, "alice") == 0,
              "parse four-field GET");
        cv_agent_request_clear(&parsed);
        CHECK(cv_agent_frame_append_field(&four, "extra", 5) == 0 &&
                  cv_agent_frame_append_field(&four, "more", 4) == 0 &&
                  cv_agent_frame_finish(&four) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)four.data,
                                       four.len, &f4, &err_code) == 0 &&
                  cv_agent_parse_get_request(&f4, &parsed) != 0,
              "GET rejects extra field");
        cv_agent_buffer_clear(&four);
    }
    cv_agent_buffer_clear(&buf);
    cv_agent_request_clear(&req);

    CHECK(cv_agent_request_copy(&req, (cv_agent_op)2, "/v", &e) != 0,
          "request copy rejects non-GET op");
    CHECK(cv_agent_request_copy(&req, CV_AGENT_OP_GET, "/v", NULL) != 0,
          "GET request requires context");

    /* Old line frames, old management frames, and malformed frames reject. */
    {
        const char *old_frames[] = {
            "GET\n",
            "CV1 GET 3:abc\n",
            "CV1 PROOF 32:zz\n",
            "CV1 CHALLENGE 12:00112233445566778899aabb\n",
            "GRANT shell 30 secret\n",
            "CV1 LIST 1:/v\n",
            "CV1 SET 1:/v https 0: 0: 0: 0: 0:\n",
            "CV1 STORE 1:/v\n",
            "CV1 REMOVE 1:/v\n",
            "CV1 ERASE 1:/v\n",
        };
        for (size_t i = 0; i < sizeof(old_frames) / sizeof(old_frames[0]);
             i++) {
            CHECK(cv_agent_frame_parse((const unsigned char *)old_frames[i],
                                       strlen(old_frames[i]), &frame,
                                       &err_code) != 0 &&
                      err_code == CV_AGENT_ERR_MALFORMED,
                  "old line frame rejected");
        }
    }
    {
        const unsigned char bad_ident[16] = {
            0, 0, 0, 12, 'G', 'C', 'V', 'A', 'P', 'R', 'O',
            'X', 0, 4, 0x04, 0,
        };
        const unsigned char bad_version[16] = {
            0, 0, 0, 12, 'V', 'A', 'L', 'L', 'P', 'R', 'O',
            'T', 0, 3, 0x04, 0,
        };
        const unsigned char bad_flags[16] = {
            0, 0, 0, 12, 'V', 'A', 'L', 'L', 'P', 'R', 'O',
            'T', 0, 4, 0x04, 1,
        };
        const unsigned char bad_opcode[16] = {
            0, 0, 0, 12, 'V', 'A', 'L', 'L', 'P', 'R', 'O',
            'T', 0, 4, 0x55, 0,
        };
        const unsigned char bad_length[16] = {
            0, 0, 0, 11, 'V', 'A', 'L', 'L', 'P', 'R', 'O',
            'T', 0, 4, 0x04, 0,
        };
        const unsigned char trailing[17] = {
            0, 0, 0, 12, 'V', 'A', 'L', 'L', 'P', 'R', 'O',
            'T', 0, 4, 0x04, 0, 0,
        };
        const unsigned char huge[4] = {0, 0, 0x40, 1};

        CHECK(cv_agent_frame_parse(bad_ident, sizeof(bad_ident), &frame,
                                   &err_code) != 0 &&
                  err_code == CV_AGENT_ERR_MALFORMED,
              "wrong protocol identifier rejected");
        CHECK(cv_agent_frame_parse(bad_version, sizeof(bad_version), &frame,
                                   &err_code) != 0 &&
                  err_code == CV_AGENT_ERR_VERSION,
              "unsupported version reports ERR(2) class");
        CHECK(cv_agent_frame_parse(bad_flags, sizeof(bad_flags), &frame,
                                   &err_code) != 0 &&
                  err_code == CV_AGENT_ERR_MALFORMED,
              "nonzero flags rejected");
        CHECK(cv_agent_frame_parse(bad_opcode, sizeof(bad_opcode), &frame,
                                   &err_code) != 0 &&
                  err_code == CV_AGENT_ERR_MALFORMED,
              "unknown opcode rejected");
        CHECK(cv_agent_frame_parse(bad_length, sizeof(bad_length), &frame,
                                   &err_code) != 0 &&
                  err_code == CV_AGENT_ERR_MALFORMED,
              "frame length below header rejected");
        CHECK(cv_agent_frame_parse(trailing, sizeof(trailing), &frame,
                                   &err_code) != 0 &&
                  err_code == CV_AGENT_ERR_MALFORMED,
              "trailing bytes rejected");
        CHECK(cv_agent_frame_parse(huge, sizeof(huge), &frame, &err_code) !=
                      0 &&
                  err_code == CV_AGENT_ERR_MALFORMED,
              "over-max frame length rejected");
    }

    put_entry(&e, "https", "example.com", "vibe", "line\nbreak", "");
    CHECK(cv_agent_request_copy(&req, CV_AGENT_OP_GET, "/v", &e) == 0,
          "copy request with newline username");
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_request(&buf, &req) != 0,
          "format rejects newline field");
    cv_agent_buffer_clear(&buf);
    cv_agent_request_clear(&req);

    /* Overlong and truncated fields reject during decode. */
    {
        cv_agent_buffer over;
        cv_agent_frame ov;
        char big[300];

        memset(big, 'Q', sizeof(big));
        cv_agent_buffer_init_arena(&over, CV_AGENT_REQUEST_MAX, &arena);
        CHECK(cv_agent_frame_begin(&over, CV_AGENT_OPCODE_GET_REQUEST) == 0 &&
                  cv_agent_frame_append_field(&over, "https", 5) == 0 &&
                  cv_agent_frame_append_field(&over, "host", 4) == 0 &&
                  cv_agent_frame_append_field(&over, "vibe", 4) == 0 &&
                  cv_agent_frame_append_field(&over, big, sizeof(big)) == 0 &&
                  cv_agent_frame_finish(&over) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)over.data,
                                       over.len, &ov, &err_code) == 0 &&
                  cv_agent_parse_get_request(&ov, &parsed) != 0,
              "overlong username field rejected");
        cv_agent_buffer_clear(&over);
    }
    {
        cv_agent_buffer trunc;
        cv_agent_frame tf;

        cv_agent_buffer_init_arena(&trunc, CV_AGENT_REQUEST_MAX, &arena);
        CHECK(cv_agent_frame_begin(&trunc, CV_AGENT_OPCODE_GET_REQUEST) == 0,
              "truncated field frame start");
        /* Append a field length with no field bytes, then patch frame length. */
        trunc.data[CV_AGENT_FRAME_HEADER_SIZE] = 0;
        trunc.data[CV_AGENT_FRAME_HEADER_SIZE + 1] = 5;
        CHECK(cv_agent_buffer_append(&trunc, "ab", 2) == 0,
              "append partial field");
        CHECK(cv_agent_frame_finish(&trunc) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)trunc.data,
                                       trunc.len, &tf, &err_code) == 0 &&
                  cv_agent_parse_get_request(&tf, &parsed) != 0,
              "truncated field rejected");
        cv_agent_buffer_clear(&trunc);
    }

    cv_agent_buffer_init_arena(&buf, 32, &arena);
    CHECK(cv_agent_buffer_append_str(
              &buf, "0123456789012345678901234567890123456789") != 0,
          "buffer enforces limit");
    cv_agent_buffer_clear(&buf);
    (void)err;
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_agent_wire_replies(void)
{
    cv_secret_arena arena;
    cv_agent_buffer out;
    cv_agent_frame frame;
    cv_agent_parsed_reply parsed;
    cv_entry e1;
    cv_entry bad;
    unsigned char nonce[CV_AGENT_SERVER_NONCE_LEN];
    unsigned char tag[CV_AGENT_PROOF_TAG_LEN];
    uint16_t err_code = 0;
    char err[256] = {0};

    for (size_t i = 0; i < sizeof(nonce); i++) nonce[i] = (unsigned char)i;
    for (size_t i = 0; i < sizeof(tag); i++) tag[i] = (unsigned char)(0x80 + i);
    cv_secret_arena_init(&arena);
    cv_agent_buffer_init_arena(&out, CV_AGENT_REPLY_MAX, &arena);
    CHECK(cv_agent_format_ok(&out) == 0 &&
              cv_agent_frame_parse((const unsigned char *)out.data, out.len,
                                   &frame, &err_code) == 0 &&
              frame.opcode == CV_AGENT_OPCODE_OK && frame.payload_len == 0,
          "OK frame formatting");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(cv_agent_parse_reply((const unsigned char *)out.data, out.len,
                               &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_OK,
          "OK parse");
    cv_agent_parsed_reply_clear(&parsed);

    CHECK(cv_agent_format_none(&out) == 0 &&
              cv_agent_frame_parse((const unsigned char *)out.data, out.len,
                                   &frame, &err_code) == 0 &&
              frame.opcode == CV_AGENT_OPCODE_NONE,
          "NONE frame formatting");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(cv_agent_parse_reply((const unsigned char *)out.data, out.len,
                               &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_NONE,
          "NONE parse");
    cv_agent_parsed_reply_clear(&parsed);

    CHECK(cv_agent_format_err(&out, CV_AGENT_ERR_INTERNAL) == 0 &&
              cv_agent_frame_parse((const unsigned char *)out.data, out.len,
                                   &frame, &err_code) == 0 &&
              frame.opcode == CV_AGENT_OPCODE_ERR,
          "ERR frame formatting");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(cv_agent_parse_reply((const unsigned char *)out.data, out.len,
                               &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_ERR_FAILED &&
              parsed.err_code == CV_AGENT_ERR_INTERNAL,
          "ERR parse");
    cv_agent_parsed_reply_clear(&parsed);
    {
        const struct {
            uint16_t code;
            cv_agent_result_code result;
        } err_cases[] = {
            { CV_AGENT_ERR_MALFORMED, CV_AGENT_RESULT_ERR_INVALID },
            { CV_AGENT_ERR_VERSION, CV_AGENT_RESULT_ERR_INVALID },
            { CV_AGENT_ERR_UNAUTHORIZED, CV_AGENT_RESULT_ERR_PATH },
            { CV_AGENT_ERR_INTERNAL, CV_AGENT_RESULT_ERR_FAILED },
        };
        for (size_t i = 0; i < sizeof(err_cases) / sizeof(err_cases[0]);
             i++) {
            memset(&parsed, 0, sizeof(parsed));
            CHECK(cv_agent_format_err(&out, err_cases[i].code) == 0 &&
                      cv_agent_parse_reply((const unsigned char *)out.data,
                                           out.len, &parsed) == 0 &&
                      parsed.code == err_cases[i].result &&
                      parsed.err_code == err_cases[i].code,
                  "ERR valid code parse");
            cv_agent_parsed_reply_clear(&parsed);
        }
        const uint16_t bad_codes[] = { 0, 5, 0xffff };
        for (size_t i = 0; i < sizeof(bad_codes) / sizeof(bad_codes[0]);
             i++) {
            memset(&parsed, 0, sizeof(parsed));
            CHECK(cv_agent_format_err(&out, bad_codes[i]) == 0 &&
                      cv_agent_parse_reply((const unsigned char *)out.data,
                                           out.len, &parsed) != 0,
                  "ERR unknown code rejected");
            cv_agent_parsed_reply_clear(&parsed);
        }
        memset(&parsed, 0, sizeof(parsed));
        CHECK(cv_agent_frame_begin(&out, CV_AGENT_OPCODE_ERR) == 0 &&
                  cv_agent_frame_finish(&out) == 0 &&
                  cv_agent_parse_reply((const unsigned char *)out.data,
                                       out.len, &parsed) != 0,
              "ERR missing code rejected");
        cv_agent_parsed_reply_clear(&parsed);
        memset(&parsed, 0, sizeof(parsed));
        {
            unsigned char one = 1;
            CHECK(cv_agent_frame_begin(&out, CV_AGENT_OPCODE_ERR) == 0 &&
                      cv_agent_frame_append_field(&out, &one, 1) == 0 &&
                      cv_agent_frame_finish(&out) == 0 &&
                      cv_agent_parse_reply((const unsigned char *)out.data,
                                           out.len, &parsed) != 0,
                  "ERR short code rejected");
            cv_agent_parsed_reply_clear(&parsed);
        }
        memset(&parsed, 0, sizeof(parsed));
        {
            unsigned char two = 0;
            CHECK(cv_agent_frame_begin(&out, CV_AGENT_OPCODE_ERR) == 0 &&
                      cv_agent_frame_append_u16(&out, CV_AGENT_ERR_INTERNAL) ==
                          0 &&
                      cv_agent_frame_append_field(&out, &two, 1) == 0 &&
                      cv_agent_frame_finish(&out) == 0 &&
                      cv_agent_parse_reply((const unsigned char *)out.data,
                                           out.len, &parsed) != 0,
                  "ERR trailing field rejected");
            cv_agent_parsed_reply_clear(&parsed);
        }
        memset(&parsed, 0, sizeof(parsed));
        CHECK(cv_agent_frame_begin(&out, CV_AGENT_OPCODE_ERR) == 0 &&
                  cv_agent_frame_append_field(&out, &err_code, 2) == 0 &&
                  cv_agent_frame_finish(&out) == 0 &&
                  cv_agent_parse_reply((const unsigned char *)out.data,
                                       out.len, &parsed) != 0,
              "ERR zero (empty) code rejected");
        cv_agent_parsed_reply_clear(&parsed);
    }
    CHECK(cv_agent_format_wrong_passphrase(&out) == 0 &&
              cv_agent_parse_reply((const unsigned char *)out.data, out.len,
                                   &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_WRONG_PASSPHRASE,
          "WRONG_PASSPHRASE roundtrip");
    cv_agent_parsed_reply_clear(&parsed);
    CHECK(cv_agent_format_incompatible_version(&out) == 0 &&
              cv_agent_parse_reply((const unsigned char *)out.data, out.len,
                                   &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_INCOMPATIBLE_VERSION,
          "INCOMPATIBLE_VERSION roundtrip");
    cv_agent_parsed_reply_clear(&parsed);
    CHECK(cv_agent_format_challenge(&out, nonce, tag) == 0 &&
              cv_agent_frame_parse((const unsigned char *)out.data, out.len,
                                   &frame, &err_code) == 0 &&
              frame.opcode == CV_AGENT_OPCODE_CHALLENGE,
          "CHALLENGE formatting");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(cv_agent_parse_reply((const unsigned char *)out.data, out.len,
                               &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_CHALLENGE,
          "CHALLENGE parse");
    cv_agent_parsed_reply_clear(&parsed);

    put_entry(&e1, "https", "example.com", "vibe", "alice smith", "secret pw");
    CHECK(cv_agent_format_credential_reply(&out, &e1) == 0 &&
              cv_agent_frame_parse((const unsigned char *)out.data, out.len,
                                   &frame, &err_code) == 0 &&
              frame.opcode == CV_AGENT_OPCODE_CREDENTIAL,
          "credential formatting");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(cv_agent_parse_reply((const unsigned char *)out.data, out.len,
                               &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_CRED &&
              parsed.credential != NULL &&
              strcmp(parsed.credential->username, "alice smith") == 0 &&
              strcmp(parsed.credential->password, "secret pw") == 0,
          "parse credential reply");
    cv_agent_parsed_reply_clear(&parsed);

    /* Old line replies and malformed frames reject. */
    {
        const char *bad_replies[] = {
            "OK\n",
            "NONE\n",
            "WRONG_PASSPHRASE\n",
            "INCOMPATIBLE_VERSION\n",
            "CV1 CRED 5:alice 9:topsecret\n",
            "CV1 ERR AMBIGUOUS\n",
            "not a reply",
        };
        for (size_t i = 0;
             i < sizeof(bad_replies) / sizeof(bad_replies[0]); i++) {
            memset(&parsed, 0, sizeof(parsed));
            CHECK(cv_agent_parse_reply((const unsigned char *)bad_replies[i],
                                       strlen(bad_replies[i]),
                                       &parsed) != 0,
                  "old line reply rejected");
            cv_agent_parsed_reply_clear(&parsed);
        }
    }
    put_entry(&bad, "https", "example.com", "vibe", "bob", "p\nq");
    CHECK(cv_agent_format_credential_reply(&out, &bad) != 0,
          "credential reply rejects newline");
    put_entry(&bad, "https", "example.com", "vibe", "bob", "");
    CHECK(cv_agent_format_credential_reply(&out, &bad) != 0,
          "credential reply rejects empty password");
    cv_agent_buffer_clear(&out);
    cv_agent_buffer_init_arena(&out, 32, &arena);
    {
        char big[40];
        memset(big, 'x', sizeof(big));
        CHECK(cv_agent_buffer_append(&out, big, sizeof(big)) != 0,
              "reply buffer enforces limit");
    }
    cv_agent_buffer_clear(&out);
    (void)err;
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_agent_proof_and_grants(void)
{
    cv_secret_arena arena;
    cv_agent_buffer buf;
    cv_agent_frame frame;
    unsigned char server_nonce[CV_AGENT_SERVER_NONCE_LEN];
    unsigned char client_nonce[CV_AGENT_CLIENT_NONCE_LEN];
    unsigned char salt[CV_AGENT_VAULT_SALT_LEN];
    unsigned char challenge_tag[CV_AGENT_PROOF_TAG_LEN];
    unsigned char version_tag[CV_AGENT_PROOF_TAG_LEN];
    unsigned char parsed_challenge[CV_AGENT_PROOF_TAG_LEN];
    unsigned char parsed_version[CV_AGENT_PROOF_TAG_LEN];
    unsigned char other_tag[CV_AGENT_PROOF_TAG_LEN];
    unsigned char changed_tag[CV_AGENT_PROOF_TAG_LEN];
    unsigned char key[CV_VAULT_KEY_LEN];
    unsigned char other_key[CV_VAULT_KEY_LEN];
    unsigned char proto_client[CV_AGENT_PROTO_KEY_LEN];
    unsigned char proto_agent[CV_AGENT_PROTO_KEY_LEN];
    unsigned char other_proto_client[CV_AGENT_PROTO_KEY_LEN];
    unsigned char other_proto_agent[CV_AGENT_PROTO_KEY_LEN];
    char err[256] = {0};
    uint16_t err_code = 0;
    cv_agent_grant_request grant;
    cv_agent_grant_request parsed_grant;
    cv_agent_challenge challenge;
    cv_agent_proof proof;
    cv_grant_state grants;
    cv_process_identity anchor = {.pid = 7, .start = 1};

    for (size_t i = 0; i < sizeof(server_nonce); i++)
        server_nonce[i] = (unsigned char)(i + 1);
    for (size_t i = 0; i < sizeof(client_nonce); i++)
        client_nonce[i] = (unsigned char)(0x20 + i);
    for (size_t i = 0; i < sizeof(salt); i++) salt[i] = (unsigned char)(0x50 + i);
    for (size_t i = 0; i < sizeof(key); i++) key[i] = (unsigned char)(0x40 + i);
    memcpy(other_key, key, sizeof(key));
    other_key[0] ^= 0x01;

    cv_secret_arena_init(&arena);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REPLY_MAX, &arena);
    CHECK(cv_agent_format_challenge(&buf, server_nonce, challenge_tag) == 0,
          "format challenge with tag");
    CHECK(cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                               &frame, &err_code) == 0 &&
              cv_agent_decode_challenge(&frame, &challenge) == 0 &&
              memcmp(challenge.server_nonce, server_nonce,
                     sizeof(server_nonce)) == 0 &&
              memcmp(challenge.server_tag, challenge_tag,
                     sizeof(challenge_tag)) == 0,
          "challenge roundtrip");

    CHECK(cv_agent_format_proof(&buf, challenge_tag, version_tag) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_decode_proof(&frame, &proof) == 0 &&
              memcmp(proof.challenge_tag, challenge_tag,
                     sizeof(challenge_tag)) == 0 &&
              memcmp(proof.version_tag, version_tag,
                     sizeof(version_tag)) == 0,
          "proof roundtrip");
    CHECK(cv_agent_decode_proof(&frame, &proof) == 0 &&
              cv_agent_format_proof(&buf, challenge_tag, version_tag) == 0,
          "proof format repeated");

    CHECK(cv_agent_format_grant_request(&buf, 0, 3600, client_nonce, salt,
                                        &anchor) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_decode_grant_request(&frame, &grant) == 0 &&
              grant.grant_type == CV_AGENT_GRANT_SHELL &&
              grant.timeout_seconds == 3600 &&
              grant.has_anchor && grant.anchor.pid == anchor.pid &&
              grant.anchor.start == anchor.start &&
              memcmp(grant.client_nonce, client_nonce,
                     sizeof(client_nonce)) == 0 &&
              memcmp(grant.vault_salt, salt, sizeof(salt)) == 0,
          "shell grant roundtrip");
    CHECK(cv_agent_format_grant_request(&buf, 1, 31536000, client_nonce,
                                        salt, NULL) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_decode_grant_request(&frame, &parsed_grant) == 0 &&
              parsed_grant.grant_type == CV_AGENT_GRANT_GLOBAL &&
              parsed_grant.timeout_seconds == 31536000,
          "max global grant roundtrip");
    CHECK(cv_agent_format_grant_request(&buf, 0, 0, client_nonce, salt,
                                        &anchor) != 0 &&
              cv_agent_format_grant_request(&buf, 0, 31536001, client_nonce,
                                            salt, &anchor) != 0 &&
              cv_agent_format_grant_request(&buf, 0, 30, client_nonce, salt,
                                            NULL) != 0,
          "grant format rejects invalid timeout and missing anchor");
    {
        unsigned char zero[4] = {0, 0, 0, 0};
        unsigned char big[4] = {0x01, 0xe1, 0x33, 0x81};
        unsigned char type_bad = 9;

        CHECK(cv_agent_frame_begin(&buf, CV_AGENT_OPCODE_GRANT_REQUEST) == 0 &&
                  cv_agent_frame_append_field(&buf, &type_bad, 1) == 0 &&
                  cv_agent_frame_append_field(&buf, zero, 4) == 0 &&
                  cv_agent_frame_append_field(&buf, client_nonce,
                                              sizeof(client_nonce)) == 0 &&
                  cv_agent_frame_append_field(&buf, salt, sizeof(salt)) == 0 &&
                  cv_agent_frame_finish(&buf) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)buf.data,
                                       buf.len, &frame, &err_code) == 0 &&
                  cv_agent_decode_grant_request(&frame, &grant) != 0,
              "grant rejects invalid type and zero timeout");
        CHECK(cv_agent_frame_begin(&buf, CV_AGENT_OPCODE_GRANT_REQUEST) == 0 &&
                  cv_agent_frame_append_u8(&buf, CV_AGENT_GRANT_SHELL) == 0 &&
                  cv_agent_frame_append_field(&buf, big, 4) == 0 &&
                  cv_agent_frame_append_field(&buf, client_nonce,
                                              sizeof(client_nonce)) == 0 &&
                  cv_agent_frame_append_field(&buf, salt, sizeof(salt)) == 0 &&
                  cv_agent_frame_finish(&buf) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)buf.data,
                                       buf.len, &frame, &err_code) == 0 &&
                  cv_agent_decode_grant_request(&frame, &grant) != 0,
              "grant rejects timeout above max");
    }

    CHECK(cv_agent_derive_proto_keys(&arena, key, proto_client, proto_agent,
                                     err, sizeof(err)) == 0 &&
              memcmp(proto_client, proto_agent, sizeof(proto_client)) != 0 &&
              cv_agent_derive_proto_keys(&arena, other_key,
                                         other_proto_client,
                                         other_proto_agent, err,
                                         sizeof(err)) == 0 &&
              memcmp(proto_client, other_proto_client,
                     sizeof(proto_client)) != 0 &&
              memcmp(proto_agent, other_proto_agent, sizeof(proto_agent)) != 0,
          "protocol subkeys are keyed and domain separated");
    CHECK(cv_agent_compute_server_tag(
              &arena, proto_agent, client_nonce, server_nonce, 0, 30, salt,
              &anchor, "v1.0.0-abc", 8, challenge_tag, err,
              sizeof(err)) == 0 &&
              cv_agent_compute_client_proof(
                  &arena, proto_client, client_nonce, server_nonce, 0, 30,
                  salt, &anchor, "v1.0.0-abc", 8, parsed_challenge,
                  parsed_version, err, sizeof(err)) == 0 &&
              memcmp(challenge_tag, parsed_challenge, sizeof(challenge_tag)) !=
                  0 &&
              memcmp(parsed_challenge, parsed_version,
                     sizeof(parsed_challenge)) != 0,
          "server and client role tags are domain separated");
    CHECK(cv_agent_compute_server_tag(
              &arena, other_proto_agent, client_nonce, server_nonce, 0, 30,
              salt, &anchor, "v1.0.0-abc", 8, other_tag, err,
              sizeof(err)) == 0 &&
              memcmp(other_tag, challenge_tag, sizeof(challenge_tag)) != 0,
          "different key changes server tag");
    CHECK(cv_agent_compute_client_proof(
              &arena, proto_client, client_nonce, server_nonce, 0, 30, salt,
              &anchor, "v2.0.0-abc", 8, changed_tag, version_tag, err,
              sizeof(err)) == 0 &&
              memcmp(changed_tag, parsed_challenge,
                     sizeof(parsed_challenge)) == 0 &&
              memcmp(version_tag, parsed_version, sizeof(version_tag)) != 0,
          "different version changes only client version tag");
    CHECK(cv_agent_compute_server_tag(
              &arena, proto_client, client_nonce, server_nonce, 0, 30, salt,
              &anchor, "v1.0.0-abc", 8, other_tag, err, sizeof(err)) == 0 &&
              memcmp(other_tag, challenge_tag, sizeof(challenge_tag)) != 0,
          "client subkey cannot produce server tag");
    {
        cv_process_identity other_anchor = {.pid = 8, .start = 1};
        unsigned char other_salt[CV_AGENT_VAULT_SALT_LEN];
        memcpy(other_salt, salt, sizeof(other_salt));
        other_salt[0] ^= 0x01;
        CHECK(cv_agent_compute_server_tag(
                  &arena, proto_agent, client_nonce, server_nonce, 0, 30,
                  other_salt, &anchor, "v1.0.0-abc", 8, other_tag, err,
                  sizeof(err)) == 0 &&
                  memcmp(other_tag, challenge_tag, sizeof(challenge_tag)) != 0,
              "salt changes server tag");
        CHECK(cv_agent_compute_server_tag(
                  &arena, proto_agent, client_nonce, server_nonce, 0, 31,
                  salt, &anchor, "v1.0.0-abc", 8, other_tag, err,
                  sizeof(err)) == 0 &&
                  memcmp(other_tag, challenge_tag, sizeof(challenge_tag)) != 0,
              "timeout changes server tag");
        CHECK(cv_agent_compute_server_tag(
                  &arena, proto_agent, client_nonce, server_nonce, 1, 30,
                  salt, NULL, "v1.0.0-abc", 8, other_tag, err,
                  sizeof(err)) == 0 &&
                  memcmp(other_tag, challenge_tag, sizeof(challenge_tag)) != 0,
              "grant type changes server tag");
        CHECK(cv_agent_compute_server_tag(
                  &arena, proto_agent, client_nonce, server_nonce, 0, 30,
                  salt, &other_anchor, "v1.0.0-abc", 8, other_tag, err,
                  sizeof(err)) == 0 &&
                  memcmp(other_tag, challenge_tag, sizeof(challenge_tag)) != 0,
              "anchor changes server tag");
    }
    (void)proof;

    cv_process_identity a = {.pid = 10, .start = 100};
    cv_process_identity b = {.pid = 10, .start = 101};
    CHECK(cv_process_identity_equal(&a, &a) == 1 &&
              cv_process_identity_equal(&a, &b) == 0,
          "process identity equality");
    CHECK(cv_process_start_not_after(100, 100) == 1 &&
              cv_process_start_not_after(100, 99) == 0,
          "process start ordering");
    {
        cv_process_identity captured = {.pid = 20, .start = 100};
        cv_process_identity client = {.pid = 30, .start = 200};
        cv_process_identity parent = {.pid = 20, .start = 100};
        cv_process_identity reparented = {.pid = 21, .start = 100};
        cv_process_identity reused = {.pid = 20, .start = 101};
        cv_process_identity future = {.pid = 20, .start = 201};
        cv_process_identity missing = {0, 0};
        CHECK(cv_verify_parent_anchor(&captured, &client, &parent) == 1,
              "matching parent anchor accepted");
        CHECK(cv_verify_parent_anchor(&captured, &client, &reparented) == 0,
              "reparented anchor rejected");
        CHECK(cv_verify_parent_anchor(&captured, &client, &reused) == 0,
              "reused parent PID rejected");
        CHECK(cv_verify_parent_anchor(&captured, &client, &future) == 0,
              "non-monotonic parent start rejected");
        CHECK(cv_verify_parent_anchor(&captured, &client, &missing) == 0,
              "missing parent rejected");
        CHECK(cv_verify_parent_anchor(NULL, &client, &parent) == 0 &&
                  cv_verify_parent_anchor(&captured, NULL, &parent) == 0,
              "missing anchor inputs rejected");
        client.start = 100;
        CHECK(cv_verify_parent_anchor(&captured, &client, &parent) == 1,
              "equal parent/child start accepted");
    }
    CHECK(cv_constant_time_equal(key, key, sizeof(key)) == 1 &&
              cv_constant_time_equal(key, other_key, sizeof(key)) == 0,
          "constant time compare");

    cv_grant_state_init(&grants);
    cv_process_identity anchor1 = {.pid = 10, .start = 100};
    cv_process_identity anchor2 = {.pid = 20, .start = 200};
    CHECK(cv_grant_state_add_shell(&grants, &anchor1, 5000) == 0 &&
              cv_grant_state_add_shell(&grants, &anchor2, 3000) == 0 &&
              cv_grant_state_add_global(&grants, 4000) == 0 &&
              cv_grant_state_add_global(&grants, 7000) == 0,
          "add grants");
    CHECK(cv_grant_state_has_grants(&grants) == 1 &&
              cv_grant_state_next_deadline(&grants) == 3000,
          "next deadline is minimum");
    CHECK(cv_grant_state_add_shell(&grants, &anchor1, 2500) == 0 &&
              grants.shell_count == 2 &&
              cv_grant_state_next_deadline(&grants) == 2500,
          "duplicate shell anchor updates deadline");
    cv_grant_state_free(&grants);
    cv_agent_buffer_clear(&buf);
    cv_secret_arena_release(&arena);
    return 0;
}

static int alive_cb(const cv_process_identity *anchor, void *opaque)
{
    const unsigned long long *dead_pid = (const unsigned long long *)opaque;
    return anchor->pid != *dead_pid;
}

typedef struct {
    unsigned long long now_ms;
    int anchor_alive;
    int random_fail;
    unsigned char random_seq;
    int authorize_shell;
} state_test_ctx;

static int state_test_now(void *ctx, unsigned long long *now_out)
{
    state_test_ctx *st = (state_test_ctx *)ctx;
    *now_out = st->now_ms;
    return 0;
}

static int state_test_anchor_alive(const cv_process_identity *anchor,
                                   void *ctx)
{
    state_test_ctx *st = (state_test_ctx *)ctx;
    (void)anchor;
    return st->anchor_alive;
}

static int state_test_resolve_anchor(void *ctx, void *owner,
                                     const cv_process_identity *captured,
                                     cv_process_identity *anchor_out)
{
    (void)ctx;
    (void)owner;
    if (captured == NULL || captured->pid != 42 || captured->start != 100) {
        return -1;
    }
    *anchor_out = *captured;
    return 0;
}

static int state_test_shell_authorized(void *ctx, void *owner,
                                       const cv_grant_state *state)
{
    state_test_ctx *st = (state_test_ctx *)ctx;
    (void)owner;
    (void)state;
    return st->authorize_shell;
}

static int state_test_random(void *ctx, unsigned char *buf, size_t len)
{
    state_test_ctx *st = (state_test_ctx *)ctx;

    if (st->random_fail) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        buf[i] = st->random_seq++;
    }
    return 0;
}

static void state_test_server_init(cv_agent_server *server,
                                   cv_grant_state *state,
                                   cv_secret_arena *arena,
                                   state_test_ctx *ctx,
                                   const unsigned char *proto_client,
                                   const unsigned char *proto_agent,
                                   const char *vault_path,
                                   const unsigned char *salt)
{
    memset(server, 0, sizeof(*server));
    server->bound_vault_path = vault_path;
    server->key = proto_client;
    server->salt = salt;
    server->proto_client = proto_client;
    server->proto_agent = proto_agent;
    server->state = state;
    server->arena = arena;
    server->anchor_alive = state_test_anchor_alive;
    server->anchor_ctx = ctx;
    server->now_ms = state_test_now;
    server->time_ctx = ctx;
    server->resolve_shell_anchor = state_test_resolve_anchor;
    server->shell_grant_authorized = state_test_shell_authorized;
    server->policy_ctx = ctx;
    server->random_bytes = state_test_random;
    server->random_ctx = ctx;
}

static void state_test_conn_reset(cv_agent_protocol *conn,
                                  cv_secret_arena *arena)
{
    cv_agent_protocol_clear(conn);
    cv_agent_protocol_init(conn, arena, NULL);
}

static int state_test_parse_reply(cv_agent_protocol *conn,
                                  cv_agent_parsed_reply *parsed)
{
    return cv_agent_parse_reply((const unsigned char *)conn->reply_data.data,
                                conn->reply_data.len, parsed);
}

int cv_unit_agent_protocol_state(void)
{
    cv_secret_arena arena;
    cv_agent_buffer buf;
    cv_agent_frame frame;
    cv_agent_protocol conn;
    cv_agent_server server;
    cv_grant_state grants;
    cv_agent_parsed_reply parsed;
    state_test_ctx ctx;
    unsigned char proto_client[CV_AGENT_PROTO_KEY_LEN];
    unsigned char proto_agent[CV_AGENT_PROTO_KEY_LEN];
    unsigned char client_nonce[CV_AGENT_CLIENT_NONCE_LEN];
    unsigned char salt[CV_AGENT_VAULT_SALT_LEN];
    unsigned char nonce1[CV_AGENT_SERVER_NONCE_LEN];
    unsigned char nonce2[CV_AGENT_SERVER_NONCE_LEN];
    unsigned char challenge_tag[CV_AGENT_PROOF_TAG_LEN];
    unsigned char version_tag[CV_AGENT_PROOF_TAG_LEN];
    unsigned char reflected_tag[CV_AGENT_PROOF_TAG_LEN];
    cv_process_identity anchor = {.pid = 42, .start = 100};
    uint16_t err_code = 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.now_ms = 1000;
    ctx.anchor_alive = 1;
    ctx.random_seq = 1;
    for (size_t i = 0; i < sizeof(proto_client); i++) {
        proto_client[i] = (unsigned char)(0x10 + i);
        proto_agent[i] = (unsigned char)(0x60 + i);
    }
    for (size_t i = 0; i < sizeof(client_nonce); i++) {
        client_nonce[i] = (unsigned char)(0x80 + i);
    }
    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)(0x20 + i);
    }
    cv_secret_arena_init(&arena);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    cv_grant_state_init(&grants);
    state_test_server_init(&server, &grants, &arena, &ctx, proto_client,
                           proto_agent, "/vault/test", salt);
    cv_agent_protocol_init(&conn, &arena, NULL);

    /* Valid shell grant: CHALLENGE, correct PROOF, then OK and a deadline
     * measured from the fake clock. */
    CHECK(cv_agent_format_grant_request(&buf, 0, 30, client_nonce, salt, &anchor) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "shell grant request produces challenge");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_CHALLENGE,
          "challenge reply");
    {
        cv_agent_challenge challenge;
        CHECK(cv_agent_frame_parse((const unsigned char *)conn.reply_data.data,
                                   conn.reply_data.len, &frame, NULL) == 0 &&
                  cv_agent_decode_challenge(&frame, &challenge) == 0,
              "decode challenge");
        memcpy(nonce1, challenge.server_nonce, sizeof(nonce1));
        cv_agent_parsed_reply_clear(&parsed);
        cv_agent_buffer_clear(&buf);
        cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
        CHECK(cv_agent_compute_client_proof(
                  &arena, proto_client, client_nonce, nonce1, 0, 30, salt,
                  &anchor, CV_BUILD_VERSION, strlen(CV_BUILD_VERSION),
                  challenge_tag, version_tag, NULL, 0) == 0 &&
                  cv_agent_format_proof(&buf, challenge_tag, version_tag) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                       &frame, &err_code) == 0 &&
                  cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
              "valid proof accepted");
    }
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_OK &&
              grants.shell_count == 1 && grants.global_count == 0 &&
              grants.shell[0].anchor.pid == 42 &&
              grants.shell[0].deadline_ms == 1000ULL + 30ULL * 1000ULL &&
              conn.challenge == NULL && conn.phase == CV_AGENT_PHASE_FINAL &&
              !conn.grant_pending,
          "grant added once and challenge consumed");
    cv_agent_parsed_reply_clear(&parsed);

    /* Repeated proof on the same or a new connection cannot add a grant. */
    CHECK(cv_agent_protocol_handle_frame(&conn, &server, &frame) < 0 &&
              grants.shell_count == 1 && grants.global_count == 0,
          "second proof on same connection closed");
    state_test_conn_reset(&conn, &arena);
    CHECK(cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0 &&
              grants.shell_count == 1 && grants.global_count == 0,
          "replayed proof on new connection rejected");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.err_code == CV_AGENT_ERR_MALFORMED,
          "replayed proof returns malformed");
    cv_agent_parsed_reply_clear(&parsed);
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);

    /* A fresh challenge uses a distinct nonce and is not reusable after a
     * failed proof. */
    state_test_conn_reset(&conn, &arena);
    CHECK(cv_agent_format_grant_request(&buf, 0, 30, client_nonce, salt, &anchor) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "second challenge request");
    {
        cv_agent_challenge challenge;
        CHECK(cv_agent_frame_parse((const unsigned char *)conn.reply_data.data,
                                   conn.reply_data.len, &frame, NULL) == 0 &&
                  cv_agent_decode_challenge(&frame, &challenge) == 0,
              "decode second challenge");
        memcpy(nonce2, challenge.server_nonce, sizeof(nonce2));
        CHECK(memcmp(nonce1, nonce2, sizeof(nonce1)) != 0,
              "challenges never repeat");
        memcpy(reflected_tag, challenge.server_tag, sizeof(reflected_tag));
    }
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_proof(&buf, reflected_tag, version_tag) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "reflected tag proof handled");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_WRONG_PASSPHRASE &&
              grants.shell_count == 1 && grants.global_count == 0 &&
              conn.challenge == NULL,
          "reflection/wrong challenge tag rejected and challenge consumed");
    cv_agent_parsed_reply_clear(&parsed);
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);

    /* Wrong challenge tag and version mismatch fail closed without a grant. */
    state_test_conn_reset(&conn, &arena);
    CHECK(cv_agent_format_grant_request(&buf, 1, 2, client_nonce, salt, NULL) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "challenge for wrong passphrase");
    {
        cv_agent_challenge challenge;
        CHECK(cv_agent_frame_parse((const unsigned char *)conn.reply_data.data,
                                   conn.reply_data.len, &frame, NULL) == 0 &&
                  cv_agent_decode_challenge(&frame, &challenge) == 0,
              "decode challenge for wrong passphrase");
        cv_agent_buffer_clear(&buf);
        cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
        CHECK(cv_agent_compute_client_proof(
                  &arena, proto_client, client_nonce, challenge.server_nonce,
                  1, 2, salt, NULL, "different-version", 17, challenge_tag,
                  version_tag, NULL, 0) == 0 &&
                  cv_agent_format_proof(&buf, challenge_tag, version_tag) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                       &frame, &err_code) == 0 &&
                  cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
              "incompatible version proof handled");
    }
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_INCOMPATIBLE_VERSION &&
              grants.global_count == 0 && conn.challenge == NULL,
          "version mismatch rejected without grant");
    cv_agent_parsed_reply_clear(&parsed);
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);

    state_test_conn_reset(&conn, &arena);
    CHECK(cv_agent_format_proof(&buf, challenge_tag, version_tag) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "PROOF out of order handled");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.err_code == CV_AGENT_ERR_MALFORMED &&
              grants.global_count == 0,
          "out-of-order proof rejected");
    cv_agent_parsed_reply_clear(&parsed);
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);

    /* CSPRNG failure fails closed. */
    ctx.random_fail = 1;
    state_test_conn_reset(&conn, &arena);
    CHECK(cv_agent_format_grant_request(&buf, 1, 2, client_nonce, salt, NULL) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "grant request with CSPRNG failure handled");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.err_code == CV_AGENT_ERR_INTERNAL &&
              grants.global_count == 0 && conn.challenge == NULL &&
              !conn.grant_pending,
          "CSPRNG failure fails closed");
    cv_agent_parsed_reply_clear(&parsed);
    ctx.random_fail = 0;
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);

    /* A global grant is added and expires at its fake-clock deadline while a
     * dead shell anchor revokes only its own grant. */
    ctx.now_ms = 5000;
    state_test_conn_reset(&conn, &arena);
    CHECK(cv_agent_format_grant_request(&buf, 1, 2, client_nonce, salt, NULL) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "global grant challenge");
    {
        cv_agent_challenge challenge;
        CHECK(cv_agent_frame_parse((const unsigned char *)conn.reply_data.data,
                                   conn.reply_data.len, &frame, NULL) == 0 &&
                  cv_agent_decode_challenge(&frame, &challenge) == 0,
              "decode global challenge");
        cv_agent_buffer_clear(&buf);
        cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
        CHECK(cv_agent_compute_client_proof(
                  &arena, proto_client, client_nonce, challenge.server_nonce,
                  1, 2, salt, NULL, CV_BUILD_VERSION,
                  strlen(CV_BUILD_VERSION), challenge_tag, version_tag, NULL,
                  0) == 0 &&
                  cv_agent_format_proof(&buf, challenge_tag, version_tag) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                       &frame, &err_code) == 0 &&
                  cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
              "global proof accepted");
    }
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_OK && grants.global_count == 1 &&
              grants.global[0] == 5000ULL + 2ULL * 1000ULL,
          "global grant deadline from fake clock");
    cv_agent_parsed_reply_clear(&parsed);
    ctx.anchor_alive = 0;
    cv_grant_state_prune(&grants, 5000, state_test_anchor_alive, &ctx);
    CHECK(grants.shell_count == 0 && grants.global_count == 1,
          "dead shell anchor revokes only shell grant");
    cv_grant_state_prune(&grants, 7000, state_test_anchor_alive, &ctx);
    CHECK(grants.global_count == 0, "global grant expires at deadline");

    /* LOCK is accepted once and cannot replace a pending grant challenge. */
    ctx.random_seq = 1;
    ctx.anchor_alive = 1;
    /* Real CSPRNG challenges are distinct across connections too. */
    {
        unsigned char seen[4][CV_AGENT_SERVER_NONCE_LEN];
        server.random_bytes = NULL;
        for (size_t i = 0; i < 4; i++) {
            cv_agent_challenge challenge;

            state_test_conn_reset(&conn, &arena);
            cv_agent_buffer_clear(&buf);
            cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
            CHECK(cv_agent_format_grant_request(&buf, 0, 30, client_nonce,
                                                salt, &anchor) == 0 &&
                      cv_agent_frame_parse((const unsigned char *)buf.data,
                                           buf.len, &frame, &err_code) == 0 &&
                      cv_agent_protocol_handle_frame(&conn, &server, &frame) ==
                          0 &&
                      cv_agent_frame_parse(
                          (const unsigned char *)conn.reply_data.data,
                          conn.reply_data.len, &frame, NULL) == 0 &&
                      cv_agent_decode_challenge(&frame, &challenge) == 0,
                  "real CSPRNG challenge");
            memcpy(seen[i], challenge.server_nonce, sizeof(seen[i]));
            for (size_t j = 0; j < i; j++) {
                CHECK(memcmp(seen[i], seen[j], sizeof(seen[i])) != 0,
                      "real CSPRNG challenges distinct");
            }
        }
        server.random_bytes = state_test_random;
    }

    state_test_conn_reset(&conn, &arena);
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_grant_request(&buf, 0, 30, client_nonce, salt, &anchor) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "challenge before lock during proof phase");
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_lock(&buf) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "lock during proof phase handled");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_ERR_INVALID &&
              !conn.lock_requested && conn.challenge == NULL,
          "lock during proof phase rejected");
    cv_agent_parsed_reply_clear(&parsed);
    state_test_conn_reset(&conn, &arena);
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    CHECK(cv_agent_format_lock(&buf) == 0 &&
              cv_agent_frame_parse((const unsigned char *)buf.data, buf.len,
                                   &frame, &err_code) == 0 &&
              cv_agent_protocol_handle_frame(&conn, &server, &frame) == 0,
          "lock accepted");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(state_test_parse_reply(&conn, &parsed) == 0 &&
              parsed.code == CV_AGENT_RESULT_OK && conn.lock_requested,
          "lock reply and flag");
    cv_agent_parsed_reply_clear(&parsed);

    /* Text field injection is rejected; unauthorized GET is closed without a
     * state change or reply bytes. */
    {
        const unsigned char bad_chars[] = {0, '\r', '\n'};
        for (size_t i = 0; i < sizeof(bad_chars); i++) {
            char injected[8] = {'a', 'l', 'i', 'c', 'e', 'b', 'o', 'b'};
            cv_agent_buffer bad;
            cv_agent_request req;

            injected[2] = (char)bad_chars[i];
            cv_agent_buffer_init_arena(&bad, CV_AGENT_REQUEST_MAX, &arena);
            CHECK(cv_agent_frame_begin(&bad, CV_AGENT_OPCODE_GET_REQUEST) ==
                      0 &&
                      cv_agent_frame_append_field(&bad, "https", 5) == 0 &&
                      cv_agent_frame_append_field(&bad, "example.com", 11) ==
                          0 &&
                      cv_agent_frame_append_field(&bad, "vibe", 4) == 0 &&
                      cv_agent_frame_append_field(&bad, injected,
                                                  sizeof(injected)) == 0 &&
                      cv_agent_frame_finish(&bad) == 0 &&
                      cv_agent_frame_parse((const unsigned char *)bad.data,
                                           bad.len, &frame, &err_code) == 0,
                  "build field injection frame");
            memset(&req, 0, sizeof(req));
            CHECK(cv_agent_parse_get_request(&frame, &req) != 0,
                  "injected username field rejected");
            cv_agent_buffer_clear(&bad);
        }
    }
    state_test_conn_reset(&conn, &arena);
    cv_agent_buffer_clear(&buf);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REQUEST_MAX, &arena);
    {
        cv_agent_request req;
        cv_entry entry;
        memset(&entry, 0, sizeof(entry));
        snprintf(entry.protocol, sizeof(entry.protocol), "%s", "https");
        snprintf(entry.host, sizeof(entry.host), "%s", "example.com");
        snprintf(entry.path, sizeof(entry.path), "%s", "vibe");
        snprintf(entry.username, sizeof(entry.username), "%s", "alice");
        CHECK(cv_agent_request_copy(&req, CV_AGENT_OP_GET, "/vault/test",
                                    &entry) == 0 &&
                  cv_agent_format_request(&buf, &req) == 0 &&
                  cv_agent_frame_parse((const unsigned char *)buf.data,
                                       buf.len, &frame, &err_code) == 0,
              "build unauthorized get");
        cv_agent_request_clear(&req);
    }
    CHECK(cv_agent_protocol_handle_frame(&conn, &server, &frame) < 0 &&
              grants.shell_count == 0 && grants.global_count == 0 &&
              conn.reply_data.len == 0,
          "unauthorized get closed without reply");

    cv_agent_buffer_clear(&buf);
    cv_agent_protocol_clear(&conn);
    cv_grant_state_free(&grants);
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_agent_grant_pruning(void)
{
    cv_grant_state grants;
    cv_process_identity anchor1 = {.pid = 10, .start = 100};
    cv_process_identity anchor2 = {.pid = 20, .start = 200};
    unsigned long long dead_pid = 10;

    cv_grant_state_init(&grants);
    CHECK(cv_grant_state_add_shell(&grants, &anchor1, 2500) == 0 &&
              cv_grant_state_add_shell(&grants, &anchor2, 5000) == 0 &&
              cv_grant_state_add_global(&grants, 4000) == 0 &&
              cv_grant_state_add_global(&grants, 7000) == 0,
          "add grants for pruning");
    cv_grant_state_prune(&grants, 2499, alive_cb, &dead_pid);
    CHECK(grants.shell_count == 1 && grants.shell[0].anchor.pid == 20 &&
              grants.global_count == 2,
          "prune removes dead anchor and keeps live grants");
    CHECK(cv_grant_state_next_deadline(&grants) == 4000,
          "next deadline after shell pruning");
    cv_grant_state_prune(&grants, 4000, alive_cb, &dead_pid);
    CHECK(grants.global_count == 1 && grants.global[0] == 7000 &&
              grants.shell_count == 1,
          "deadline equal to now expires");
    cv_grant_state_prune(&grants, 5000, alive_cb, &dead_pid);
    CHECK(grants.shell_count == 0 && grants.global_count == 1,
          "shell expiry leaves global grant");
    cv_grant_state_prune(&grants, 7000, alive_cb, &dead_pid);
    CHECK(!cv_grant_state_has_grants(&grants),
          "all expired grants pruned");
    cv_grant_state_free(&grants);

    cv_grant_state_init(&grants);
    CHECK(cv_grant_state_add_shell(&grants, &anchor2, 9000) == 0 &&
              cv_grant_state_add_global(&grants, 4000) == 0,
          "add independent grants");
    cv_grant_state_prune(&grants, 4000, alive_cb, &dead_pid);
    CHECK(grants.global_count == 0 && grants.shell_count == 1,
          "global expiry leaves shell grant");
    cv_grant_state_free(&grants);
    return 0;
}

#ifdef _WIN32
int cv_test_win_select_anchor(const unsigned long *pids,
                              const unsigned long *ppids,
                              const unsigned long long *created,
                              const unsigned char *msys_shell,
                              size_t count, unsigned long client_pid,
                              unsigned long *anchor_pid_out,
                              unsigned long long *anchor_start_out);
#endif

int cv_unit_win_anchor_selection(void)
{
#ifdef _WIN32
    unsigned long out_pid = 0;
    unsigned long long out_start = 0;
    const unsigned long msys_pids[] = {100, 200, 300, 400, 500};
    const unsigned long msys_ppids[] = {0, 100, 200, 300, 400};
    const unsigned long long msys_created[] = {1000, 1010, 1020, 1030, 1040};
    const unsigned char msys_flags[] = {0, 1, 1, 1, 0};
    const unsigned long cmd_pids[] = {100, 500};
    const unsigned long cmd_ppids[] = {0, 100};
    const unsigned long long cmd_created[] = {1000, 1040};
    const unsigned char cmd_flags[] = {0, 0};
    const unsigned long single_pids[] = {100, 250, 500};
    const unsigned long single_ppids[] = {0, 100, 250};
    const unsigned long long single_created[] = {1000, 1010, 1040};
    const unsigned char single_flags[] = {0, 1, 0};
    const unsigned long gap_pids[] = {300, 500};
    const unsigned long gap_ppids[] = {200, 300};
    const unsigned long long gap_created[] = {1020, 1040};
    const unsigned char gap_flags[] = {1, 0};
    const unsigned long long bad_created[] = {1000, 1010, 1005, 1030, 1040};

    CHECK(cv_test_win_select_anchor(msys_pids, msys_ppids, msys_created,
                                    msys_flags, 5, 500, &out_pid,
                                    &out_start) == 0 &&
              out_pid == 200 && out_start == 1010,
          "skip transient MSYS bash proxy to persistent shell");
    CHECK(cv_test_win_select_anchor(cmd_pids, cmd_ppids, cmd_created,
                                    cmd_flags, 2, 500, &out_pid,
                                    &out_start) == 0 &&
              out_pid == 100,
          "keep immediate non-MSYS shell parent");
    CHECK(cv_test_win_select_anchor(single_pids, single_ppids,
                                    single_created, single_flags, 3, 500,
                                    &out_pid, &out_start) == 0 &&
              out_pid == 250,
          "single MSYS shell parent is not skipped past non-MSYS parent");
    CHECK(cv_test_win_select_anchor(gap_pids, gap_ppids, gap_created,
                                    gap_flags, 2, 500, &out_pid,
                                    &out_start) != 0,
          "missing MSYS parent chain fails closed");
    CHECK(cv_test_win_select_anchor(msys_pids, msys_ppids, bad_created,
                                    msys_flags, 5, 500, &out_pid,
                                    &out_start) != 0,
          "non-monotonic MSYS chain fails closed");
    CHECK(cv_test_win_select_anchor(msys_pids, msys_ppids, msys_created,
                                    msys_flags, 5, 999, &out_pid,
                                    &out_start) != 0,
          "missing client fails closed");
    {
        unsigned long long long_created[80];
        unsigned long long_pids[80];
        unsigned long long_ppids[80];
        unsigned char long_flags[80];
        const unsigned long two_cycle_pids[] = {100, 200, 500};
        const unsigned long two_cycle_ppids[] = {200, 100, 200};
        const unsigned long long two_cycle_created[] = {1000, 1000, 1000};
        const unsigned char two_cycle_flags[] = {1, 1, 0};
        const unsigned long self_pids[] = {100, 500};
        const unsigned long self_ppids[] = {100, 100};
        const unsigned long long self_created[] = {1000, 1000};
        const unsigned char self_flags[] = {1, 0};

        for (size_t i = 0; i < 80; i++) {
            long_created[i] = 1000ULL + (unsigned long long)i;
            long_pids[i] = (unsigned long)(100 + i);
            long_ppids[i] = i == 0 ? 0 : (unsigned long)(100 + i - 1);
            long_flags[i] = (unsigned char)(i == 0 ? 0 : 1);
        }
        /* The last entry is the client and the chain is > 64 MSYS shells. */
        CHECK(cv_test_win_select_anchor(long_pids, long_ppids, long_created,
                                        long_flags, 80, 179, &out_pid,
                                        &out_start) != 0,
              "oversized MSYS shell chain fails closed");
        CHECK(cv_test_win_select_anchor(two_cycle_pids, two_cycle_ppids,
                                        two_cycle_created, two_cycle_flags,
                                        3, 500, &out_pid,
                                        &out_start) != 0,
              "MSYS shell two-node cycle fails closed");
        CHECK(cv_test_win_select_anchor(self_pids, self_ppids,
                                        self_created, self_flags, 2, 500,
                                        &out_pid, &out_start) != 0,
              "MSYS shell self-cycle fails closed");
    }
#else
    (void)0;
#endif
    return 0;
}

int cv_unit_win_env_unicode(void)
{
#ifdef _WIN32
    const wchar_t block[] =
        L"PATH=C:\\bin\0"
        L"VALLETTY_PASSPHRASE=secret\0"
        L"git_credential_vault_passphrase=other\0"
        L"GİT_CREDENTIAL_VAULT_PASSPHRASE=not-a-match\0"
        L"HOME=C:\\user\0\0";
    const wchar_t name[] = L"VALLETTY_PASSPHRASE";
    wchar_t copy[sizeof(block) / sizeof(block[0])];
    wchar_t filtered[sizeof(block) / sizeof(block[0])];
    char ansi[512];
    size_t ansi_len = 0;
    size_t needed;

    memcpy(copy, block, sizeof(block));
    CHECK(cv_env_block_has_w(block, name) == 1,
          "wide env detects passphrase name");
    CHECK(cv_env_block_has_w(block, L"PAſſWORD") == 0,
          "wide env rejects unrelated Unicode name");
    needed = cv_env_block_filter_size_w(block, name);
    CHECK(needed > 0 && needed <= sizeof(filtered) / sizeof(filtered[0]),
          "wide filter size bounded");
    CHECK(cv_env_block_filter_w(block, name, filtered, needed) == 0,
          "wide filter succeeds");
    CHECK(cv_env_block_has_w(filtered, name) == 0,
          "wide filter removes all case variants");
    {
        int found_path = 0;
        int found_home = 0;
        const wchar_t *entry;

        for (entry = filtered; *entry != L'\0'; entry += wcslen(entry) + 1) {
            if (wcscmp(entry, L"PATH=C:\\bin") == 0) {
                found_path = 1;
            }
            if (wcscmp(entry, L"HOME=C:\\user") == 0) {
                found_home = 1;
            }
        }
        CHECK(found_path && found_home,
              "wide filter preserves non-passphrase entries");
    }
    CHECK(memcmp(copy, block, sizeof(block)) == 0,
          "wide filter leaves source env block unchanged");
    CHECK(cv_test_win_filter_env(block, ansi, sizeof(ansi), &ansi_len) == 0 &&
              ansi_len > 0,
          "wide env conversion succeeds");
    CHECK(!contains_bytes((const unsigned char *)ansi, ansi_len,
                          (const unsigned char *)"secret", 6) &&
              !contains_bytes((const unsigned char *)ansi, ansi_len,
                              (const unsigned char *)"other", 5),
          "converted agent env excludes passphrase values");
    CHECK(contains_bytes((const unsigned char *)ansi, ansi_len,
                         (const unsigned char *)"PATH=C:\\bin", 11) &&
              contains_bytes((const unsigned char *)ansi, ansi_len,
                             (const unsigned char *)"HOME=C:\\user", 12),
          "converted agent env preserves other variables");
#endif
    return 0;
}

int cv_unit_win_process_identity_single_handle(void)
{
#ifdef _WIN32
    cv_win_identity own;
    cv_win_identity ident;
    unsigned long long created = 0;
    int alive = 0;
    unsigned long pid = (unsigned long)cv_getpid();

    CHECK(cv_test_win_current_identity(&own) == 0 && own.sid[0] != '\0',
          "current Windows identity");
    cv_test_win_process_open_reset();
    CHECK(cv_test_win_process_identity(pid, &created, &ident, &alive) == 0 &&
              alive && created != 0 && strcmp(ident.sid, own.sid) == 0,
          "current process identity succeeds");
    CHECK(cv_test_win_process_open_count() == 1,
          "process identity opens one handle");

    cv_test_win_process_fail_token(1);
    cv_test_win_process_open_reset();
    memset(&ident, 0x5a, sizeof(ident));
    created = 99;
    alive = 99;
    CHECK(cv_test_win_process_identity(pid, &created, &ident, &alive) != 0 &&
              created == 0 && alive == 0 && ident.sid[0] == '\0',
          "token query failure fails closed");
    CHECK(cv_test_win_process_open_count() == 1,
          "token failure does not reopen PID");
    cv_test_win_process_fail_token(0);
    CHECK(cv_test_win_process_identity(0, &created, &ident, &alive) != 0,
          "zero PID rejected");
#endif
    return 0;
}

int cv_unit_win_overlapped_cleanup(void)
{
#ifdef _WIN32
    CHECK(cv_test_win_overlapped_cleanup() == 0,
          "pending Windows overlapped I/O is canceled and drained");
#endif
    return 0;
}

int cv_unit_win_file_and_server_identity(void)
{
#ifdef _WIN32
    char temp_dir[MAX_PATH];
    char dir_path[MAX_PATH];
    char private_path[MAX_PATH];
    char public_dir[MAX_PATH];
    char public_path[MAX_PATH];
    char pipe_name[160];
    cv_win_identity own;
    cv_win_identity peer;
    cv_win_identity daemon;
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    HANDLE h = INVALID_HANDLE_VALUE;
    HANDLE server = INVALID_HANDLE_VALUE;
    HANDLE client = INVALID_HANDLE_VALUE;
    DWORD server_pid = 0;
    char err[256] = {0};
    int is_private = 0;
    int fd;
    int ok = 0;

    CHECK(cv_test_win_current_identity(&own) == 0 && own.sid[0] != '\0',
          "current identity for file/server checks");
    CHECK(GetTempPathA(sizeof(temp_dir), temp_dir) > 0, "temp path");
    snprintf(dir_path, sizeof(dir_path), "%scv-test-dir-%lu", temp_dir,
             (unsigned long)GetCurrentProcessId());
    RemoveDirectoryA(dir_path);
    CHECK(cv_mkdir_p(dir_path, err, sizeof(err)) == 0 &&
              cv_validate_private_dir(dir_path, err, sizeof(err)) == 0,
          "created private directory validates");
    snprintf(public_dir, sizeof(public_dir), "%s/public-dir", dir_path);
    RemoveDirectoryA(public_dir);
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(
              "D:P(A;;FA;;;WD)", SDDL_REVISION_1, &sd, NULL),
          "build permissive test directory DACL");
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    CHECK(CreateDirectoryA(public_dir, &sa), "create permissive directory");
    LocalFree(sd);
    sd = NULL;
    CHECK(cv_validate_private_dir(public_dir, err, sizeof(err)) != 0,
          "permissive directory rejected");
    RemoveDirectoryA(public_dir);
    snprintf(private_path, sizeof(private_path), "%s/lock", dir_path);
    DeleteFileA(private_path);
    fd = cv_open_private_lock(private_path);
    CHECK(fd >= 0 && cv_fd_mode_private(fd, &is_private) == 0 && is_private,
          "private lock file uses current-user-only DACL");
    close(fd);
    fd = cv_open_read_safe(private_path);
    CHECK(fd >= 0 && cv_fd_mode_private(fd, &is_private) == 0 && is_private,
          "safe open verifies private lock file");
    close(fd);

    snprintf(public_path, sizeof(public_path), "%s/public", dir_path);
    DeleteFileA(public_path);
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(
              "D:P(A;;FA;;;WD)", SDDL_REVISION_1, &sd, NULL),
          "build permissive test DACL");
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    h = CreateFileA(public_path, GENERIC_READ | GENERIC_WRITE, 0, &sa,
                    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    LocalFree(sd);
    sd = NULL;
    CHECK(h != INVALID_HANDLE_VALUE, "create permissive file");
    CloseHandle(h);
    fd = cv_open_read_safe(public_path);
    CHECK(fd >= 0 && cv_fd_mode_private(fd, &is_private) == 0 && is_private,
          "Windows file accepted regardless of DACL");
    close(fd);

    peer = own;
    daemon = own;
    CHECK(cv_test_win_peer_identity_ok(&peer, &daemon, 1) == 1,
          "peer identity accepts same SID/integrity/session");
    peer.integrity = own.integrity > 0 ? own.integrity - 1 : 0;
    CHECK(cv_test_win_peer_identity_ok(&peer, &daemon, 1) == 0,
          "peer identity rejects lower integrity");
    peer = own;
    peer.session = own.session + 1;
    CHECK(cv_test_win_peer_identity_ok(&peer, &daemon, 1) == 0 &&
              cv_test_win_peer_identity_ok(&peer, &daemon, 0) == 1,
          "shell grant rejects different session while global accepts");
    peer = own;
    snprintf(peer.sid, sizeof(peer.sid), "%s", "S-1-5-21-0-0-0-9999");
    CHECK(cv_test_win_peer_identity_ok(&peer, &daemon, 1) == 0,
          "peer identity rejects different SID");

    snprintf(pipe_name, sizeof(pipe_name),
             "\\\\.\\pipe\\cv-verify-test-%lu",
             (unsigned long)GetCurrentProcessId());
    server = CreateNamedPipeA(
        pipe_name, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0,
        NULL);
    CHECK(server != INVALID_HANDLE_VALUE, "create verification pipe");
    client = CreateFileA(
        pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    CHECK(client != INVALID_HANDLE_VALUE, "connect verification client");
    (void)ConnectNamedPipe(server, NULL);

    CHECK(cv_test_win_verify_pipe_server(client, 2, &own, &server_pid, err,
                                         sizeof(err)) == 0 &&
              server_pid != 0,
          "pipe server identity accepted for matching override");
    peer = own;
    peer.integrity = own.integrity > 0 ? own.integrity - 1 : 0;
    CHECK(cv_test_win_verify_pipe_server(client, 2, &peer, NULL, err,
                                         sizeof(err)) != 0,
          "lower-integrity pipe server rejected");
    peer = own;
    snprintf(peer.sid, sizeof(peer.sid), "%s", "S-1-5-21-0-0-0-9999");
    CHECK(cv_test_win_verify_pipe_server(client, 2, &peer, NULL, err,
                                         sizeof(err)) != 0,
          "different-SID pipe server rejected");
    peer = own;
    peer.session = own.session + 1;
    CHECK(cv_test_win_verify_pipe_server(client, 2, &peer, NULL, err,
                                         sizeof(err)) != 0,
          "different-session pipe server rejected");
    CHECK(cv_test_win_verify_pipe_server(client, 1, NULL, NULL, err,
                                         sizeof(err)) != 0 &&
              cv_test_win_verify_pipe_server(client, 3, &own, NULL, err,
                                             sizeof(err)) != 0 &&
              cv_test_win_verify_pipe_server(client, 4, NULL, NULL, err,
                                             sizeof(err)) != 0,
          "query failure, dead server, and missing server rejected");

    CloseHandle(client);
    CloseHandle(server);
    DeleteFileA(public_path);
    DeleteFileA(private_path);
    RemoveDirectoryA(dir_path);
    (void)ok;
#endif
    return 0;
}

int cv_unit_vault_default_path(void)
{
    char out[512];
    char err[256] = {0};

    CHECK(set_env_value("VALLETTY_VAULT", NULL) == 0 &&
              set_env_value("XDG_CONFIG_HOME", NULL) == 0 &&
              set_env_value("HOME", NULL) == 0,
          "clear path environment");
    CHECK(cv_vault_default_path(out, sizeof(out), err, sizeof(err)) != 0 &&
              strstr(err, "HOME is not set") != NULL,
          "missing home is an error");
    CHECK(set_env_value("HOME", "/home/alice") == 0, "set HOME");
    CHECK(cv_vault_default_path(out, sizeof(out), err, sizeof(err)) == 0 &&
              strcmp(out, "/home/alice/.config/valletty/vault") == 0,
          "default path under home");
    CHECK(set_env_value("XDG_CONFIG_HOME", "/tmp/xdg") == 0, "set XDG");
    CHECK(cv_vault_default_path(out, sizeof(out), err, sizeof(err)) == 0 &&
              strcmp(out, "/tmp/xdg/valletty/vault") == 0,
          "xdg path overrides home");
    CHECK(set_env_value("VALLETTY_VAULT", "/var/vault") == 0,
          "set explicit vault env");
    CHECK(cv_vault_default_path(out, sizeof(out), err, sizeof(err)) == 0 &&
              strcmp(out, "/var/vault") == 0,
          "explicit env overrides xdg");
    CHECK(cv_vault_default_path(out, 4, err, sizeof(err)) != 0 &&
              strstr(err, "too long") != NULL,
          "short buffer rejected");
    return 0;
}

int cv_unit_file_path_keys(void)
{
    char encoded[CV_MAX_PATH];
    char decoded[CV_MAX_PATH];
    char err[256] = {0};

    CHECK(cv_file_path_encode("/home/alice/proj/.env.age", encoded,
                              sizeof(encoded), err, sizeof(err)) == 0 &&
              strcmp(encoded, "/home/alice/proj/.env.age") == 0 &&
              cv_file_path_key_valid(encoded),
          "posix absolute file path key");
    CHECK(cv_file_path_encode("/home/al ice/a%b\\.age", encoded,
                              sizeof(encoded), err, sizeof(err)) == 0 &&
              strcmp(encoded, "/home/al%20ice/a%25b%5C.age") == 0 &&
              cv_file_path_validate(encoded, decoded, sizeof(decoded), err,
                                    sizeof(err)) == 0 &&
              strcmp(decoded, "/home/al ice/a%b\\.age") == 0,
          "posix encoded special file path bytes");
    CHECK(cv_file_path_encode("c:/Users/John Doe/.env.age", encoded,
                              sizeof(encoded), err, sizeof(err)) == 0 &&
              strcmp(encoded, "C%3A/Users/John%20Doe/.env.age") == 0 &&
              cv_file_path_validate(encoded, decoded, sizeof(decoded), err,
                                    sizeof(err)) == 0 &&
              strcmp(decoded, "C:/Users/John Doe/.env.age") == 0,
          "windows drive path case and encoding");
    CHECK(cv_file_path_encode("//server/share/dir/.env.age", encoded,
                              sizeof(encoded), err, sizeof(err)) == 0 &&
              strcmp(encoded, "//server/share/dir/.env.age") == 0 &&
              cv_file_path_key_valid(encoded),
          "windows unc path key");
    CHECK(!cv_file_path_key_valid("home/alice/.env.age") &&
              !cv_file_path_key_valid("c%3A/Users/a/.env.age") &&
              !cv_file_path_key_valid("/home/a%2Fb/.env.age") &&
              !cv_file_path_key_valid("/home/a%2/blah") &&
              !cv_file_path_key_valid("/home/a/../b/.env.age") &&
              !cv_file_path_key_valid("/home/a%0A/.env.age") &&
              !cv_file_path_key_valid(""),
          "invalid file path keys rejected");
    return 0;
}

int cv_unit_age_roundtrip(void)
{
    cv_secret_arena arena;
    cv_secret_arena work;
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    unsigned char *plain = NULL;
    size_t plain_len = 0;
    unsigned int log_n = 0;
    const char *pass = "age-test-passphrase";
    const char *text = "HELLO=world\nQUOTED=\"two words\"\n";
    char err[256] = {0};

    cv_secret_arena_init(&arena);
    cv_secret_arena_init(&work);
    CHECK(cv_age_encrypt(&arena, pass, strlen(pass), 10,
                         (const unsigned char *)text, strlen(text), &blob,
                         &blob_len, err, sizeof(err)) == 0,
          "age encrypt");
    CHECK(blob != NULL && blob_len > 16 &&
              memcmp(blob, "age-encryption.org/v1\n-> scrypt ", 30) == 0 &&
              !contains_bytes(blob, blob_len, (const unsigned char *)text,
                              strlen(text)),
          "age header and no plaintext leak");
    CHECK(cv_age_decrypt(&work, pass, strlen(pass), blob, blob_len, &plain,
                         &plain_len, &log_n, err, sizeof(err)) == 0 &&
              log_n == 10 && plain != NULL && plain_len == strlen(text) &&
              memcmp(plain, text, plain_len) == 0,
          "age roundtrip");
    {
        unsigned char *bad = NULL;
        size_t bad_len = 0;
        unsigned char *saved = plain;
        plain = NULL;
        CHECK(cv_age_decrypt(&work, "wrong", 5, blob, blob_len, &bad,
                             &bad_len, &log_n, err, sizeof(err)) != 0 &&
                  bad == NULL && bad_len == 0,
              "age wrong password fails closed");
        CHECK(strstr(err, "wrong age password") != NULL,
              "age wrong password error uses password terminology");
        plain = saved;
    }
    {
        unsigned char *tampered = NULL;
        size_t tampered_len = 0;
        unsigned char *bad = NULL;
        CHECK(cv_secret_arena_alloc_ordinary(&arena, blob_len, (void **)&tampered,
                                             err, sizeof(err)) == 0,
              "allocate tampered age copy");
        memcpy(tampered, blob, blob_len);
        tampered[tampered_len = blob_len - 1] ^= 0x01;
        CHECK(cv_age_decrypt(&work, pass, strlen(pass), tampered, tampered_len,
                             &bad, &tampered_len, &log_n, err,
                             sizeof(err)) != 0 &&
                  bad == NULL,
              "age tampered payload fails");
    }
    {
        unsigned char *empty_blob = NULL;
        size_t empty_blob_len = 0;
        unsigned char *empty_plain = NULL;
        size_t empty_plain_len = 1;
        CHECK(cv_age_encrypt(&arena, pass, strlen(pass), 10,
                             (const unsigned char *)"", 0, &empty_blob,
                             &empty_blob_len, err, sizeof(err)) == 0 &&
                  cv_age_decrypt(&work, pass, strlen(pass), empty_blob,
                                 empty_blob_len, &empty_plain,
                                 &empty_plain_len, &log_n, err,
                                 sizeof(err)) == 0 &&
                  empty_plain_len == 0,
              "age empty payload roundtrip");
    }
    cv_secret_arena_release(&work);
    cv_secret_arena_release(&arena);
    return 0;
}

static const char *find_env_value(const cv_env_var *vars, size_t count,
                                  const char *name)
{
    for (size_t i = 0; i < count; i++) {
        if (strcmp(vars[i].name, name) == 0) return vars[i].value;
    }
    return NULL;
}

int cv_unit_dotenv_parse(void)
{
    cv_secret_arena arena;
    cv_env_var *vars = NULL;
    size_t count = 0;
    char err[256] = {0};
    const char *text =
        "# comment\n"
        "export A=hello world\n"
        "B=\"MULTI WORD VALUE\"\n"
        "C='literal $B # hash'\n"
        "D=\"line1\\nline2\\tend\"\n"
        "E=value # inline\n"
        "F=foo#bar\n"
        "G= # comment\n"
        "H=\n";

    cv_secret_arena_init(&arena);
    CHECK(cv_dotenv_parse(&arena, (const unsigned char *)text, strlen(text),
                          &vars, &count, err, sizeof(err)) == 0 &&
              count == 8,
          "parse dotenv example");
    CHECK(strcmp(find_env_value(vars, count, "A"), "hello world") == 0 &&
              strcmp(find_env_value(vars, count, "B"),
                     "MULTI WORD VALUE") == 0 &&
              strcmp(find_env_value(vars, count, "C"),
                     "literal $B # hash") == 0 &&
              strcmp(find_env_value(vars, count, "D"),
                     "line1\nline2\tend") == 0 &&
              strcmp(find_env_value(vars, count, "E"), "value") == 0 &&
              strcmp(find_env_value(vars, count, "F"), "foo#bar") == 0 &&
              strcmp(find_env_value(vars, count, "G"), "") == 0 &&
              strcmp(find_env_value(vars, count, "H"), "") == 0,
          "dotenv values");
    cv_secret_arena_release(&arena);

    cv_secret_arena_init(&arena);
    {
        const char *dup = "A=1\nA=2\n";
        CHECK(cv_dotenv_parse(&arena, (const unsigned char *)dup, strlen(dup),
                              &vars, &count, err, sizeof(err)) != 0,
              "duplicate dotenv key rejected");
    }
    cv_secret_arena_release(&arena);

    cv_secret_arena_init(&arena);
    {
        const char *bad = "1BAD=x\n";
        CHECK(cv_dotenv_parse(&arena, (const unsigned char *)bad, strlen(bad),
                              &vars, &count, err, sizeof(err)) != 0,
              "invalid dotenv key rejected");
    }
    cv_secret_arena_release(&arena);
    return 0;
}

int cv_unit_vault_file_entry_codec(void)
{
    cv_vault v;
    cv_vault parsed;
    cv_entry e;
    char text[4096];
    size_t text_len = 0;
    char err[256] = {0};

    CHECK(setup_memory_vault(&v) == 0, "file entry vault setup");
    memset(&e, 0, sizeof(e));
    memcpy(e.protocol, "file", 5);
    snprintf(e.path, sizeof(e.path), "%s", "/tmp/dir%20x/.env.age");
    memcpy(e.password, "age-pass", 9);
    CHECK(cv_vault_put(&v, &e) == 0, "put file entry");
    CHECK(serialize_vault(&v, text, sizeof(text), &text_len) == 0,
          "serialize file entry vault");
    CHECK(strstr(text, "protocol=file\nhost=\npath=/tmp/dir%20x/.env.age\n") !=
              NULL,
          "file entry serializes empty host");
    CHECK(strstr(text, "username=\npassword=age-pass\n") != NULL,
          "file entry serializes empty username");
    memset(&parsed, 0, sizeof(parsed));
    CHECK(parse_vault(text, text_len, &parsed, err, sizeof(err)) == 0 &&
              parsed.count == 1 &&
              parsed.entries[0].host[0] == '\0' &&
              parsed.entries[0].username[0] == '\0' &&
              strcmp(parsed.entries[0].path, "/tmp/dir%20x/.env.age") == 0,
          "parse file entry preserves empty host and leading slash key");
    cv_vault_clear(&parsed);
    cv_vault_clear(&v);

    {
        const char *legacy =
            "vault 1\nentry\nprotocol=file\nhost=localhost\n"
            "path=/tmp/dir%20x/.env.age\nusername=env\n"
            "password=age-pass\n";
        memcpy(text, legacy, strlen(legacy) + 1);
        memset(&parsed, 0, sizeof(parsed));
        CHECK(parse_vault(text, strlen(legacy), &parsed, err, sizeof(err)) ==
                  0 &&
                  parsed.count == 1 && parsed.entries[0].host[0] == '\0' &&
                  parsed.entries[0].username[0] == '\0',
              "parse legacy file entry localhost host as empty");
        cv_vault_clear(&parsed);
    }

    CHECK(setup_memory_vault(&v) == 0, "bad file entry vault setup");
    memset(&e, 0, sizeof(e));
    memcpy(e.protocol, "file", 5);
    snprintf(e.path, sizeof(e.path), "%s", "/tmp/../x/.env.age");
    memcpy(e.password, "age-pass", 9);
    CHECK(cv_vault_put(&v, &e) == 0 &&
              serialize_vault(&v, text, sizeof(text), &text_len) != 0,
          "reject bad file entry path on serialize");
    cv_vault_clear(&v);

    CHECK(setup_memory_vault(&v) == 0, "file username reject setup");
    memset(&e, 0, sizeof(e));
    memcpy(e.protocol, "file", 5);
    snprintf(e.path, sizeof(e.path), "%s", "/tmp/dir%20x/.env.age");
    memcpy(e.username, "bob", 4);
    memcpy(e.password, "age-pass", 9);
    CHECK(cv_vault_put(&v, &e) == 0 &&
              serialize_vault(&v, text, sizeof(text), &text_len) != 0,
          "reject non-empty file entry username on serialize");
    cv_vault_clear(&v);
    return 0;
}
