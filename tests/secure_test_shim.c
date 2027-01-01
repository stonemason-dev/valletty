#include "secure.h"

#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "agent_core.h"
#include "credential.h"
#include "crypto.h"
#include "platform.h"

typedef struct {
    cv_secret_arena arena;
} cv_test_arena;

#ifdef CV_TEST_HOOKS
static int wipe_calls;
static int wipe_nonzero;

static void test_wipe_observer(const void *ptr, size_t size, void *ctx)
{
    const unsigned char *bytes = (const unsigned char *)ptr;

    (void)ctx;
    wipe_calls++;
    for (size_t i = 0; i < size; i++) {
        if (bytes[i] != 0) {
            wipe_nonzero++;
            break;
        }
    }
}
#endif

void *cv_test_arena_new(size_t limit)
{
    cv_test_arena *arena = (cv_test_arena *)calloc(1, sizeof(*arena));

    if (arena == NULL) {
        return NULL;
    }
    cv_secret_arena_init_limit(&arena->arena, limit);
    return arena;
}

void cv_test_arena_delete(void *handle)
{
    cv_test_arena *arena = (cv_test_arena *)handle;

    if (arena == NULL) {
        return;
    }
    cv_secret_arena_release(&arena->arena);
    free(arena);
}

int cv_test_arena_alloc(void *handle, size_t size, unsigned char **out,
                        char *err, size_t err_size)
{
    cv_test_arena *arena = (cv_test_arena *)handle;
    void *ptr = NULL;
    int rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (arena == NULL) {
        return -1;
    }
    rc = cv_secret_arena_alloc(&arena->arena, size, &ptr, err, err_size);
    if (rc == 0 && out != NULL) {
        *out = (unsigned char *)ptr;
    }
    return rc;
}

int cv_test_arena_alloc_map(void *handle, size_t size, unsigned char **out,
                            size_t *map_size, char *err, size_t err_size)
{
    cv_test_arena *arena = (cv_test_arena *)handle;
    void *ptr = NULL;
    int rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (map_size != NULL) {
        *map_size = 0;
    }
    if (arena == NULL) {
        return -1;
    }
    rc = cv_secret_arena_alloc_map(&arena->arena, size, &ptr, map_size, err,
                                   err_size);
    if (rc == 0 && out != NULL) {
        *out = (unsigned char *)ptr;
    }
    return rc;
}

int cv_test_arena_alloc_locked(void *handle, size_t size,
                               unsigned char **out, char *err,
                               size_t err_size)
{
    cv_test_arena *arena = (cv_test_arena *)handle;
    void *ptr = NULL;
    int rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (arena == NULL) {
        return -1;
    }
    rc = cv_secret_arena_alloc_locked(&arena->arena, size, &ptr, err,
                                      err_size);
    if (rc == 0 && out != NULL) {
        *out = (unsigned char *)ptr;
    }
    return rc;
}

int cv_test_arena_alloc_fallback(void *handle, size_t size,
                                 unsigned char **out, char *err,
                                 size_t err_size)
{
    cv_test_arena *arena = (cv_test_arena *)handle;
    void *ptr = NULL;
    int rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (arena == NULL) {
        return -1;
    }
    rc = cv_secret_arena_alloc_fallback(&arena->arena, size, &ptr, err,
                                        err_size);
    if (rc == 0 && out != NULL) {
        *out = (unsigned char *)ptr;
    }
    return rc;
}

int cv_test_arena_alloc_ordinary(void *handle, size_t size,
                                 unsigned char **out, char *err,
                                 size_t err_size)
{
    cv_test_arena *arena = (cv_test_arena *)handle;
    void *ptr = NULL;
    int rc;

    if (out != NULL) {
        *out = NULL;
    }
    if (arena == NULL) {
        return -1;
    }
    rc = cv_secret_arena_alloc_ordinary(&arena->arena, size, &ptr, err,
                                        err_size);
    if (rc == 0 && out != NULL) {
        *out = (unsigned char *)ptr;
    }
    return rc;
}

int cv_test_arena_degraded(void *handle)
{
    cv_test_arena *arena = (cv_test_arena *)handle;

    return arena == NULL ? 0 : cv_secret_arena_degraded(&arena->arena);
}

int cv_test_arena_free_checked(void *handle, void *ptr)
{
    cv_test_arena *arena = (cv_test_arena *)handle;

    if (arena == NULL) {
        return -1;
    }
    return cv_secret_arena_free(&arena->arena, ptr);
}

void cv_test_arena_free(void *handle, void *ptr)
{
    cv_test_arena *arena = (cv_test_arena *)handle;

    if (arena != NULL) {
        (void)cv_secret_arena_free(&arena->arena, ptr);
    }
}

void cv_test_arena_fail_alloc_after(int successful_allocs)
{
#ifdef CV_TEST_HOOKS
    cv_secret_arena_fail_alloc_after(successful_allocs);
#else
    (void)successful_allocs;
#endif
}

int cv_test_arena_invalid_free_count(void)
{
#ifdef CV_TEST_HOOKS
    return cv_secret_arena_invalid_free_count();
#else
    return 0;
#endif
}

void cv_test_arena_reset_invalid_free_count(void)
{
#ifdef CV_TEST_HOOKS
    cv_secret_arena_reset_invalid_free_count();
#endif
}

void cv_test_arena_release(void *handle)
{
    cv_test_arena *arena = (cv_test_arena *)handle;

    if (arena != NULL) {
        cv_secret_arena_release(&arena->arena);
    }
}

size_t cv_test_arena_used(void *handle)
{
    cv_test_arena *arena = (cv_test_arena *)handle;

    return arena == NULL ? 0 : cv_secret_arena_used(&arena->arena);
}

void cv_test_arena_observe_reset(void)
{
#ifdef CV_TEST_HOOKS
    wipe_calls = 0;
    wipe_nonzero = 0;
    cv_secret_arena_set_wipe_observer(test_wipe_observer, NULL);
#endif
}

void cv_test_arena_observe_clear(void)
{
#ifdef CV_TEST_HOOKS
    cv_secret_arena_set_wipe_observer(NULL, NULL);
#endif
}

int cv_test_arena_wipe_calls(void)
{
#ifdef CV_TEST_HOOKS
    return wipe_calls;
#else
    return 0;
#endif
}

int cv_test_arena_wipe_nonzero(void)
{
#ifdef CV_TEST_HOOKS
    return wipe_nonzero;
#else
    return 0;
#endif
}

int cv_test_crypto_failure_wipe(void)
{
    cv_secret_arena arena;
    unsigned char salt[16];
    unsigned char k_enc[32];
    unsigned char k_auth[32];
    unsigned char *plain = NULL;
    unsigned char *blob = NULL;
    unsigned char *bad_plain = NULL;
    size_t blob_len = 0;
    size_t bad_len = 0;
    cv_crypto_info info;
    char crypt_err[256] = {0};
    int rc = -1;

    cv_secret_arena_init(&arena);
    cv_test_arena_observe_reset();
    if (cv_secret_arena_alloc(&arena, 8, (void **)&plain, crypt_err,
                              sizeof(crypt_err)) != 0) {
        goto done;
    }
    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)(0x10 + i);
    }
    if (cv_derive_v5_keys(&arena, "wipe-pass", 9, salt, 4, 8, 1, k_enc,
                          k_auth, crypt_err, sizeof(crypt_err)) !=
        CV_CRYPTO_OK) {
        goto done;
    }
    memcpy(plain, "vault 1\n", 8);
    if (cv_encrypt_v5(&arena, k_enc, k_auth, salt, 4, 8, 1, plain, 8, &blob,
                      &blob_len, crypt_err, sizeof(crypt_err)) !=
            CV_CRYPTO_OK ||
        blob == NULL || blob_len != CV_CRYPTO_V5_OVERHEAD + 8) {
        goto done;
    }
    blob[blob_len - 33] ^= 0x01;
    memset(&info, 0, sizeof(info));
    if (cv_decrypt_v5_key(&arena, k_enc, salt, blob, blob_len, &info,
                          &bad_plain, &bad_len, crypt_err,
                          sizeof(crypt_err)) != CV_CRYPTO_AUTH ||
        bad_plain != NULL || bad_len != 0) {
        goto done;
    }
    rc = 0;

done:
    cv_secret_arena_release(&arena);
    cv_test_arena_observe_clear();
    if (rc != 0) {
        return -1;
    }
    if (cv_test_arena_wipe_calls() == 0) {
        return -2;
    }
    if (cv_test_arena_wipe_nonzero() != 0) {
        return -3;
    }
    return 0;
}

int cv_test_agent_protocol_secret_wipe(void)
{
    cv_secret_arena arena;
    cv_agent_request request;
    cv_agent_buffer out;
    cv_agent_parsed_reply parsed;
    cv_agent_frame frame;
    cv_entry e;
    int rc = -1;

    memset(&e, 0, sizeof(e));
    memcpy(e.protocol, "https", 6);
    memcpy(e.host, "example.com", 9);
    memcpy(e.path, "vibe", 5);
    memcpy(e.username, "alice", 6);
    memcpy(e.password, "topsecret", 10);
    cv_secret_arena_init(&arena);
    cv_test_arena_observe_reset();
    memset(&request, 0, sizeof(request));
    if (cv_agent_request_copy(&request, CV_AGENT_OP_GET, "/vault/v1", &e) != 0) {
        goto done;
    }
    cv_agent_buffer_init_arena(&out, CV_AGENT_REQUEST_MAX, &arena);
    if (cv_agent_format_request(&out, &request) != 0 || out.len == 0 ||
        cv_agent_frame_parse((const unsigned char *)out.data, out.len, &frame,
                             NULL) != 0 ||
        frame.opcode != CV_AGENT_OPCODE_GET_REQUEST) {
        cv_agent_buffer_clear(&out);
        cv_agent_request_clear(&request);
        goto done;
    }
    {
        cv_agent_request parsed_req;
        if (cv_agent_parse_get_request(&frame, &parsed_req) != 0 ||
            parsed_req.entry == NULL ||
            strcmp(parsed_req.entry->username, "alice") != 0) {
            cv_agent_request_clear(&parsed_req);
            cv_agent_buffer_clear(&out);
            cv_agent_request_clear(&request);
            goto done;
        }
        cv_agent_request_clear(&parsed_req);
    }
    cv_agent_buffer_clear(&out);
    cv_agent_request_clear(&request);

    cv_agent_buffer_init_arena(&out, CV_AGENT_REPLY_MAX, &arena);
    if (cv_agent_format_credential_reply(&out, &e) != 0) {
        cv_agent_buffer_clear(&out);
        goto done;
    }
    memset(&parsed, 0, sizeof(parsed));
    if (cv_agent_parse_reply((const unsigned char *)out.data, out.len,
                             &parsed) != 0 ||
        parsed.credential == NULL ||
        strcmp(parsed.credential->password, "topsecret") != 0) {
        cv_agent_parsed_reply_clear(&parsed);
        cv_agent_buffer_clear(&out);
        goto done;
    }
    cv_agent_parsed_reply_clear(&parsed);
    cv_agent_buffer_clear(&out);
    rc = 0;

done:
    cv_secret_arena_release(&arena);
    cv_test_arena_observe_clear();
    if (rc != 0) {
        return -1;
    }
    if (cv_test_arena_wipe_calls() == 0) {
        return -2;
    }
    if (cv_test_arena_wipe_nonzero() != 0) {
        return -3;
    }
    return 0;
}

int cv_test_agent_proof_vectors(void)
{
    static const unsigned char expected_proto_client[32] = {
        0x8b, 0x31, 0x17, 0xac, 0x6a, 0x56, 0x51, 0x4b,
        0xae, 0x67, 0x96, 0x90, 0xdf, 0x64, 0x0d, 0x18,
        0x0a, 0xad, 0xf1, 0xf3, 0x50, 0x33, 0xed, 0x7d,
        0x25, 0x42, 0xb4, 0xf3, 0x77, 0xb1, 0xa7, 0x2a,
    };
    static const unsigned char expected_proto_agent[32] = {
        0xf9, 0xda, 0x17, 0x15, 0x5b, 0x81, 0x92, 0xb9,
        0xb6, 0xe4, 0x8b, 0x74, 0x0c, 0xda, 0xcd, 0x25,
        0x2d, 0x04, 0x58, 0x48, 0x64, 0x83, 0x4d, 0x89,
        0xfe, 0x7e, 0x5b, 0x42, 0x6d, 0xbb, 0xb4, 0xd4,
    };
    static const unsigned char expected_server_tag[32] = {
        0xdb, 0xd9, 0x16, 0xd7, 0x64, 0x69, 0xdc, 0xf1,
        0x65, 0x18, 0x65, 0x95, 0xbf, 0xc4, 0x56, 0xeb,
        0xc8, 0xe6, 0x06, 0xe3, 0x2d, 0x82, 0xda, 0xdd,
        0x13, 0x4a, 0x83, 0x22, 0x20, 0x14, 0x7f, 0x3d,
    };
    static const unsigned char expected_challenge[32] = {
        0xa2, 0xfc, 0x63, 0xee, 0xce, 0x48, 0xc1, 0x49,
        0x40, 0xf6, 0x6a, 0xd7, 0xe0, 0x1a, 0xb0, 0x11,
        0xc0, 0x7f, 0x57, 0x6b, 0x72, 0x77, 0xf6, 0x7a,
        0x59, 0xa7, 0x9f, 0xe5, 0x16, 0x1c, 0x8a, 0x73,
    };
    static const unsigned char expected_version[32] = {
        0x67, 0x26, 0xe1, 0xe3, 0x93, 0x50, 0x10, 0x49,
        0x84, 0xee, 0xc4, 0x66, 0x1d, 0x4c, 0xeb, 0x56,
        0x09, 0xb6, 0x32, 0x83, 0xb6, 0x33, 0x07, 0x9d,
        0x76, 0xa9, 0x7d, 0x32, 0x14, 0x63, 0x57, 0x0e,
    };
    static const char version[] = "v0.1.0-deadbeef";
    cv_process_identity anchor = {.pid = 7, .start = 1};
    unsigned char salt[CV_AGENT_VAULT_SALT_LEN];
    unsigned char key[32];
    unsigned char client_nonce[12];
    unsigned char server_nonce[12];
    unsigned char proto_client[CV_AGENT_PROTO_KEY_LEN];
    unsigned char proto_agent[CV_AGENT_PROTO_KEY_LEN];
    unsigned char server_tag[32];
    unsigned char challenge_tag[32];
    unsigned char version_tag[32];
    cv_secret_arena arena;
    int rc = -1;

    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (unsigned char)i;
    }
    for (size_t i = 0; i < sizeof(client_nonce); i++) {
        client_nonce[i] = (unsigned char)(0x20 + i);
    }
    for (size_t i = 0; i < sizeof(server_nonce); i++) {
        server_nonce[i] = (unsigned char)(0xa0 + i);
    }
    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)(0x50 + i);
    }
    cv_secret_arena_init(&arena);
    cv_test_arena_observe_reset();
    if (cv_agent_derive_proto_keys(&arena, key, proto_client, proto_agent,
                                   NULL, 0) != 0 ||
        !cv_constant_time_equal(proto_client, expected_proto_client,
                                CV_AGENT_PROTO_KEY_LEN) ||
        !cv_constant_time_equal(proto_agent, expected_proto_agent,
                                CV_AGENT_PROTO_KEY_LEN)) {
        goto done;
    }
    if (cv_agent_compute_server_tag(&arena, proto_agent, client_nonce,
                                    server_nonce, 0, 30, salt, &anchor,
                                    version, sizeof(version) - 1, server_tag,
                                    NULL, 0) != 0 ||
        !cv_constant_time_equal(server_tag, expected_server_tag, 32)) {
        goto done;
    }
    if (cv_agent_compute_client_proof(&arena, proto_client, client_nonce,
                                      server_nonce, 0, 30, salt, &anchor,
                                      version, sizeof(version) - 1,
                                      challenge_tag, version_tag, NULL, 0) !=
            0 ||
        !cv_constant_time_equal(challenge_tag, expected_challenge, 32) ||
        !cv_constant_time_equal(version_tag, expected_version, 32)) {
        goto done;
    }
    if (cv_constant_time_equal(server_tag, challenge_tag, 32) ||
        cv_constant_time_equal(server_tag, version_tag, 32) ||
        cv_constant_time_equal(challenge_tag, version_tag, 32)) {
        goto done;
    }
    rc = 0;

done:
    cv_secret_arena_release(&arena);
    cv_test_arena_observe_clear();
    if (rc != 0 || cv_test_arena_wipe_calls() == 0 ||
        cv_test_arena_wipe_nonzero() != 0) {
        return -1;
    }
    return 0;
}

int cv_test_agent_proof_parsing(void)
{
    cv_secret_arena arena;
    cv_agent_buffer buf;
    cv_agent_frame frame;
    unsigned char client_nonce[CV_AGENT_CLIENT_NONCE_LEN];
    unsigned char server_nonce[CV_AGENT_SERVER_NONCE_LEN];
    unsigned char salt[CV_AGENT_VAULT_SALT_LEN];
    unsigned char challenge_tag[CV_AGENT_PROOF_TAG_LEN];
    unsigned char version_tag[CV_AGENT_PROOF_TAG_LEN];
    cv_process_identity anchor = {.pid = 7, .start = 1};
    cv_agent_challenge challenge;
    cv_agent_proof proof;
    cv_agent_grant_request grant;
    int rc = -1;

    cv_secret_arena_init(&arena);
    cv_agent_buffer_init_arena(&buf, CV_AGENT_REPLY_MAX, &arena);
    for (size_t i = 0; i < sizeof(server_nonce); i++) {
        server_nonce[i] = (unsigned char)(0xa0 + i);
        client_nonce[i] = (unsigned char)(0x20 + i);
    }
    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)(0x50 + i);
    }
    for (size_t i = 0; i < sizeof(challenge_tag); i++) {
        challenge_tag[i] = (unsigned char)(i + 1);
        version_tag[i] = (unsigned char)(0xff - i);
    }
    if (cv_agent_format_challenge(&buf, server_nonce, challenge_tag) != 0 ||
        cv_agent_frame_parse((const unsigned char *)buf.data, buf.len, &frame,
                             NULL) != 0 ||
        cv_agent_decode_challenge(&frame, &challenge) != 0 ||
        memcmp(server_nonce, challenge.server_nonce, sizeof(server_nonce)) !=
            0 ||
        memcmp(challenge_tag, challenge.server_tag,
               sizeof(challenge_tag)) != 0) {
        goto done;
    }
    if (cv_agent_format_proof(&buf, challenge_tag, version_tag) != 0 ||
        cv_agent_frame_parse((const unsigned char *)buf.data, buf.len, &frame,
                             NULL) != 0 ||
        cv_agent_decode_proof(&frame, &proof) != 0 ||
        memcmp(challenge_tag, proof.challenge_tag, sizeof(challenge_tag)) !=
            0 ||
        memcmp(version_tag, proof.version_tag, sizeof(version_tag)) != 0) {
        goto done;
    }
    if (cv_agent_format_grant_request(&buf, 0, 30, client_nonce, salt,
                                      &anchor) != 0 ||
        cv_agent_frame_parse((const unsigned char *)buf.data, buf.len, &frame,
                             NULL) != 0 ||
        cv_agent_decode_grant_request(&frame, &grant) != 0 ||
        grant.grant_type != CV_AGENT_GRANT_SHELL ||
        grant.timeout_seconds != 30 || !grant.has_anchor ||
        grant.anchor.pid != anchor.pid || grant.anchor.start != anchor.start) {
        goto done;
    }
    if (cv_agent_format_grant_request(&buf, 0, 0, client_nonce, salt,
                                      &anchor) == 0 ||
        cv_agent_format_grant_request(&buf, 0, CV_AGENT_TIMEOUT_MAX + 1,
                                      client_nonce, salt, &anchor) == 0) {
        goto done;
    }
    /* Old line frames and malformed field counts reject. */
    {
        const char old_line[] = "GRANT shell 30\n";
        cv_agent_parsed_reply parsed;
        if (cv_agent_frame_parse((const unsigned char *)old_line,
                                 sizeof(old_line) - 1, &frame, NULL) == 0 ||
            cv_agent_format_err(&buf, CV_AGENT_ERR_MALFORMED) != 0) {
            goto done;
        }
        memset(&parsed, 0, sizeof(parsed));
        if (cv_agent_parse_reply((const unsigned char *)buf.data, buf.len,
                                 &parsed) != 0 ||
            parsed.err_code != CV_AGENT_ERR_MALFORMED) {
            cv_agent_parsed_reply_clear(&parsed);
            goto done;
        }
        cv_agent_parsed_reply_clear(&parsed);
    }
    if (cv_agent_format_wrong_passphrase(&buf) != 0 ||
        cv_agent_format_incompatible_version(&buf) != 0) {
        goto done;
    }
    rc = 0;

done:
    cv_agent_buffer_clear(&buf);
    cv_secret_arena_release(&arena);
    if (rc != 0) {
        return -1;
    }
    return 0;
}

int cv_test_git_read_fd_arena_secret(void)
{
#ifdef _WIN32
    return 0;
#else
    int fds[2];
    static const char input[] =
        "protocol=https\nhost=example.com\npath=vibe\nusername=bob\n"
        "password=topsecret\n\n";
    cv_secret_arena arena;
    cv_entry *entry = NULL;
    char err[256] = {0};
    size_t off = 0;
    int rc = -1;

    if (pipe(fds) != 0) {
        return -1;
    }
    while (off < sizeof(input) - 1) {
        ssize_t n = write(fds[1], input + off, sizeof(input) - 1 - off);
        if (n <= 0) {
            close(fds[0]);
            close(fds[1]);
            return -1;
        }
        off += (size_t)n;
    }
    close(fds[1]);
    cv_secret_arena_init(&arena);
    cv_test_arena_observe_reset();
    if (cv_git_read_fd_arena(fds[0], &arena, &entry, err, sizeof(err)) == 0 &&
        entry != NULL && strcmp(entry->password, "topsecret") == 0 &&
        strcmp(entry->username, "bob") == 0) {
        rc = 0;
    }
    close(fds[0]);
    cv_secret_arena_release(&arena);
    cv_test_arena_observe_clear();
    if (rc != 0) {
        return -1;
    }
    if (cv_test_arena_wipe_calls() == 0) {
        return -2;
    }
    if (cv_test_arena_wipe_nonzero() != 0) {
        return -3;
    }
    return 0;
#endif
}


int cv_test_arena_invalid_free_safe(void)
{
    cv_secret_arena arena;
    unsigned char *p1 = NULL;
    unsigned char *p2 = NULL;
    unsigned char stack_buf[16] = {0};
    char err[128] = {0};

    cv_secret_arena_init(&arena);
    cv_test_arena_reset_invalid_free_count();
    cv_test_arena_observe_reset();
    if (cv_secret_arena_alloc(&arena, 32, (void **)&p1, err, sizeof(err)) !=
            0 ||
        cv_secret_arena_alloc(&arena, 32, (void **)&p2, err, sizeof(err)) !=
            0) {
        cv_secret_arena_release(&arena);
        cv_test_arena_observe_clear();
        return -1;
    }
    memset(p1, 0x41, 32);
    memset(p2, 0x42, 32);
    if (cv_secret_arena_free(&arena, p1) != 0) {
        goto fail;
    }
    if (cv_secret_arena_free(&arena, p1) != -1) {
        goto fail;
    }
    if (cv_secret_arena_free(&arena, stack_buf) != -1) {
        goto fail;
    }
    if (cv_test_arena_invalid_free_count() != 2) {
        goto fail;
    }
    if (p2[0] != 0x42) {
        goto fail;
    }
    cv_secret_arena_release(&arena);
    cv_test_arena_observe_clear();
    if (cv_secret_arena_used(&arena) != 0 ||
        cv_test_arena_wipe_calls() < 2 ||
        cv_test_arena_wipe_nonzero() != 0) {
        return -2;
    }
    return 0;

fail:
    cv_test_arena_observe_clear();
    return -1;
}

int cv_test_agent_buffer_requires_arena(void)
{
    cv_agent_buffer buf;
    cv_secret_arena arena;
    char err[128] = {0};
    int rc = -1;

    memset(&buf, 0, sizeof(buf));
    if (cv_agent_buffer_append(&buf, "x", 1) != -1) {
        return -1;
    }
    cv_secret_arena_init(&arena);
    cv_test_arena_observe_reset();
    cv_agent_buffer_init_arena(&buf, 128, NULL);
    if (cv_agent_buffer_append(&buf, "x", 1) != -1) {
        goto done;
    }
    cv_agent_buffer_init_arena(&buf, 128, &arena);
    if (cv_agent_buffer_append(&buf, "secret", 6) != 0 ||
        buf.len != 6 || buf.data == NULL ||
        memcmp(buf.data, "secret", 6) != 0) {
        goto done;
    }
    cv_agent_buffer_clear(&buf);
    if (cv_agent_buffer_append(&buf, "x", 1) != -1) {
        goto done;
    }
    cv_secret_arena_release(&arena);
    cv_test_arena_observe_clear();
    if (cv_test_arena_wipe_calls() == 0 ||
        cv_test_arena_wipe_nonzero() != 0) {
        return -2;
    }
    (void)err;
    rc = 0;

done:
    cv_agent_buffer_clear(&buf);
    cv_secret_arena_release(&arena);
    cv_test_arena_observe_clear();
    return rc;
}

int cv_test_proof_alloc_failure(void)
{
    cv_secret_arena arena;
    unsigned char *key = NULL;
    unsigned char *nonce = NULL;
    unsigned char *proto_client = NULL;
    unsigned char *ctag = NULL;
    unsigned char *vtag = NULL;
    size_t baseline;
    int first_success = -1;
    int rc = -1;

    cv_secret_arena_init(&arena);
    cv_test_arena_observe_reset();
    if (cv_secret_arena_alloc(&arena, CV_VAULT_KEY_LEN, (void **)&key, NULL,
                              0) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_SERVER_NONCE_LEN,
                              (void **)&nonce, NULL, 0) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROTO_KEY_LEN,
                              (void **)&proto_client, NULL, 0) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROOF_TAG_LEN,
                              (void **)&ctag, NULL, 0) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROOF_TAG_LEN,
                              (void **)&vtag, NULL, 0) != 0) {
        goto done;
    }
    for (size_t i = 0; i < CV_VAULT_KEY_LEN; i++) {
        key[i] = (unsigned char)i;
    }
    {
        unsigned char client_nonce[CV_AGENT_CLIENT_NONCE_LEN];
        unsigned char salt[CV_AGENT_VAULT_SALT_LEN];
        memset(client_nonce, 0x11, sizeof(client_nonce));
        memset(salt, 0x22, sizeof(salt));
        memset(proto_client, 0x42, CV_AGENT_PROTO_KEY_LEN);
        baseline = cv_secret_arena_used(&arena);
        for (int fail = 0; fail < 64; fail++) {
            int call_rc;

            cv_secret_arena_fail_alloc_after(fail);
            call_rc = cv_agent_compute_client_proof(
                &arena, proto_client, client_nonce, nonce, 1, 30, salt, NULL,
                "v0.1.0-test", 11, ctag, vtag, NULL, 0);
            cv_secret_arena_fail_alloc_after(-1);
            if (cv_secret_arena_used(&arena) != baseline) {
                rc = -2;
                goto done;
            }
            if (call_rc == 0) {
                if (first_success < 0) {
                    first_success = fail;
                }
            } else if (first_success >= 0) {
                rc = -3;
                goto done;
            }
        }
        if (first_success <= 0) {
            rc = -4;
            goto done;
        }
    }
    rc = 0;
done:
    cv_secret_arena_release(&arena);
    cv_test_arena_observe_clear();
    if (rc != 0) {
        return rc;
    }
    if (cv_test_arena_wipe_calls() == 0 ||
        cv_test_arena_wipe_nonzero() != 0) {
        return -5;
    }
    return 0;
}

int cv_test_git_read_alloc_failure(void)
{
    static const unsigned char input[] =
        "protocol=https\nhost=example.com\npath=vibe\nusername=bob\n"
        "password=topsecret\n\n";
    cv_secret_arena arena;
    int rc = -1;

    for (int fail = 0; fail < 4; fail++) {
        cv_entry *entry = NULL;
        char err[128] = {0};
        int read_rc;

        cv_secret_arena_init(&arena);
        cv_test_arena_observe_reset();
        cv_secret_arena_fail_alloc_after(fail);
        read_rc = cv_git_read_mem_arena(input, sizeof(input) - 1, &arena,
                                        &entry, err, sizeof(err));
        cv_secret_arena_fail_alloc_after(-1);
        if (read_rc == 0) {
            if (entry == NULL ||
                strcmp(entry->password, "topsecret") != 0 ||
                cv_secret_arena_free(&arena, entry) != 0) {
                cv_secret_arena_release(&arena);
                cv_test_arena_observe_clear();
                return -1;
            }
        } else if (entry != NULL) {
            cv_secret_arena_release(&arena);
            cv_test_arena_observe_clear();
            return -2;
        }
        if (cv_secret_arena_used(&arena) != 0) {
            cv_secret_arena_release(&arena);
            cv_test_arena_observe_clear();
            return -3;
        }
        cv_secret_arena_release(&arena);
        cv_test_arena_observe_clear();
        if (fail >= 1 &&
            (cv_test_arena_wipe_calls() == 0 ||
             cv_test_arena_wipe_nonzero() != 0)) {
            return -4;
        }
    }
    rc = 0;
    return rc;
}

static int protocol_alloc_now(void *ctx, unsigned long long *now_out)
{
    (void)ctx;
    *now_out = 1000;
    return 0;
}

static int protocol_alloc_alive(const cv_process_identity *anchor, void *ctx)
{
    (void)anchor;
    (void)ctx;
    return 1;
}

static int protocol_alloc_anchor(void *ctx, void *owner,
                                 const cv_process_identity *captured,
                                 cv_process_identity *anchor_out)
{
    (void)ctx;
    (void)owner;
    if (captured == NULL) {
        return -1;
    }
    *anchor_out = *captured;
    return 0;
}

static int protocol_alloc_shell(void *ctx, void *owner,
                                const cv_grant_state *state)
{
    (void)ctx;
    (void)owner;
    (void)state;
    return 0;
}

int cv_test_protocol_alloc_failure(void)
{
    cv_secret_arena seed_arena;
    cv_agent_buffer seed_buf;
    cv_agent_request req;
    cv_entry e;
    cv_agent_frame req_frame;
    cv_agent_frame grant_frame;
    unsigned char req_bytes[1024];
    unsigned char grant_bytes[1024];
    size_t req_len = 0;
    size_t grant_len = 0;
    unsigned char client_nonce[CV_AGENT_CLIENT_NONCE_LEN];
    unsigned char salt[CV_AGENT_VAULT_SALT_LEN];
    unsigned char proto_client[CV_AGENT_PROTO_KEY_LEN];
    unsigned char proto_agent[CV_AGENT_PROTO_KEY_LEN];
    int first_success = -1;
    int rc = -1;

    memset(&e, 0, sizeof(e));
    memcpy(e.protocol, "https", 6);
    memcpy(e.host, "example.com", 12);
    memcpy(e.path, "vibe", 5);
    memcpy(e.username, "alice", 6);
    memcpy(e.password, "protocol-secret-sentinel", 24);
    for (size_t i = 0; i < sizeof(client_nonce); i++) {
        client_nonce[i] = (unsigned char)(0x21 + i);
    }
    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)(0x41 + i);
    }
    for (size_t i = 0; i < sizeof(proto_client); i++) {
        proto_client[i] = (unsigned char)(0x11 + i);
        proto_agent[i] = (unsigned char)(0x61 + i);
    }

    cv_secret_arena_init(&seed_arena);
    cv_agent_buffer_init_arena(&seed_buf, CV_AGENT_REQUEST_MAX, &seed_arena);
    memset(&req, 0, sizeof(req));
    if (cv_agent_request_copy(&req, CV_AGENT_OP_GET, "/vault/test", &e) !=
            0 ||
        cv_agent_format_request(&seed_buf, &req) != 0 ||
        seed_buf.len == 0 || seed_buf.len > sizeof(req_bytes)) {
        cv_agent_request_clear(&req);
        cv_agent_buffer_clear(&seed_buf);
        cv_secret_arena_release(&seed_arena);
        return 1;
    }
    req_len = seed_buf.len;
    memcpy(req_bytes, seed_buf.data, req_len);
    if (cv_agent_frame_parse(req_bytes, req_len, &req_frame, NULL) != 0) {
        cv_agent_request_clear(&req);
        cv_agent_buffer_clear(&seed_buf);
        cv_secret_arena_release(&seed_arena);
        return 2;
    }
    cv_agent_request_clear(&req);
    cv_agent_buffer_clear(&seed_buf);
    cv_secret_arena_release(&seed_arena);
    cv_secret_arena_init(&seed_arena);
    cv_agent_buffer_init_arena(&seed_buf, CV_AGENT_REQUEST_MAX, &seed_arena);
    if (cv_agent_format_grant_request(&seed_buf, 1, 60, client_nonce, salt,
                                      NULL) != 0 ||
        seed_buf.len == 0 || seed_buf.len > sizeof(grant_bytes)) {
        cv_agent_buffer_clear(&seed_buf);
        cv_secret_arena_release(&seed_arena);
        return 3;
    }
    grant_len = seed_buf.len;
    memcpy(grant_bytes, seed_buf.data, grant_len);
    if (cv_agent_frame_parse(grant_bytes, grant_len, &grant_frame, NULL) !=
        0) {
        cv_agent_buffer_clear(&seed_buf);
        cv_secret_arena_release(&seed_arena);
        return 3;
    }
    cv_agent_buffer_clear(&seed_buf);
    cv_secret_arena_release(&seed_arena);

    for (int fail = 0; fail < 8; fail++) {
        cv_secret_arena arena;
        cv_agent_request parsed;

        cv_secret_arena_init(&arena);
        cv_test_arena_reset_invalid_free_count();
        cv_test_arena_observe_reset();
        memset(&parsed, 0, sizeof(parsed));
        cv_secret_arena_fail_alloc_after(fail);
        {
            int parse_rc = cv_agent_parse_get_request(&req_frame, &parsed);
            cv_secret_arena_fail_alloc_after(-1);
            if (parse_rc == 0) {
                if (first_success < 0) {
                    first_success = fail;
                }
                if (parsed.entry == NULL ||
                    strcmp(parsed.entry->username, "alice") != 0 ||
                    strcmp(parsed.entry->password, "") != 0) {
                    cv_agent_request_clear(&parsed);
                    cv_secret_arena_release(&arena);
                    cv_test_arena_observe_clear();
                    return 4;
                }
                cv_agent_request_clear(&parsed);
            } else {
                if (parse_rc != -2 || first_success >= 0) {
                    cv_agent_request_clear(&parsed);
                    cv_secret_arena_release(&arena);
                    cv_test_arena_observe_clear();
                    return 5;
                }
            }
        }
        if (cv_secret_arena_used(&arena) != 0 ||
            cv_test_arena_invalid_free_count() != 0 ||
            cv_test_arena_wipe_nonzero() != 0 ||
            (fail >= 1 && cv_test_arena_wipe_calls() == 0)) {
            cv_secret_arena_release(&arena);
            cv_test_arena_observe_clear();
            return 6;
        }
        cv_secret_arena_release(&arena);
        cv_test_arena_observe_clear();
    }
    if (first_success <= 0) {
        return 7;
    }

    first_success = -1;
    for (int fail = 0; fail < 12; fail++) {
        cv_secret_arena arena;
        cv_agent_protocol conn;
        cv_agent_server server;
        cv_grant_state grants;

        cv_secret_arena_init(&arena);
        cv_grant_state_init(&grants);
        cv_agent_protocol_init(&conn, &arena, NULL);
        memset(&server, 0, sizeof(server));
        server.bound_vault_path = "/vault/test";
        server.key = proto_client;
        server.salt = salt;
        server.proto_client = proto_client;
        server.proto_agent = proto_agent;
        server.state = &grants;
        server.arena = &arena;
        server.anchor_alive = protocol_alloc_alive;
        server.now_ms = protocol_alloc_now;
        server.resolve_shell_anchor = protocol_alloc_anchor;
        server.shell_grant_authorized = protocol_alloc_shell;
        cv_test_arena_reset_invalid_free_count();
        cv_test_arena_observe_reset();
        cv_secret_arena_fail_alloc_after(fail);
        {
            int handle_rc = cv_agent_protocol_handle_frame(&conn, &server,
                                                           &grant_frame);
            cv_secret_arena_fail_alloc_after(-1);
            if (handle_rc != 0 || grants.shell_count != 0 ||
                grants.global_count != 0) {
                cv_agent_protocol_clear(&conn);
                cv_secret_arena_release(&arena);
                cv_test_arena_observe_clear();
                return 8;
            }
            if (conn.reply_data.data != NULL) {
                cv_agent_parsed_reply parsed;
                memset(&parsed, 0, sizeof(parsed));
                if (cv_agent_parse_reply(
                        (const unsigned char *)conn.reply_data.data,
                        conn.reply_data.len, &parsed) != 0) {
                    cv_agent_parsed_reply_clear(&parsed);
                    cv_agent_protocol_clear(&conn);
                    cv_secret_arena_release(&arena);
                    cv_test_arena_observe_clear();
                    return 9;
                }
                if (parsed.code == CV_AGENT_RESULT_CHALLENGE) {
                    if (first_success < 0) {
                        first_success = fail;
                    }
                    if (conn.challenge == NULL ||
                        conn.phase != CV_AGENT_PHASE_PROOF) {
                        cv_agent_parsed_reply_clear(&parsed);
                        cv_agent_protocol_clear(&conn);
                        cv_secret_arena_release(&arena);
                        cv_test_arena_observe_clear();
                        return 10;
                    }
                } else if (parsed.code == CV_AGENT_RESULT_ERR_FAILED) {
                    if (first_success >= 0 || conn.challenge != NULL ||
                        conn.phase != CV_AGENT_PHASE_FINAL ||
                        conn.grant_pending) {
                        cv_agent_parsed_reply_clear(&parsed);
                        cv_agent_protocol_clear(&conn);
                        cv_secret_arena_release(&arena);
                        cv_test_arena_observe_clear();
                        return 11;
                    }
                } else {
                    cv_agent_parsed_reply_clear(&parsed);
                    cv_agent_protocol_clear(&conn);
                    cv_secret_arena_release(&arena);
                    cv_test_arena_observe_clear();
                    return 12;
                }
                cv_agent_parsed_reply_clear(&parsed);
            } else if (first_success >= 0) {
                cv_agent_protocol_clear(&conn);
                cv_secret_arena_release(&arena);
                cv_test_arena_observe_clear();
                return 13;
            }
        }
        cv_agent_protocol_clear(&conn);
        cv_grant_state_free(&grants);
        if (cv_secret_arena_used(&arena) != 0 ||
            cv_test_arena_invalid_free_count() != 0 ||
            cv_test_arena_wipe_nonzero() != 0 ||
            (fail >= 1 && cv_test_arena_wipe_calls() == 0)) {
            cv_secret_arena_release(&arena);
            cv_test_arena_observe_clear();
            return 14;
        }
        cv_secret_arena_release(&arena);
        cv_test_arena_observe_clear();
    }
    if (first_success <= 0) {
        return 15;
    }
    rc = 0;
    return rc;
}
