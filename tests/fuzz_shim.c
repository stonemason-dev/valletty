#include "../src/vault.c"
#include "agent_core.h"

int cv_fuzz_parse_vault(const char *text, size_t text_len, char *err,
                        size_t err_size, size_t *entry_count)
{
    cv_vault vault;
    int rc;

    if (entry_count != NULL) {
        *entry_count = 0;
    }
    memset(&vault, 0, sizeof(vault));
    rc = parse_vault((char *)text, text_len, &vault, err, err_size);
    if (rc == 0 && entry_count != NULL) {
        *entry_count = vault.count;
    }
    cv_vault_clear(&vault);
    return rc;
}

typedef struct {
    cv_secret_arena arena;
} cv_fuzz_arena;

void *cv_fuzz_arena_new(void)
{
    cv_fuzz_arena *handle = calloc(1, sizeof(*handle));

    if (handle == NULL) {
        return NULL;
    }
    cv_secret_arena_init(&handle->arena);
    return handle;
}

void *cv_fuzz_arena_alloc_entry(void *opaque)
{
    cv_fuzz_arena *handle = (cv_fuzz_arena *)opaque;
    void *mem = NULL;

    if (handle == NULL ||
        cv_secret_arena_alloc(&handle->arena, sizeof(cv_entry), &mem, NULL,
                              0) != 0) {
        return NULL;
    }
    return mem;
}

void *cv_fuzz_git_read(void *opaque, const unsigned char *buf, size_t len,
                       char *err, size_t err_size)
{
    cv_fuzz_arena *handle = (cv_fuzz_arena *)opaque;
    cv_entry *entry = NULL;

    if (handle == NULL ||
        cv_git_read_mem_arena(buf, len, &handle->arena, &entry, err,
                              err_size) != 0) {
        return NULL;
    }
    return entry;
}

void cv_fuzz_arena_free(void *opaque)
{
    cv_fuzz_arena *handle = (cv_fuzz_arena *)opaque;

    if (handle == NULL) {
        return;
    }
    cv_secret_arena_release(&handle->arena);
    free(handle);
}

int cv_fuzz_protocol_frame(const unsigned char *data, size_t len,
                           uint16_t *err_code)
{
    cv_agent_frame frame;
    uint16_t ec = 0;
    int rc;

    rc = cv_agent_frame_parse(data, len, &frame, &ec);
    if (err_code != NULL) {
        *err_code = ec;
    }
    if (rc == 0) {
        cv_agent_parsed_reply parsed;

        memset(&parsed, 0, sizeof(parsed));
        if (cv_agent_parse_reply(data, len, &parsed) == 0) {
            cv_agent_parsed_reply_clear(&parsed);
        }
        switch (frame.opcode) {
        case CV_AGENT_OPCODE_GET_REQUEST: {
            cv_agent_request req;

            memset(&req, 0, sizeof(req));
            if (cv_agent_parse_get_request(&frame, &req) == 0) {
                cv_agent_request_clear(&req);
            }
            break;
        }
        case CV_AGENT_OPCODE_GRANT_REQUEST: {
            cv_agent_grant_request grant;

            (void)cv_agent_decode_grant_request(&frame, &grant);
            break;
        }
        case CV_AGENT_OPCODE_PROOF: {
            cv_agent_proof proof;

            (void)cv_agent_decode_proof(&frame, &proof);
            break;
        }
        case CV_AGENT_OPCODE_CHALLENGE: {
            cv_agent_challenge challenge;

            (void)cv_agent_decode_challenge(&frame, &challenge);
            break;
        }
        default:
            break;
        }
    }
    return rc;
}

typedef struct {
    unsigned long long now_ms;
    unsigned char seq;
} fuzz_proto_ctx;

static int fuzz_proto_now(void *ctx, unsigned long long *now_out)
{
    fuzz_proto_ctx *st = (fuzz_proto_ctx *)ctx;

    *now_out = st->now_ms;
    return 0;
}

static int fuzz_proto_alive(const cv_process_identity *anchor, void *ctx)
{
    (void)anchor;
    (void)ctx;
    return 1;
}

static int fuzz_proto_resolve(void *ctx, void *owner,
                              const cv_process_identity *captured,
                              cv_process_identity *anchor_out)
{
    (void)ctx;
    (void)owner;
    (void)captured;
    anchor_out->pid = 1;
    anchor_out->start = 1;
    return 0;
}

static int fuzz_proto_shell(void *ctx, void *owner,
                            const cv_grant_state *state)
{
    (void)ctx;
    (void)owner;
    (void)state;
    return 0;
}

static int fuzz_proto_random(void *ctx, unsigned char *buf, size_t len)
{
    fuzz_proto_ctx *st = (fuzz_proto_ctx *)ctx;

    for (size_t i = 0; i < len; i++) {
        buf[i] = st->seq++;
    }
    return 0;
}

void cv_fuzz_protocol_state(const unsigned char *data, size_t len)
{
    cv_secret_arena arena;
    cv_agent_protocol conn;
    cv_agent_server server;
    cv_grant_state grants;
    fuzz_proto_ctx ctx;
    unsigned char salt[CV_AGENT_VAULT_SALT_LEN];
    unsigned char proto_client[CV_AGENT_PROTO_KEY_LEN];
    unsigned char proto_agent[CV_AGENT_PROTO_KEY_LEN];
    size_t pos = 0;

    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (unsigned char)(0x40 + i);
    }
    for (size_t i = 0; i < sizeof(proto_client); i++) {
        proto_client[i] = (unsigned char)(0x10 + i);
        proto_agent[i] = (unsigned char)(0x60 + i);
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.now_ms = 1000;
    ctx.seq = 1;
    cv_secret_arena_init(&arena);
    cv_grant_state_init(&grants);
    cv_agent_protocol_init(&conn, &arena, NULL);
    memset(&server, 0, sizeof(server));
    server.bound_vault_path = "/nonexistent/valletty";
    server.key = NULL;
    server.salt = salt;
    server.proto_client = proto_client;
    server.proto_agent = proto_agent;
    server.state = &grants;
    server.arena = &arena;
    server.anchor_alive = fuzz_proto_alive;
    server.now_ms = fuzz_proto_now;
    server.time_ctx = &ctx;
    server.resolve_shell_anchor = fuzz_proto_resolve;
    server.shell_grant_authorized = fuzz_proto_shell;
    server.policy_ctx = &ctx;
    server.random_bytes = fuzz_proto_random;
    server.random_ctx = &ctx;

    for (int step = 0; step < 8 && pos + 4 <= len; step++) {
        uint32_t frame_len = ((uint32_t)data[pos] << 24) |
                             ((uint32_t)data[pos + 1] << 16) |
                             ((uint32_t)data[pos + 2] << 8) |
                             (uint32_t)data[pos + 3];
        cv_agent_frame frame;
        uint16_t err_code = 0;
        int rc;

        if (frame_len < CV_AGENT_FRAME_MIN || frame_len > CV_AGENT_FRAME_MAX) {
            (void)cv_agent_protocol_error_reply(&conn,
                                                CV_AGENT_ERR_MALFORMED);
            break;
        }
        if ((size_t)frame_len > len - pos - 4) {
            break;
        }
        rc = cv_agent_frame_parse(data + pos, 4 + (size_t)frame_len, &frame,
                                  &err_code);
        if (rc != 0) {
            (void)cv_agent_protocol_error_reply(
                &conn, err_code == CV_AGENT_ERR_VERSION
                           ? CV_AGENT_ERR_VERSION
                           : CV_AGENT_ERR_MALFORMED);
            break;
        }
        rc = cv_agent_protocol_handle_frame(&conn, &server, &frame);
        pos += 4 + (size_t)frame_len;
        if (rc < 0 || conn.lock_requested) {
            break;
        }
    }
    cv_agent_protocol_clear(&conn);
    cv_grant_state_free(&grants);
    cv_secret_arena_release(&arena);
}
