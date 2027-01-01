#include "agent_core.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "pathkey.h"
#include "platform.h"
#include "vault.h"

#ifndef CV_BUILD_VERSION
#define CV_BUILD_VERSION "unknown"
#endif

#define CV_AGENT_FIELD_PROTOCOL_MAX 31u
#define CV_AGENT_FIELD_HOST_MAX 255u
#define CV_AGENT_FIELD_PATH_MAX 1023u
#define CV_AGENT_FIELD_USERNAME_MAX 255u
#define CV_AGENT_FIELD_PASSWORD_MAX 4095u
#define CV_AGENT_FIELD_VAULT_PATH_MAX (CV_AGENT_VAULT_PATH_MAX - 1u)

static const unsigned char proto_info_client[] =
    "valletty-v5 proto-client";
static const unsigned char proto_info_agent[] =
    "valletty-v5 proto-agent";

int cv_process_identity_equal(const cv_process_identity *a,
                              const cv_process_identity *b)
{
    return a->pid == b->pid && a->start == b->start;
}

int cv_process_start_not_after(unsigned long long parent_start,
                               unsigned long long child_start)
{
    return parent_start <= child_start;
}

int cv_verify_parent_anchor(const cv_process_identity *captured,
                            const cv_process_identity *client,
                            const cv_process_identity *current_parent)
{
    if (captured == NULL || client == NULL || current_parent == NULL) {
        return 0;
    }
    if (captured->pid == 0 || captured->start == 0 ||
        client->pid == 0 || client->start == 0 ||
        current_parent->pid == 0 || current_parent->start == 0) {
        return 0;
    }
    if (current_parent->pid != captured->pid ||
        current_parent->start != captured->start) {
        return 0;
    }
    return cv_process_start_not_after(current_parent->start, client->start);
}

void cv_grant_state_init(cv_grant_state *state)
{
    memset(state, 0, sizeof(*state));
}

void cv_grant_state_free(cv_grant_state *state)
{
    if (state->shell != NULL) {
        cv_cleanse(state->shell, state->shell_cap * sizeof(*state->shell));
        free(state->shell);
    }
    if (state->global != NULL) {
        cv_cleanse(state->global, state->global_cap * sizeof(*state->global));
        free(state->global);
    }
    memset(state, 0, sizeof(*state));
}

int cv_grant_state_add_shell(cv_grant_state *state,
                             const cv_process_identity *anchor,
                             unsigned long long deadline_ms)
{
    for (size_t i = 0; i < state->shell_count; i++) {
        if (cv_process_identity_equal(&state->shell[i].anchor, anchor)) {
            state->shell[i].deadline_ms = deadline_ms;
            return 0;
        }
    }
    if (state->shell_count == state->shell_cap) {
        size_t next_cap = state->shell_cap == 0 ? 8 : state->shell_cap * 2;
        cv_shell_grant *next;
        if (next_cap < state->shell_cap ||
            next_cap > SIZE_MAX / sizeof(*next)) {
            return -1;
        }
        next = realloc(state->shell, next_cap * sizeof(*next));
        if (next == NULL) {
            return -1;
        }
        state->shell = next;
        state->shell_cap = next_cap;
    }
    state->shell[state->shell_count].anchor = *anchor;
    state->shell[state->shell_count].deadline_ms = deadline_ms;
    state->shell_count++;
    return 0;
}

int cv_grant_state_add_global(cv_grant_state *state,
                              unsigned long long deadline_ms)
{
    if (state->global_count == state->global_cap) {
        size_t next_cap = state->global_cap == 0 ? 8 : state->global_cap * 2;
        unsigned long long *next;
        if (next_cap < state->global_cap ||
            next_cap > SIZE_MAX / sizeof(*next)) {
            return -1;
        }
        next = realloc(state->global, next_cap * sizeof(*next));
        if (next == NULL) {
            return -1;
        }
        state->global = next;
        state->global_cap = next_cap;
    }
    state->global[state->global_count++] = deadline_ms;
    return 0;
}

void cv_grant_state_prune(cv_grant_state *state, unsigned long long now_ms,
                          cv_anchor_alive_fn alive, void *ctx)
{
    size_t keep = 0;
    size_t gkeep = 0;

    for (size_t i = 0; i < state->shell_count; i++) {
        cv_shell_grant *grant = &state->shell[i];
        if (grant->deadline_ms > now_ms && alive(&grant->anchor, ctx)) {
            if (keep != i) {
                state->shell[keep] = state->shell[i];
            }
            keep++;
        }
    }
    if (keep < state->shell_count) {
        cv_cleanse(&state->shell[keep],
                   (state->shell_count - keep) * sizeof(*state->shell));
    }
    state->shell_count = keep;
    for (size_t i = 0; i < state->global_count; i++) {
        if (state->global[i] > now_ms) {
            if (gkeep != i) {
                state->global[gkeep] = state->global[i];
            }
            gkeep++;
        }
    }
    if (gkeep < state->global_count) {
        cv_cleanse(&state->global[gkeep],
                   (state->global_count - gkeep) * sizeof(*state->global));
    }
    state->global_count = gkeep;
}

int cv_grant_state_has_grants(const cv_grant_state *state)
{
    return state->shell_count > 0 || state->global_count > 0;
}

unsigned long long cv_grant_state_next_deadline(const cv_grant_state *state)
{
    unsigned long long next = 0;

    for (size_t i = 0; i < state->global_count; i++) {
        unsigned long long deadline = state->global[i];
        if (next == 0 || deadline < next) {
            next = deadline;
        }
    }
    for (size_t i = 0; i < state->shell_count; i++) {
        unsigned long long deadline = state->shell[i].deadline_ms;
        if (next == 0 || deadline < next) {
            next = deadline;
        }
    }
    return next;
}

int cv_grant_state_authorizes_shell(const cv_grant_state *state,
                                    cv_shell_grant_match_fn match, void *ctx)
{
    if (state == NULL || match == NULL) {
        return 0;
    }
    for (size_t i = 0; i < state->shell_count; i++) {
        if (match(&state->shell[i], ctx)) {
            return 1;
        }
    }
    return 0;
}

int cv_constant_time_equal(const unsigned char *a, const unsigned char *b,
                           size_t len)
{
    volatile unsigned char diff = 0;

    if (a == NULL || b == NULL) {
        return len == 0 && a == b;
    }
    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

void cv_agent_buffer_init_arena(cv_agent_buffer *buf, size_t limit,
                                cv_secret_arena *arena)
{
    if (buf == NULL) {
        return;
    }
    memset(buf, 0, sizeof(*buf));
    buf->limit = limit;
    buf->arena = arena;
}

void cv_agent_buffer_clear(cv_agent_buffer *buf)
{
    if (buf == NULL) {
        return;
    }
    if (buf->data != NULL && buf->arena != NULL) {
        cv_secret_arena_free(buf->arena, buf->data);
    }
    memset(buf, 0, sizeof(*buf));
}

int cv_agent_buffer_append(cv_agent_buffer *buf, const char *data, size_t len)
{
    size_t needed;
    size_t next;

    if (buf == NULL || buf->arena == NULL || (data == NULL && len > 0)) {
        return -1;
    }
    if (buf->len > buf->limit || len > buf->limit - buf->len) {
        return -1;
    }
    needed = buf->len + len;
    if (needed == SIZE_MAX || needed + 1 < needed) {
        return -1;
    }
    if (needed + 1 > buf->cap) {
        void *new_data = NULL;

        next = buf->cap == 0 ? 64 : buf->cap;
        while (next < needed + 1) {
            if (next > buf->limit / 2) {
                next = needed + 1;
                break;
            }
            next *= 2;
        }
        if (next < buf->cap || next > buf->limit + 1) {
            next = needed + 1;
        }
        if (cv_secret_arena_alloc(buf->arena, next, &new_data, NULL, 0) != 0) {
            return -1;
        }
        if (buf->len > 0 && buf->data != NULL) {
            memcpy(new_data, buf->data, buf->len);
        }
        if (buf->data != NULL) {
            cv_secret_arena_free(buf->arena, buf->data);
        }
        buf->data = (char *)new_data;
        buf->cap = next;
    }
    if (len > 0) {
        memcpy(buf->data + buf->len, data, len);
    }
    buf->len = needed;
    buf->data[buf->len] = '\0';
    return 0;
}

int cv_agent_buffer_append_str(cv_agent_buffer *buf, const char *text)
{
    if (text == NULL) {
        return -1;
    }
    return cv_agent_buffer_append(buf, text, strlen(text));
}

static uint16_t get_be16(const unsigned char *src)
{
    return (uint16_t)(((uint16_t)src[0] << 8) | (uint16_t)src[1]);
}

static uint32_t get_be32(const unsigned char *src)
{
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

static void put_be16(unsigned char *out, uint16_t value)
{
    out[0] = (unsigned char)(value >> 8);
    out[1] = (unsigned char)value;
}

static void put_be32(unsigned char *out, uint32_t value)
{
    out[0] = (unsigned char)(value >> 24);
    out[1] = (unsigned char)(value >> 16);
    out[2] = (unsigned char)(value >> 8);
    out[3] = (unsigned char)value;
}

static void put_be64(unsigned char *out, unsigned long long value)
{
    put_be32(out, (uint32_t)(value >> 32));
    put_be32(out + 4, (uint32_t)value);
}

int cv_agent_frame_opcode_known(uint8_t opcode)
{
    switch (opcode) {
    case CV_AGENT_OPCODE_GET_REQUEST:
    case CV_AGENT_OPCODE_GRANT_REQUEST:
    case CV_AGENT_OPCODE_PROOF:
    case CV_AGENT_OPCODE_LOCK:
    case CV_AGENT_OPCODE_OK:
    case CV_AGENT_OPCODE_CREDENTIAL:
    case CV_AGENT_OPCODE_NONE:
    case CV_AGENT_OPCODE_CHALLENGE:
    case CV_AGENT_OPCODE_WRONG_PASSPHRASE:
    case CV_AGENT_OPCODE_INCOMPATIBLE_VERSION:
    case CV_AGENT_OPCODE_ERR:
        return 1;
    default:
        return 0;
    }
}

int cv_agent_frame_parse(const unsigned char *data, size_t len,
                         cv_agent_frame *out, uint16_t *err_code)
{
    uint32_t frame_len;
    uint16_t version;

    if (err_code != NULL) {
        *err_code = CV_AGENT_ERR_MALFORMED;
    }
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (data == NULL || out == NULL || len < 4) {
        return -1;
    }
    frame_len = get_be32(data);
    if (frame_len < CV_AGENT_FRAME_MIN || frame_len > CV_AGENT_FRAME_MAX ||
        (size_t)frame_len != len - 4) {
        return -1;
    }
    if (memcmp(data + 4, CV_AGENT_PROTO_IDENTIFIER,
               CV_AGENT_PROTO_IDENTIFIER_LEN) != 0) {
        return -1;
    }
    version = get_be16(data + 4 + CV_AGENT_PROTO_IDENTIFIER_LEN);
    if (version != CV_AGENT_PROTO_VERSION) {
        if (err_code != NULL) {
            *err_code = CV_AGENT_ERR_VERSION;
        }
        return -2;
    }
    out->proto_version = version;
    out->opcode = data[4 + CV_AGENT_PROTO_IDENTIFIER_LEN + 2];
    out->flags = data[4 + CV_AGENT_PROTO_IDENTIFIER_LEN + 3];
    out->payload = data + CV_AGENT_FRAME_HEADER_SIZE;
    out->payload_len = (size_t)frame_len - CV_AGENT_FRAME_MIN;
    if (out->flags != 0 || !cv_agent_frame_opcode_known(out->opcode)) {
        return -1;
    }
    return 0;
}

void cv_agent_field_reader_init(cv_agent_field_reader *reader,
                                const unsigned char *payload,
                                size_t payload_len)
{
    if (reader == NULL) {
        return;
    }
    reader->data = payload;
    reader->len = payload_len;
    reader->pos = 0;
}

int cv_agent_field_reader_next(cv_agent_field_reader *reader,
                               const unsigned char **field, size_t *field_len)
{
    size_t length;

    if (reader == NULL || field == NULL || field_len == NULL) {
        return -1;
    }
    if (reader->pos == reader->len) {
        *field = NULL;
        *field_len = 0;
        return 0;
    }
    if (reader->pos > reader->len || reader->len - reader->pos < 2 ||
        reader->data == NULL) {
        return -1;
    }
    length = get_be16(reader->data + reader->pos);
    reader->pos += 2;
    if (length > reader->len - reader->pos) {
        return -1;
    }
    *field = reader->data + reader->pos;
    *field_len = length;
    reader->pos += length;
    return 1;
}

int cv_agent_frame_begin(cv_agent_buffer *out, uint8_t opcode)
{
    static const unsigned char zero[CV_AGENT_FRAME_HEADER_SIZE] = {0};
    size_t limit;
    cv_secret_arena *arena;

    if (out == NULL || out->arena == NULL || !cv_agent_frame_opcode_known(opcode)) {
        return -1;
    }
    limit = out->limit;
    arena = out->arena;
    cv_agent_buffer_clear(out);
    cv_agent_buffer_init_arena(out, limit, arena);
    if (cv_agent_buffer_append(out, (const char *)zero, sizeof(zero)) != 0) {
        cv_agent_buffer_clear(out);
        cv_agent_buffer_init_arena(out, limit, arena);
        return -1;
    }
    memcpy(out->data + 4, CV_AGENT_PROTO_IDENTIFIER,
           CV_AGENT_PROTO_IDENTIFIER_LEN);
    out->data[4 + CV_AGENT_PROTO_IDENTIFIER_LEN + 2] = (char)opcode;
    return 0;
}

int cv_agent_frame_append_field(cv_agent_buffer *out, const void *data,
                                size_t len)
{
    unsigned char length[2];

    if (out == NULL || out->data == NULL ||
        out->len < CV_AGENT_FRAME_HEADER_SIZE || len > 0xffffu ||
        (data == NULL && len > 0) || out->len > out->limit) {
        return -1;
    }
    if (out->len > CV_AGENT_WIRE_MAX - 2 ||
        len > CV_AGENT_WIRE_MAX - 2 - out->len) {
        return -1;
    }
    put_be16(length, (uint16_t)len);
    if (cv_agent_buffer_append(out, (const char *)length, 2) != 0) {
        return -1;
    }
    if (len > 0 && cv_agent_buffer_append(out, (const char *)data, len) != 0) {
        return -1;
    }
    return 0;
}

int cv_agent_frame_append_u8(cv_agent_buffer *out, uint8_t value)
{
    return cv_agent_frame_append_field(out, &value, 1);
}

int cv_agent_frame_append_u16(cv_agent_buffer *out, uint16_t value)
{
    unsigned char bytes[2];
    put_be16(bytes, value);
    return cv_agent_frame_append_field(out, bytes, sizeof(bytes));
}

int cv_agent_frame_append_u32(cv_agent_buffer *out, uint32_t value)
{
    unsigned char bytes[4];
    put_be32(bytes, value);
    return cv_agent_frame_append_field(out, bytes, sizeof(bytes));
}

int cv_agent_frame_finish(cv_agent_buffer *out)
{
    uint32_t frame_len;
    const size_t header = CV_AGENT_FRAME_HEADER_SIZE;

    if (out == NULL || out->data == NULL || out->len < header ||
        out->len > CV_AGENT_WIRE_MAX) {
        return -1;
    }
    frame_len = (uint32_t)(out->len - 4);
    if (frame_len < CV_AGENT_FRAME_MIN || frame_len > CV_AGENT_FRAME_MAX) {
        return -1;
    }
    memcpy(out->data + 4, CV_AGENT_PROTO_IDENTIFIER,
           CV_AGENT_PROTO_IDENTIFIER_LEN);
    put_be32((unsigned char *)out->data, frame_len);
    put_be16((unsigned char *)out->data + 4 + CV_AGENT_PROTO_IDENTIFIER_LEN,
             CV_AGENT_PROTO_VERSION);
    out->data[4 + CV_AGENT_PROTO_IDENTIFIER_LEN + 3] = 0;
    return 0;
}

static int wire_string_clean(const char *value)
{
    if (value == NULL) {
        return 0;
    }
    for (const unsigned char *p = (const unsigned char *)value; *p != '\0';
         p++) {
        if (*p == '\n' || *p == '\r') {
            return 0;
        }
    }
    return 1;
}

static int wire_span_clean(const unsigned char *data, size_t len)
{
    if (data == NULL && len > 0) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = data[i];
        if (c == '\0' || c == '\r' || c == '\n') {
            return 0;
        }
    }
    return 1;
}

static int wire_copy_field(const unsigned char *data, size_t len, char *out,
                           size_t out_size, int required, size_t max_len)
{
    if (len > max_len || len >= out_size || !wire_span_clean(data, len) ||
        (required && len == 0)) {
        return -1;
    }
    if (len > 0) {
        memcpy(out, data, len);
    }
    out[len] = '\0';
    return 0;
}

void cv_agent_request_clear(cv_agent_request *request)
{
    if (request != NULL) {
        cv_secret_arena_release(&request->arena);
        request->entry = NULL;
        memset(request, 0, sizeof(*request));
    }
}

int cv_agent_request_copy(cv_agent_request *request, cv_agent_op op,
                          const char *vault_path, const cv_entry *entry)
{
    size_t path_len;
    void *entry_mem = NULL;

    if (request == NULL) {
        return -1;
    }
    memset(request, 0, sizeof(*request));
    cv_secret_arena_init(&request->arena);
    if (op != CV_AGENT_OP_GET || vault_path == NULL || entry == NULL) {
        goto fail;
    }
    path_len = strlen(vault_path);
    if (path_len == 0 || path_len >= sizeof(request->vault_path) ||
        !wire_string_clean(vault_path)) {
        goto fail;
    }
    request->op = op;
    request->has_vault_path = 1;
    memcpy(request->vault_path, vault_path, path_len + 1);
    if (cv_secret_arena_alloc(&request->arena, sizeof(cv_entry), &entry_mem,
                              NULL, 0) != 0) {
        goto fail;
    }
    memcpy(entry_mem, entry, sizeof(cv_entry));
    request->entry = (cv_entry *)entry_mem;
    return 0;

fail:
    cv_agent_request_clear(request);
    return -1;
}

static int format_entry_field(cv_agent_buffer *out, const char *value,
                              size_t max_len, int min_len)
{
    size_t len;

    if (!wire_string_clean(value)) {
        return -1;
    }
    len = strlen(value);
    if (len > max_len || len < (size_t)min_len) {
        return -1;
    }
    return cv_agent_frame_append_field(out, value, len);
}

int cv_agent_format_request(cv_agent_buffer *out,
                            const cv_agent_request *request)
{
    const cv_entry *entry;

    if (out == NULL || request == NULL || request->entry == NULL) {
        return -1;
    }
    entry = request->entry;
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_GET_REQUEST) != 0 ||
        format_entry_field(out, entry->protocol, CV_AGENT_FIELD_PROTOCOL_MAX,
                           1) != 0 ||
        format_entry_field(out, entry->host, CV_AGENT_FIELD_HOST_MAX,
                           strcmp(entry->protocol, "file") == 0 ? 0 : 1) !=
            0 ||
        format_entry_field(out, entry->path, CV_AGENT_FIELD_PATH_MAX, 0) !=
            0 ||
        format_entry_field(out, entry->username, CV_AGENT_FIELD_USERNAME_MAX,
                           0) != 0) {
        return -1;
    }
    if (request->has_vault_path &&
        format_entry_field(out, request->vault_path,
                           CV_AGENT_FIELD_VAULT_PATH_MAX, 1) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_parse_get_request(const cv_agent_frame *frame,
                               cv_agent_request *out)
{
    cv_agent_field_reader reader;
    const unsigned char *field = NULL;
    size_t field_len = 0;
    int count = 0;
    int next;
    int alloc_failed = 0;
    void *entry_mem = NULL;

    if (frame == NULL || out == NULL ||
        frame->opcode != CV_AGENT_OPCODE_GET_REQUEST) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    cv_secret_arena_init(&out->arena);
    cv_agent_field_reader_init(&reader, frame->payload, frame->payload_len);
    next = cv_agent_field_reader_next(&reader, &field, &field_len);
    if (next != 1 || field_len == 0 || field_len > CV_AGENT_FIELD_PROTOCOL_MAX) {
        goto fail;
    }
    if (cv_secret_arena_alloc(&out->arena, sizeof(cv_entry), &entry_mem, NULL,
                              0) != 0) {
        alloc_failed = 1;
        goto fail;
    }
    out->entry = (cv_entry *)entry_mem;
    if (cv_normalize_protocol_span((const char *)field, field_len,
                                   out->entry->protocol,
                                   sizeof(out->entry->protocol)) != 0) {
        goto fail;
    }
    count++;
    next = cv_agent_field_reader_next(&reader, &field, &field_len);
    if (next != 1 || field_len > CV_AGENT_FIELD_HOST_MAX) {
        goto fail;
    }
    if (field_len == 0) {
        if (strcmp(out->entry->protocol, "file") != 0) {
            goto fail;
        }
        out->entry->host[0] = '\0';
    } else {
        if (cv_normalize_host_span((const char *)field, field_len,
                                   out->entry->host,
                                   sizeof(out->entry->host)) != 0) {
            goto fail;
        }
        if (strcmp(out->entry->protocol, "file") == 0 &&
            strcmp(out->entry->host, "localhost") == 0) {
            out->entry->host[0] = '\0';
        }
    }
    count++;
    next = cv_agent_field_reader_next(&reader, &field, &field_len);
    if (next != 1 || field_len > CV_AGENT_FIELD_PATH_MAX) {
        goto fail;
    }
    if (strcmp(out->entry->protocol, "file") == 0) {
        if (field_len == 0 || field_len >= sizeof(out->entry->path) ||
            memchr(field, '\0', field_len) != NULL) {
            goto fail;
        }
        memcpy(out->entry->path, field, field_len);
        out->entry->path[field_len] = '\0';
        if (!cv_file_path_key_valid(out->entry->path)) {
            goto fail;
        }
    } else if (cv_normalize_path_span((const char *)field, field_len,
                                      out->entry->path,
                                      sizeof(out->entry->path)) != 0) {
        goto fail;
    }
    count++;
    next = cv_agent_field_reader_next(&reader, &field, &field_len);
    if (next != 1 ||
        wire_copy_field(field, field_len, out->entry->username,
                        sizeof(out->entry->username), 0,
                        CV_AGENT_FIELD_USERNAME_MAX) != 0) {
        goto fail;
    }
    if (strcmp(out->entry->protocol, "file") == 0 &&
        strcmp(out->entry->username, "env") == 0) {
        out->entry->username[0] = '\0';
    }
    count++;
    next = cv_agent_field_reader_next(&reader, &field, &field_len);
    if (next < 0) {
        goto fail;
    }
    if (next == 1) {
        if (wire_copy_field(field, field_len, out->vault_path,
                            sizeof(out->vault_path), 1,
                            CV_AGENT_FIELD_VAULT_PATH_MAX) != 0) {
            goto fail;
        }
        out->has_vault_path = 1;
        count++;
        next = cv_agent_field_reader_next(&reader, &field, &field_len);
        if (next != 0) {
            goto fail;
        }
    }
    if (count < 4 || count > 5) {
        goto fail;
    }
    out->op = CV_AGENT_OP_GET;
    return 0;

fail:
    cv_agent_request_clear(out);
    return alloc_failed ? -2 : -1;
}

int cv_agent_format_lock(cv_agent_buffer *out)
{
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_LOCK) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_format_stable_lock(cv_agent_buffer *out)
{
    if (out == NULL) {
        return -1;
    }
    return cv_agent_buffer_append(out, CV_AGENT_LOCK_MAGIC,
                                  CV_AGENT_LOCK_MAGIC_LEN);
}

int cv_agent_protocol_starts_stable_lock(const cv_agent_buffer *buf)
{
    size_t compare_len;

    if (buf == NULL || buf->data == NULL || buf->len == 0) {
        return 0;
    }
    compare_len = buf->len < CV_AGENT_LOCK_MAGIC_LEN
                      ? buf->len
                      : CV_AGENT_LOCK_MAGIC_LEN;
    if (memcmp(buf->data, CV_AGENT_LOCK_MAGIC, compare_len) != 0) {
        return -1;
    }
    return buf->len >= CV_AGENT_LOCK_MAGIC_LEN ? 1 : 0;
}

int cv_agent_protocol_handle_stable_lock(cv_agent_protocol *conn)
{
    if (conn == NULL) {
        return -1;
    }
    cv_agent_protocol_reset_reply(conn);
    conn->lock_requested = 1;
    conn->lock_stable = 1;
    conn->keep_after_reply = 0;
    conn->phase = CV_AGENT_PHASE_FINAL;
    return 0;
}

int cv_agent_format_ok(cv_agent_buffer *out)
{
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_OK) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_format_none(cv_agent_buffer *out)
{
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_NONE) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_format_wrong_passphrase(cv_agent_buffer *out)
{
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_WRONG_PASSPHRASE) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_format_incompatible_version(cv_agent_buffer *out)
{
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_INCOMPATIBLE_VERSION) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_format_err(cv_agent_buffer *out, uint16_t code)
{
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_ERR) != 0 ||
        cv_agent_frame_append_u16(out, code) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_format_credential_reply(cv_agent_buffer *out,
                                     const cv_entry *credential)
{
    size_t username_len;
    size_t password_len;

    if (out == NULL || credential == NULL) {
        return -1;
    }
    username_len = strlen(credential->username);
    password_len = strlen(credential->password);
    if (!wire_string_clean(credential->username) ||
        !wire_string_clean(credential->password) ||
        username_len > CV_AGENT_FIELD_USERNAME_MAX || password_len == 0 ||
        password_len > CV_AGENT_FIELD_PASSWORD_MAX) {
        return -1;
    }
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_CREDENTIAL) != 0 ||
        cv_agent_frame_append_field(out, credential->username,
                                    username_len) != 0 ||
        cv_agent_frame_append_field(out, credential->password,
                                    password_len) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_format_grant_request(cv_agent_buffer *out, int allow_all,
                                  unsigned timeout_seconds,
                                  const unsigned char client_nonce
                                      [CV_AGENT_CLIENT_NONCE_LEN],
                                  const unsigned char vault_salt
                                      [CV_AGENT_VAULT_SALT_LEN],
                                  const cv_process_identity *anchor)
{
    unsigned char type;
    unsigned char field[8];

    if (out == NULL || client_nonce == NULL || vault_salt == NULL ||
        timeout_seconds == 0 || timeout_seconds > CV_AGENT_TIMEOUT_MAX) {
        return -1;
    }
    type = allow_all ? CV_AGENT_GRANT_GLOBAL : CV_AGENT_GRANT_SHELL;
    if (!allow_all &&
        (anchor == NULL || anchor->pid == 0 || anchor->start == 0)) {
        return -1;
    }
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_GRANT_REQUEST) != 0 ||
        cv_agent_frame_append_u8(out, type) != 0 ||
        cv_agent_frame_append_u32(out, (uint32_t)timeout_seconds) != 0 ||
        cv_agent_frame_append_field(out, client_nonce,
                                    CV_AGENT_CLIENT_NONCE_LEN) != 0 ||
        cv_agent_frame_append_field(out, vault_salt,
                                    CV_AGENT_VAULT_SALT_LEN) != 0) {
        return -1;
    }
    if (!allow_all) {
        put_be64(field, anchor->pid);
        if (cv_agent_frame_append_field(out, field, sizeof(field)) != 0) {
            return -1;
        }
        put_be64(field, anchor->start);
        if (cv_agent_frame_append_field(out, field, sizeof(field)) != 0) {
            return -1;
        }
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_decode_grant_request(const cv_agent_frame *frame,
                                  cv_agent_grant_request *out)
{
    cv_agent_field_reader reader;
    const unsigned char *field = NULL;
    size_t field_len = 0;
    uint32_t timeout;
    uint8_t type;
    int next;

    if (frame == NULL || out == NULL ||
        frame->opcode != CV_AGENT_OPCODE_GRANT_REQUEST) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    cv_agent_field_reader_init(&reader, frame->payload, frame->payload_len);
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
        field_len != 1) {
        return -1;
    }
    type = field[0];
    if (type != CV_AGENT_GRANT_SHELL && type != CV_AGENT_GRANT_GLOBAL) {
        return -1;
    }
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
        field_len != 4) {
        return -1;
    }
    timeout = get_be32(field);
    if (timeout == 0 || timeout > CV_AGENT_TIMEOUT_MAX) {
        return -1;
    }
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
        field_len != CV_AGENT_CLIENT_NONCE_LEN) {
        return -1;
    }
    out->client_nonce = field;
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
        field_len != CV_AGENT_VAULT_SALT_LEN) {
        return -1;
    }
    out->vault_salt = field;
    next = cv_agent_field_reader_next(&reader, &field, &field_len);
    if (next < 0) {
        return -1;
    }
    if (next == 1) {
        if (type != CV_AGENT_GRANT_SHELL || field_len != 8) {
            return -1;
        }
        out->anchor.pid = ((unsigned long long)get_be32(field) << 32) |
                          (unsigned long long)get_be32(field + 4);
        if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
            field_len != 8) {
            return -1;
        }
        out->anchor.start = ((unsigned long long)get_be32(field) << 32) |
                            (unsigned long long)get_be32(field + 4);
        if (out->anchor.pid == 0 || out->anchor.start == 0 ||
            cv_agent_field_reader_next(&reader, &field, &field_len) != 0) {
            return -1;
        }
        out->has_anchor = 1;
    } else if (type == CV_AGENT_GRANT_SHELL) {
        return -1;
    }
    out->grant_type = type;
    out->timeout_seconds = (unsigned long)timeout;
    return 0;
}

int cv_agent_format_challenge(
    cv_agent_buffer *out,
    const unsigned char server_nonce[CV_AGENT_SERVER_NONCE_LEN],
    const unsigned char server_tag[CV_AGENT_PROOF_TAG_LEN])
{
    if (out == NULL || server_nonce == NULL || server_tag == NULL) {
        return -1;
    }
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_CHALLENGE) != 0 ||
        cv_agent_frame_append_field(out, server_nonce,
                                    CV_AGENT_SERVER_NONCE_LEN) != 0 ||
        cv_agent_frame_append_field(out, server_tag,
                                    CV_AGENT_PROOF_TAG_LEN) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_decode_challenge(const cv_agent_frame *frame,
                              cv_agent_challenge *out)
{
    cv_agent_field_reader reader;
    const unsigned char *field = NULL;
    size_t field_len = 0;

    if (frame == NULL || out == NULL ||
        frame->opcode != CV_AGENT_OPCODE_CHALLENGE) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    cv_agent_field_reader_init(&reader, frame->payload, frame->payload_len);
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
        field_len != CV_AGENT_SERVER_NONCE_LEN) {
        return -1;
    }
    out->server_nonce = field;
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
        field_len != CV_AGENT_PROOF_TAG_LEN) {
        return -1;
    }
    out->server_tag = field;
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 0) {
        return -1;
    }
    return 0;
}

int cv_agent_format_proof(
    cv_agent_buffer *out,
    const unsigned char challenge_tag[CV_AGENT_PROOF_TAG_LEN],
    const unsigned char version_tag[CV_AGENT_PROOF_TAG_LEN])
{
    if (out == NULL || challenge_tag == NULL || version_tag == NULL) {
        return -1;
    }
    if (cv_agent_frame_begin(out, CV_AGENT_OPCODE_PROOF) != 0 ||
        cv_agent_frame_append_field(out, challenge_tag,
                                    CV_AGENT_PROOF_TAG_LEN) != 0 ||
        cv_agent_frame_append_field(out, version_tag,
                                    CV_AGENT_PROOF_TAG_LEN) != 0) {
        return -1;
    }
    return cv_agent_frame_finish(out);
}

int cv_agent_decode_proof(const cv_agent_frame *frame, cv_agent_proof *out)
{
    cv_agent_field_reader reader;
    const unsigned char *field = NULL;
    size_t field_len = 0;

    if (frame == NULL || out == NULL ||
        frame->opcode != CV_AGENT_OPCODE_PROOF) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    cv_agent_field_reader_init(&reader, frame->payload, frame->payload_len);
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
        field_len != CV_AGENT_PROOF_TAG_LEN) {
        return -1;
    }
    out->challenge_tag = field;
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
        field_len != CV_AGENT_PROOF_TAG_LEN) {
        return -1;
    }
    out->version_tag = field;
    if (cv_agent_field_reader_next(&reader, &field, &field_len) != 0) {
        return -1;
    }
    return 0;
}

void cv_agent_client_init(cv_agent_client_result *result)
{
    if (result != NULL) {
        memset(result, 0, sizeof(*result));
        cv_secret_arena_init(&result->arena);
        result->status = CV_AGENT_CLIENT_FALLBACK;
    }
}

void cv_agent_client_clear(cv_agent_client_result *result)
{
    if (result == NULL) {
        return;
    }
    cv_secret_arena_release(&result->arena);
    memset(result, 0, sizeof(*result));
    result->status = CV_AGENT_CLIENT_FALLBACK;
}

int cv_agent_derive_proto_keys(cv_secret_arena *arena,
                               const unsigned char key[CV_VAULT_KEY_LEN],
                               unsigned char *k_proto_client,
                               unsigned char *k_proto_agent, char *err,
                               size_t err_size)
{
    if (arena == NULL || key == NULL || k_proto_client == NULL ||
        k_proto_agent == NULL) {
        return -1;
    }
    if (cv_hkdf_sha256(arena, key, CV_VAULT_KEY_LEN, NULL, 0,
                       proto_info_client, sizeof(proto_info_client) - 1,
                       k_proto_client, err, err_size) != 0 ||
        cv_hkdf_sha256(arena, key, CV_VAULT_KEY_LEN, NULL, 0, proto_info_agent,
                       sizeof(proto_info_agent) - 1, k_proto_agent, err,
                       err_size) != 0) {
        cv_cleanse(k_proto_client, CV_AGENT_PROTO_KEY_LEN);
        cv_cleanse(k_proto_agent, CV_AGENT_PROTO_KEY_LEN);
        return -1;
    }
    return 0;
}

static size_t transcript_prefix(unsigned char *out, int allow_all,
                                unsigned long timeout_seconds,
                                const unsigned char vault_salt
                                    [CV_AGENT_VAULT_SALT_LEN],
                                const cv_process_identity *anchor)
{
    static const char domain[] = "VALGRANT";
    size_t pos = 0;

    memcpy(out, domain, 8);
    pos += 8;
    out[pos++] = (unsigned char)(allow_all ? CV_AGENT_GRANT_GLOBAL
                                           : CV_AGENT_GRANT_SHELL);
    put_be32(out + pos, (uint32_t)timeout_seconds);
    pos += 4;
    memcpy(out + pos, vault_salt, CV_AGENT_VAULT_SALT_LEN);
    pos += CV_AGENT_VAULT_SALT_LEN;
    put_be64(out + pos, (!allow_all && anchor != NULL) ? anchor->pid : 0);
    pos += 8;
    put_be64(out + pos, (!allow_all && anchor != NULL) ? anchor->start : 0);
    pos += 8;
    return pos;
}

static size_t transcript_append_lh(unsigned char *out, size_t pos,
                                   const unsigned char *data, size_t len,
                                   int include)
{
    if (!include) {
        return pos;
    }
    put_be32(out + pos, (uint32_t)len);
    pos += 4;
    if (len > 0) {
        memcpy(out + pos, data, len);
        pos += len;
    }
    return pos;
}

static size_t transcript_base_len(void)
{
    return 8 + 1 + 4 + CV_AGENT_VAULT_SALT_LEN + 8 + 8 +
           4 + CV_AGENT_CLIENT_NONCE_LEN +
           4 + CV_AGENT_SERVER_NONCE_LEN;
}

static size_t transcript_message_len(size_t version_len)
{
    return transcript_base_len() + 4 + version_len;
}

int cv_agent_compute_server_tag(
    cv_secret_arena *arena,
    const unsigned char k_proto_agent[CV_AGENT_PROTO_KEY_LEN],
    const unsigned char client_nonce[CV_AGENT_CLIENT_NONCE_LEN],
    const unsigned char server_nonce[CV_AGENT_SERVER_NONCE_LEN],
    int allow_all, unsigned long timeout_seconds,
    const unsigned char vault_salt[CV_AGENT_VAULT_SALT_LEN],
    const cv_process_identity *anchor,
    const char *version, size_t version_len,
    unsigned char server_tag[CV_AGENT_PROOF_TAG_LEN], char *err,
    size_t err_size)
{
    unsigned char *input = NULL;
    size_t input_len;
    size_t pos;
    int rc = -1;

    if (server_tag != NULL) {
        cv_cleanse(server_tag, CV_AGENT_PROOF_TAG_LEN);
    }
    if (arena == NULL || k_proto_agent == NULL || client_nonce == NULL ||
        server_nonce == NULL || vault_salt == NULL ||
        timeout_seconds == 0 || timeout_seconds > CV_AGENT_TIMEOUT_MAX ||
        (!allow_all && (anchor == NULL || anchor->pid == 0 ||
                        anchor->start == 0)) ||
        (version == NULL && version_len > 0) || server_tag == NULL ||
        version_len > UINT32_MAX) {
        return -1;
    }
    input_len = transcript_message_len(version_len);
    if (input_len == SIZE_MAX ||
        input_len < transcript_message_len(0)) {
        return -1;
    }
    if (cv_secret_arena_alloc(arena, input_len, (void **)&input, err,
                              err_size) != 0) {
        goto done;
    }
    pos = transcript_prefix(input, allow_all, timeout_seconds, vault_salt,
                            anchor);
    pos = transcript_append_lh(input, pos, client_nonce,
                               CV_AGENT_CLIENT_NONCE_LEN, 1);
    pos = transcript_append_lh(input, pos, server_nonce,
                               CV_AGENT_SERVER_NONCE_LEN, 1);
    pos = transcript_append_lh(input, pos, (const unsigned char *)version,
                               version_len, 1);
    (void)pos;
    if (cv_hmac_sha256(arena, k_proto_agent, CV_AGENT_PROTO_KEY_LEN, input,
                       input_len, server_tag, err, err_size) != 0) {
        cv_cleanse(server_tag, CV_AGENT_PROOF_TAG_LEN);
        goto done;
    }
    rc = 0;

done:
    if (input != NULL) {
        cv_secret_arena_free(arena, input);
    }
    return rc;
}

int cv_agent_compute_client_proof(
    cv_secret_arena *arena,
    const unsigned char k_proto_client[CV_AGENT_PROTO_KEY_LEN],
    const unsigned char client_nonce[CV_AGENT_CLIENT_NONCE_LEN],
    const unsigned char server_nonce[CV_AGENT_SERVER_NONCE_LEN],
    int allow_all, unsigned long timeout_seconds,
    const unsigned char vault_salt[CV_AGENT_VAULT_SALT_LEN],
    const cv_process_identity *anchor,
    const char *version, size_t version_len,
    unsigned char challenge_tag[CV_AGENT_PROOF_TAG_LEN],
    unsigned char version_tag[CV_AGENT_PROOF_TAG_LEN], char *err,
    size_t err_size)
{
    unsigned char *challenge_input = NULL;
    unsigned char *version_input = NULL;
    size_t challenge_len;
    size_t version_input_len;
    size_t pos;
    int rc = -1;

    if (challenge_tag != NULL) {
        cv_cleanse(challenge_tag, CV_AGENT_PROOF_TAG_LEN);
    }
    if (version_tag != NULL) {
        cv_cleanse(version_tag, CV_AGENT_PROOF_TAG_LEN);
    }
    if (arena == NULL || k_proto_client == NULL || client_nonce == NULL ||
        server_nonce == NULL || vault_salt == NULL ||
        timeout_seconds == 0 || timeout_seconds > CV_AGENT_TIMEOUT_MAX ||
        (!allow_all && (anchor == NULL || anchor->pid == 0 ||
                        anchor->start == 0)) ||
        (version == NULL && version_len > 0) || challenge_tag == NULL ||
        version_tag == NULL || version_len > UINT32_MAX) {
        return -1;
    }
    challenge_len = transcript_base_len();
    version_input_len = transcript_message_len(version_len);
    if (version_input_len < challenge_len) {
        return -1;
    }
    if (cv_secret_arena_alloc(arena, challenge_len,
                              (void **)&challenge_input, err,
                              err_size) != 0 ||
        cv_secret_arena_alloc(arena, version_input_len,
                              (void **)&version_input, err,
                              err_size) != 0) {
        goto done;
    }
    pos = transcript_prefix(challenge_input, allow_all, timeout_seconds,
                            vault_salt, anchor);
    pos = transcript_append_lh(challenge_input, pos, client_nonce,
                               CV_AGENT_CLIENT_NONCE_LEN, 1);
    pos = transcript_append_lh(challenge_input, pos, server_nonce,
                               CV_AGENT_SERVER_NONCE_LEN, 1);
    (void)pos;
    pos = transcript_prefix(version_input, allow_all, timeout_seconds,
                            vault_salt, anchor);
    pos = transcript_append_lh(version_input, pos, client_nonce,
                               CV_AGENT_CLIENT_NONCE_LEN, 1);
    pos = transcript_append_lh(version_input, pos, server_nonce,
                               CV_AGENT_SERVER_NONCE_LEN, 1);
    pos = transcript_append_lh(version_input, pos,
                               (const unsigned char *)version, version_len,
                               1);
    (void)pos;
    if (cv_hmac_sha256(arena, k_proto_client, CV_AGENT_PROTO_KEY_LEN,
                       challenge_input, challenge_len, challenge_tag, err,
                       err_size) != 0 ||
        cv_hmac_sha256(arena, k_proto_client, CV_AGENT_PROTO_KEY_LEN,
                       version_input, version_input_len, version_tag, err,
                       err_size) != 0) {
        cv_cleanse(challenge_tag, CV_AGENT_PROOF_TAG_LEN);
        cv_cleanse(version_tag, CV_AGENT_PROOF_TAG_LEN);
        goto done;
    }
    rc = 0;

done:
    if (challenge_input != NULL) {
        cv_secret_arena_free(arena, challenge_input);
    }
    if (version_input != NULL) {
        cv_secret_arena_free(arena, version_input);
    }
    return rc;
}

void cv_agent_parsed_reply_clear(cv_agent_parsed_reply *parsed)
{
    if (parsed != NULL) {
        cv_secret_arena_release(&parsed->arena);
        memset(parsed, 0, sizeof(*parsed));
    }
}

int cv_agent_parse_reply(const unsigned char *data, size_t len,
                         cv_agent_parsed_reply *parsed)
{
    cv_agent_frame frame;
    cv_agent_field_reader reader;
    const unsigned char *field = NULL;
    size_t field_len = 0;
    void *entry_mem = NULL;

    if (parsed == NULL) {
        return -1;
    }
    memset(parsed, 0, sizeof(*parsed));
    cv_secret_arena_init(&parsed->arena);
    parsed->code = CV_AGENT_RESULT_ERR_INVALID;
    if (cv_agent_frame_parse(data, len, &frame, NULL) != 0) {
        goto fail;
    }
    cv_agent_field_reader_init(&reader, frame.payload, frame.payload_len);
    switch (frame.opcode) {
    case CV_AGENT_OPCODE_OK:
        if (frame.payload_len != 0) {
            goto fail;
        }
        parsed->code = CV_AGENT_RESULT_OK;
        return 0;
    case CV_AGENT_OPCODE_NONE:
        if (frame.payload_len != 0) {
            goto fail;
        }
        parsed->code = CV_AGENT_RESULT_NONE;
        return 0;
    case CV_AGENT_OPCODE_WRONG_PASSPHRASE:
        if (frame.payload_len != 0) {
            goto fail;
        }
        parsed->code = CV_AGENT_RESULT_WRONG_PASSPHRASE;
        return 0;
    case CV_AGENT_OPCODE_INCOMPATIBLE_VERSION:
        if (frame.payload_len != 0) {
            goto fail;
        }
        parsed->code = CV_AGENT_RESULT_INCOMPATIBLE_VERSION;
        return 0;
    case CV_AGENT_OPCODE_ERR: {
        uint16_t code;

        if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
            field_len != 2) {
            goto fail;
        }
        code = get_be16(field);
        if (cv_agent_field_reader_next(&reader, &field, &field_len) != 0) {
            goto fail;
        }
        parsed->err_code = code;
        switch (code) {
        case CV_AGENT_ERR_MALFORMED:
        case CV_AGENT_ERR_VERSION:
            parsed->code = CV_AGENT_RESULT_ERR_INVALID;
            break;
        case CV_AGENT_ERR_UNAUTHORIZED:
            parsed->code = CV_AGENT_RESULT_ERR_PATH;
            break;
        case CV_AGENT_ERR_INTERNAL:
            parsed->code = CV_AGENT_RESULT_ERR_FAILED;
            break;
        default:
            goto fail;
        }
        return 0;
    }
    case CV_AGENT_OPCODE_CHALLENGE:
        if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
            field_len != CV_AGENT_SERVER_NONCE_LEN ||
            cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
            field_len != CV_AGENT_PROOF_TAG_LEN ||
            cv_agent_field_reader_next(&reader, &field, &field_len) != 0) {
            goto fail;
        }
        parsed->code = CV_AGENT_RESULT_CHALLENGE;
        return 0;
    case CV_AGENT_OPCODE_CREDENTIAL:
        if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
            field_len > CV_AGENT_FIELD_USERNAME_MAX ||
            !wire_span_clean(field, field_len)) {
            goto fail;
        }
        if (cv_secret_arena_alloc(&parsed->arena, sizeof(cv_entry), &entry_mem,
                                  NULL, 0) != 0) {
            goto fail;
        }
        parsed->credential = (cv_entry *)entry_mem;
        if (wire_copy_field(field, field_len, parsed->credential->username,
                            sizeof(parsed->credential->username), 0,
                            CV_AGENT_FIELD_USERNAME_MAX) != 0) {
            goto fail;
        }
        if (cv_agent_field_reader_next(&reader, &field, &field_len) != 1 ||
            wire_copy_field(field, field_len, parsed->credential->password,
                            sizeof(parsed->credential->password), 1,
                            CV_AGENT_FIELD_PASSWORD_MAX) != 0 ||
            cv_agent_field_reader_next(&reader, &field, &field_len) != 0) {
            goto fail;
        }
        parsed->code = CV_AGENT_RESULT_CRED;
        return 0;
    default:
        goto fail;
    }

fail:
    cv_agent_parsed_reply_clear(parsed);
    return -1;
}

int cv_agent_validate_vault_key(const char *vault_path,
                                const unsigned char *key,
                                const unsigned char *salt, char *err,
                                size_t err_size)
{
    cv_vault *vault = NULL;
    int rc = -1;

    if (vault_path == NULL || key == NULL || salt == NULL) {
        if (err != NULL && err_size > 0) {
            snprintf(err, err_size, "invalid vault key");
        }
        return -1;
    }
    vault = calloc(1, sizeof(*vault));
    if (vault == NULL) {
        if (err != NULL && err_size > 0) {
            snprintf(err, err_size, "out of memory");
        }
        return -1;
    }
    if (cv_vault_load_key(vault_path, key, salt, vault, err, err_size) == 0) {
        rc = 0;
    }
    cv_vault_clear(vault);
    free(vault);
    return rc;
}

int cv_agent_vault_valid(const char *vault_path, const unsigned char *key,
                         const unsigned char *salt)
{
    char err[256] = {0};

    return cv_agent_validate_vault_key(vault_path, key, salt, err,
                                       sizeof(err)) == 0;
}

int cv_agent_handle_request(const cv_agent_request *req,
                            const char *bound_vault_path,
                            const unsigned char *key,
                            const unsigned char *salt,
                            cv_agent_buffer *reply, int *fatal)
{
    cv_vault *vault = NULL;
    char err[256];
    long index = -1;
    int selected;
    int rc = -1;

    if (fatal != NULL) {
        *fatal = 0;
    }
    if (req->op != CV_AGENT_OP_GET || req->entry == NULL) {
        return cv_agent_format_err(reply, CV_AGENT_ERR_MALFORMED);
    }
    vault = calloc(1, sizeof(*vault));
    if (vault == NULL) {
        return -1;
    }
    if (cv_vault_load_key(bound_vault_path, key, salt, vault, err,
                          sizeof(err)) != 0) {
        if (fatal != NULL) {
            *fatal = 1;
        }
        rc = -2;
        goto done;
    }
    selected = cv_vault_select_match(vault, req->entry, &index);
    if (selected < 0) {
        rc = cv_agent_format_err(reply, CV_AGENT_ERR_INTERNAL);
    } else if (selected == 1) {
        rc = cv_agent_format_none(reply);
    } else {
        rc = cv_agent_format_credential_reply(reply, &vault->entries[index]);
    }

done:
    if (vault != NULL) {
        cv_vault_clear(vault);
        free(vault);
    }
    return rc;
}

void cv_agent_protocol_init(cv_agent_protocol *conn, cv_secret_arena *arena,
                            void *owner)
{
    if (conn == NULL) {
        return;
    }
    memset(conn, 0, sizeof(*conn));
    conn->arena = arena;
    conn->owner = owner;
    conn->phase = CV_AGENT_PHASE_REQUEST;
    cv_agent_buffer_init_arena(&conn->reply_data, CV_AGENT_REPLY_MAX, arena);
    cv_agent_buffer_init_arena(&conn->request_buf, CV_AGENT_REQUEST_MAX,
                               arena);
}

void cv_agent_protocol_clear(cv_agent_protocol *conn)
{
    if (conn == NULL) {
        return;
    }
    cv_agent_buffer_clear(&conn->reply_data);
    cv_agent_buffer_clear(&conn->request_buf);
    if (conn->challenge != NULL && conn->arena != NULL) {
        cv_secret_arena_free(conn->arena, conn->challenge);
    }
    conn->challenge = NULL;
    conn->grant_pending = 0;
    conn->grant_is_shell = 0;
    conn->grant_timeout = 0;
    memset(conn->grant_client_nonce, 0, sizeof(conn->grant_client_nonce));
    memset(conn->grant_vault_salt, 0, sizeof(conn->grant_vault_salt));
    conn->grant_has_anchor = 0;
    memset(&conn->grant_anchor, 0, sizeof(conn->grant_anchor));
    conn->lock_requested = 0;
    conn->lock_stable = 0;
    conn->keep_after_reply = 0;
    conn->reply_sent = 0;
    conn->phase = CV_AGENT_PHASE_REQUEST;
}

void cv_agent_protocol_reset_reply(cv_agent_protocol *conn)
{
    if (conn == NULL) {
        return;
    }
    cv_agent_buffer_clear(&conn->reply_data);
    cv_agent_buffer_init_arena(&conn->reply_data, CV_AGENT_REPLY_MAX,
                               conn->arena);
    conn->reply_sent = 0;
}

void cv_agent_protocol_reset_request(cv_agent_protocol *conn)
{
    if (conn == NULL) {
        return;
    }
    cv_agent_buffer_clear(&conn->request_buf);
    cv_agent_buffer_init_arena(&conn->request_buf, CV_AGENT_REQUEST_MAX,
                               conn->arena);
}

void cv_agent_protocol_consume_challenge(cv_agent_protocol *conn)
{
    if (conn == NULL) {
        return;
    }
    if (conn->challenge != NULL && conn->arena != NULL) {
        cv_secret_arena_free(conn->arena, conn->challenge);
    }
    conn->challenge = NULL;
    conn->grant_pending = 0;
    conn->grant_is_shell = 0;
    conn->grant_timeout = 0;
    memset(conn->grant_client_nonce, 0, sizeof(conn->grant_client_nonce));
    memset(conn->grant_vault_salt, 0, sizeof(conn->grant_vault_salt));
    conn->grant_has_anchor = 0;
    memset(&conn->grant_anchor, 0, sizeof(conn->grant_anchor));
}

int cv_agent_protocol_format_error(cv_agent_protocol *conn, uint16_t code)
{
    if (conn == NULL) {
        return -1;
    }
    cv_agent_protocol_reset_reply(conn);
    if (cv_agent_format_err(&conn->reply_data, code) != 0) {
        cv_agent_protocol_reset_reply(conn);
        return -1;
    }
    return 0;
}

int cv_agent_protocol_error_reply(cv_agent_protocol *conn, uint16_t code)
{
    if (conn == NULL) {
        return -1;
    }
    cv_agent_protocol_consume_challenge(conn);
    conn->phase = CV_AGENT_PHASE_FINAL;
    conn->lock_requested = 0;
    conn->lock_stable = 0;
    conn->keep_after_reply = 0;
    return cv_agent_protocol_format_error(conn, code);
}

int cv_agent_protocol_take_frame(const cv_agent_protocol *conn,
                                 cv_agent_frame *frame, uint16_t *err_code)
{
    const unsigned char *raw;
    uint32_t frame_len;
    size_t expected;

    if (err_code != NULL) {
        *err_code = CV_AGENT_ERR_MALFORMED;
    }
    if (conn == NULL || frame == NULL) {
        return -1;
    }
    if (conn->request_buf.len < 4) {
        return 0;
    }
    raw = (const unsigned char *)conn->request_buf.data;
    if (raw == NULL) {
        return -1;
    }
    frame_len = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) |
                ((uint32_t)raw[2] << 8) | (uint32_t)raw[3];
    if (frame_len < CV_AGENT_FRAME_MIN || frame_len > CV_AGENT_FRAME_MAX) {
        return -1;
    }
    expected = 4 + (size_t)frame_len;
    if (conn->request_buf.len < expected) {
        return 0;
    }
    if (conn->request_buf.len > expected) {
        return -1;
    }
    if (cv_agent_frame_parse(raw, conn->request_buf.len, frame, err_code) !=
        0) {
        return -1;
    }
    return 1;
}

static int server_random_bytes(cv_agent_server *server, unsigned char *buf,
                               size_t len)
{
    if (server->random_bytes != NULL) {
        return server->random_bytes(server->random_ctx, buf, len);
    }
    return cv_random_bytes(buf, len);
}

static int protocol_start_challenge(cv_agent_protocol *conn,
                                    cv_agent_server *server)
{
    unsigned char *server_tag = NULL;
    int rc = -1;

    if (conn->challenge != NULL && conn->arena != NULL) {
        cv_secret_arena_free(conn->arena, conn->challenge);
    }
    conn->challenge = NULL;
    if (cv_secret_arena_alloc(conn->arena, CV_AGENT_SERVER_NONCE_LEN,
                              (void **)&conn->challenge, NULL, 0) != 0) {
        cv_agent_protocol_format_error(conn, CV_AGENT_ERR_INTERNAL);
        conn->phase = CV_AGENT_PHASE_FINAL;
        conn->keep_after_reply = 0;
        cv_agent_protocol_consume_challenge(conn);
        return 0;
    }
    if (server_random_bytes(server, conn->challenge,
                            CV_AGENT_SERVER_NONCE_LEN) != 0 ||
        cv_secret_arena_alloc(conn->arena, CV_AGENT_PROOF_TAG_LEN,
                              (void **)&server_tag, NULL, 0) != 0 ||
        cv_agent_compute_server_tag(server->arena, server->proto_agent,
                                    conn->grant_client_nonce,
                                    conn->challenge,
                                    !conn->grant_is_shell, conn->grant_timeout,
                                    conn->grant_vault_salt,
                                    conn->grant_has_anchor
                                        ? &conn->grant_anchor
                                        : NULL,
                                    CV_BUILD_VERSION,
                                    strlen(CV_BUILD_VERSION), server_tag, NULL,
                                    0) != 0) {
        if (server_tag != NULL) {
            cv_secret_arena_free(conn->arena, server_tag);
        }
        cv_agent_protocol_format_error(conn, CV_AGENT_ERR_INTERNAL);
        conn->phase = CV_AGENT_PHASE_FINAL;
        conn->keep_after_reply = 0;
        cv_agent_protocol_consume_challenge(conn);
        return 0;
    }
    cv_agent_protocol_reset_reply(conn);
    if (cv_agent_format_challenge(&conn->reply_data, conn->challenge,
                                  server_tag) != 0) {
        cv_secret_arena_free(conn->arena, server_tag);
        server_tag = NULL;
        if (cv_agent_protocol_format_error(conn, CV_AGENT_ERR_INTERNAL) != 0) {
            rc = -1;
            goto done;
        }
        conn->phase = CV_AGENT_PHASE_FINAL;
        conn->keep_after_reply = 0;
        cv_agent_protocol_consume_challenge(conn);
        rc = 0;
        goto done;
    }
    cv_secret_arena_free(conn->arena, server_tag);
    server_tag = NULL;
    conn->phase = CV_AGENT_PHASE_PROOF;
    conn->keep_after_reply = 1;
    conn->lock_requested = 0;
    rc = 0;

done:
    if (server_tag != NULL) {
        cv_secret_arena_free(conn->arena, server_tag);
    }
    return rc;
}

static int protocol_handle_proof_frame(cv_agent_protocol *conn,
                                       cv_agent_server *server,
                                       const cv_agent_frame *frame)
{
    cv_agent_proof proof;
    void *expect_challenge = NULL;
    void *expect_version = NULL;
    int rc = 0;

    cv_agent_protocol_reset_reply(conn);
    conn->lock_requested = 0;
    conn->lock_stable = 0;
    conn->keep_after_reply = 0;
    conn->phase = CV_AGENT_PHASE_FINAL;
    if (frame->opcode != CV_AGENT_OPCODE_PROOF ||
        cv_agent_decode_proof(frame, &proof) != 0) {
        if (cv_agent_protocol_format_error(conn, CV_AGENT_ERR_MALFORMED) != 0) {
            rc = -1;
        }
        goto finish;
    }
    if (conn->challenge == NULL) {
        if (cv_agent_protocol_format_error(conn, CV_AGENT_ERR_MALFORMED) != 0) {
            rc = -1;
        }
        goto finish;
    }
    if (cv_secret_arena_alloc(conn->arena, CV_AGENT_PROOF_TAG_LEN,
                              &expect_challenge, NULL, 0) != 0 ||
        cv_secret_arena_alloc(conn->arena, CV_AGENT_PROOF_TAG_LEN,
                              &expect_version, NULL, 0) != 0 ||
        cv_agent_compute_client_proof(
            conn->arena, server->proto_client, conn->grant_client_nonce,
            conn->challenge, !conn->grant_is_shell, conn->grant_timeout,
            conn->grant_vault_salt,
            conn->grant_has_anchor ? &conn->grant_anchor : NULL,
            CV_BUILD_VERSION, strlen(CV_BUILD_VERSION),
            (unsigned char *)expect_challenge,
            (unsigned char *)expect_version, NULL, 0) != 0) {
        if (cv_agent_protocol_format_error(conn, CV_AGENT_ERR_INTERNAL) != 0) {
            rc = -1;
        }
        goto finish;
    }
    if (!cv_constant_time_equal(proof.challenge_tag,
                                (const unsigned char *)expect_challenge,
                                CV_AGENT_PROOF_TAG_LEN)) {
        cv_agent_protocol_reset_reply(conn);
        if (cv_agent_format_wrong_passphrase(&conn->reply_data) != 0) {
            rc = -1;
        }
        goto finish;
    }
    if (!cv_constant_time_equal(proof.version_tag,
                                (const unsigned char *)expect_version,
                                CV_AGENT_PROOF_TAG_LEN)) {
        cv_agent_protocol_reset_reply(conn);
        if (cv_agent_format_incompatible_version(&conn->reply_data) != 0) {
            rc = -1;
        }
        goto finish;
    }
    if (!conn->grant_pending) {
        if (cv_agent_protocol_format_error(conn, CV_AGENT_ERR_INTERNAL) != 0) {
            rc = -1;
        }
        goto finish;
    }
    {
        unsigned long long now = 0;
        unsigned long timeout = conn->grant_timeout;
        int is_shell = conn->grant_is_shell;
        int granted = 0;

        if (server->now_ms != NULL &&
            server->now_ms(server->time_ctx, &now) == 0) {
            unsigned long long deadline_ms =
                now + (unsigned long long)timeout * 1000ULL;
            if (server->anchor_alive != NULL) {
                cv_grant_state_prune(server->state, now,
                                     server->anchor_alive,
                                     server->anchor_ctx);
            }
            if (is_shell) {
                cv_process_identity anchor;
                if (server->resolve_shell_anchor != NULL &&
                    server->resolve_shell_anchor(
                        server->policy_ctx, conn->owner,
                        conn->grant_has_anchor ? &conn->grant_anchor : NULL,
                        &anchor) == 0 &&
                    cv_grant_state_add_shell(server->state, &anchor,
                                             deadline_ms) == 0) {
                    granted = 1;
                }
            } else if (cv_grant_state_add_global(server->state,
                                                 deadline_ms) == 0) {
                granted = 1;
            }
        }
        cv_agent_protocol_reset_reply(conn);
        if (granted) {
            if (cv_agent_format_ok(&conn->reply_data) != 0) {
                rc = -1;
            }
        } else if (cv_agent_format_err(&conn->reply_data,
                                       is_shell ? CV_AGENT_ERR_UNAUTHORIZED
                                                : CV_AGENT_ERR_INTERNAL) !=
                   0) {
            rc = -1;
        }
    }

finish:
    if (expect_challenge != NULL) {
        cv_secret_arena_free(conn->arena, expect_challenge);
    }
    if (expect_version != NULL) {
        cv_secret_arena_free(conn->arena, expect_version);
    }
    cv_agent_protocol_consume_challenge(conn);
    return rc;
}

static int protocol_handle_request_frame(cv_agent_protocol *conn,
                                         cv_agent_server *server,
                                         const cv_agent_frame *frame)
{
    cv_agent_protocol_reset_reply(conn);
    conn->lock_requested = 0;
    conn->lock_stable = 0;
    conn->keep_after_reply = 0;
    conn->phase = CV_AGENT_PHASE_FINAL;
    switch (frame->opcode) {
    case CV_AGENT_OPCODE_LOCK:
        if (frame->payload_len != 0) {
            return cv_agent_protocol_format_error(conn,
                                                  CV_AGENT_ERR_MALFORMED);
        }
        if (cv_agent_format_ok(&conn->reply_data) != 0) {
            return -1;
        }
        conn->lock_requested = 1;
        conn->lock_stable = 0;
        return 0;
    case CV_AGENT_OPCODE_GET_REQUEST: {
        cv_agent_request req;
        unsigned long long now = 0;
        int ar;

        {
            int parse_rc = cv_agent_parse_get_request(frame, &req);

            if (parse_rc != 0) {
                return cv_agent_protocol_format_error(
                    conn, parse_rc == -2 ? CV_AGENT_ERR_INTERNAL
                                         : CV_AGENT_ERR_MALFORMED);
            }
        }
        if (server->now_ms == NULL ||
            server->now_ms(server->time_ctx, &now) != 0) {
            cv_agent_request_clear(&req);
            return -1;
        }
        if (server->anchor_alive != NULL) {
            cv_grant_state_prune(server->state, now, server->anchor_alive,
                                 server->anchor_ctx);
        }
        if (server->state->global_count == 0 &&
            (server->shell_grant_authorized == NULL ||
             !server->shell_grant_authorized(server->policy_ctx,
                                             conn->owner,
                                             server->state))) {
            cv_agent_request_clear(&req);
            return -1;
        }
        if (req.has_vault_path &&
            strcmp(req.vault_path, server->bound_vault_path) != 0) {
            cv_agent_request_clear(&req);
            return cv_agent_protocol_format_error(conn,
                                                  CV_AGENT_ERR_UNAUTHORIZED);
        }
        ar = cv_agent_handle_request(&req, server->bound_vault_path,
                                     server->key, server->salt,
                                     &conn->reply_data, &server->fatal);
        cv_agent_request_clear(&req);
        if (ar == -2) {
            return -2;
        }
        if (ar != 0) {
            return cv_agent_protocol_format_error(conn,
                                                  CV_AGENT_ERR_INTERNAL);
        }
        return 0;
    }
    case CV_AGENT_OPCODE_GRANT_REQUEST: {
        cv_agent_grant_request grant;

        if (cv_agent_decode_grant_request(frame, &grant) != 0) {
            return cv_agent_protocol_format_error(conn,
                                                  CV_AGENT_ERR_MALFORMED);
        }
        if (memcmp(grant.vault_salt, server->salt,
                   CV_AGENT_VAULT_SALT_LEN) != 0) {
            cv_agent_protocol_reset_reply(conn);
            if (cv_agent_format_wrong_passphrase(&conn->reply_data) != 0) {
                return -1;
            }
            return 0;
        }
        /* A new grant request replaces any pending challenge state. */
        cv_agent_protocol_consume_challenge(conn);
        conn->grant_pending = 1;
        conn->grant_is_shell = grant.grant_type == CV_AGENT_GRANT_SHELL;
        conn->grant_timeout = grant.timeout_seconds;
        memcpy(conn->grant_client_nonce, grant.client_nonce,
               CV_AGENT_CLIENT_NONCE_LEN);
        memcpy(conn->grant_vault_salt, grant.vault_salt,
               CV_AGENT_VAULT_SALT_LEN);
        if (grant.has_anchor) {
            conn->grant_has_anchor = 1;
            conn->grant_anchor = grant.anchor;
        } else {
            conn->grant_has_anchor = 0;
            memset(&conn->grant_anchor, 0, sizeof(conn->grant_anchor));
        }
        return protocol_start_challenge(conn, server);
    }
    default:
        return cv_agent_protocol_format_error(conn, CV_AGENT_ERR_MALFORMED);
    }
}

int cv_agent_protocol_handle_frame(cv_agent_protocol *conn,
                                   cv_agent_server *server,
                                   const cv_agent_frame *frame)
{
    if (conn == NULL || server == NULL || frame == NULL) {
        return -1;
    }
    if (conn->phase == CV_AGENT_PHASE_PROOF) {
        return protocol_handle_proof_frame(conn, server, frame);
    }
    if (conn->phase == CV_AGENT_PHASE_REQUEST) {
        return protocol_handle_request_frame(conn, server, frame);
    }
    return -1;
}

static int grant_reply_error(int allow_all, const cv_agent_parsed_reply *parsed,
                             char *err, size_t err_size)
{
    const char *hint =
        "agent could not register shell grant; use --allow-all "
        "for a global grant";

    if (parsed->code == CV_AGENT_RESULT_ERR_FAILED ||
        parsed->code == CV_AGENT_RESULT_ERR_PATH ||
        parsed->code == CV_AGENT_RESULT_ERR_INVALID) {
        if (parsed->err_code == CV_AGENT_ERR_UNAUTHORIZED && !allow_all) {
            snprintf(err, err_size, "%s", hint);
        } else if (allow_all) {
            snprintf(err, err_size, "agent rejected grant");
        } else {
            snprintf(err, err_size, "%s", hint);
        }
    } else {
        snprintf(err, err_size, "agent returned invalid grant reply");
    }
    return -1;
}

int cv_agent_client_grant_request(const cv_agent_client_transport *transport,
                                  int allow_all, unsigned timeout_seconds,
                                  const unsigned char *key,
                                  const unsigned char salt
                                      [CV_AGENT_VAULT_SALT_LEN],
                                  const cv_process_identity *anchor,
                                  char *err, size_t err_size)
{
    cv_secret_arena arena;
    cv_agent_buffer request;
    cv_agent_buffer proof;
    cv_agent_buffer reply;
    cv_agent_parsed_reply parsed;
    void *client_nonce = NULL;
    void *challenge_tag = NULL;
    void *version_tag = NULL;
    void *expected_tag = NULL;
    void *proto_client = NULL;
    void *proto_agent = NULL;
    int opened = 0;
    int rc = -1;

    if (transport == NULL || transport->open == NULL ||
        transport->exchange == NULL || transport->close == NULL) {
        return -1;
    }
    cv_secret_arena_init(&arena);
    memset(&parsed, 0, sizeof(parsed));
    cv_agent_buffer_init_arena(&request, CV_AGENT_REQUEST_MAX, &arena);
    cv_agent_buffer_init_arena(&proof, CV_AGENT_REQUEST_MAX, &arena);
    cv_agent_buffer_init_arena(&reply, CV_AGENT_REPLY_MAX, &arena);
    if (salt == NULL || key == NULL ||
        (!allow_all && (anchor == NULL || anchor->pid == 0 ||
                        anchor->start == 0))) {
        snprintf(err, err_size, "invalid agent grant request");
        goto done;
    }
    if (cv_secret_arena_alloc(&arena, CV_AGENT_CLIENT_NONCE_LEN,
                              &client_nonce, err, err_size) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROOF_TAG_LEN,
                              &challenge_tag, err, err_size) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROOF_TAG_LEN,
                              &version_tag, err, err_size) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROOF_TAG_LEN, &expected_tag,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROTO_KEY_LEN, &proto_client,
                              err, err_size) != 0 ||
        cv_secret_arena_alloc(&arena, CV_AGENT_PROTO_KEY_LEN, &proto_agent,
                              err, err_size) != 0) {
        goto done;
    }
    if (cv_agent_derive_proto_keys(&arena, key,
                                   (unsigned char *)proto_client,
                                   (unsigned char *)proto_agent, err,
                                   err_size) != 0) {
        goto done;
    }
    if (cv_random_bytes((unsigned char *)client_nonce,
                        CV_AGENT_CLIENT_NONCE_LEN) != 0) {
        snprintf(err, err_size, "cannot generate client nonce");
        goto done;
    }
    if (cv_agent_format_grant_request(
            &request, allow_all, timeout_seconds,
            (const unsigned char *)client_nonce, salt, anchor) != 0) {
        snprintf(err, err_size, "agent grant request is too long");
        goto done;
    }
    opened = 1;
    {
        int open_rc = transport->open(transport->ctx, err, err_size);
        if (open_rc == 1) {
            rc = 2;
            goto done;
        }
        if (open_rc != 0) {
            goto done;
        }
    }
    if (transport->exchange(transport->ctx, &request, &reply, &arena,
                            "agent did not answer grant", err,
                            err_size) != 0) {
        goto done;
    }
    {
        cv_agent_frame frame;

        if (cv_agent_parse_reply((const unsigned char *)reply.data, reply.len,
                                 &parsed) != 0 ||
            cv_agent_frame_parse((const unsigned char *)reply.data,
                                 reply.len, &frame, NULL) != 0) {
            snprintf(err, err_size, "agent returned invalid grant reply");
            goto done;
        }
        if (parsed.code == CV_AGENT_RESULT_WRONG_PASSPHRASE) {
            rc = 1;
            goto done;
        }
        if (parsed.code != CV_AGENT_RESULT_CHALLENGE) {
            rc = grant_reply_error(allow_all, &parsed, err, err_size);
            goto done;
        }
        {
            cv_agent_challenge challenge;

            if (cv_agent_decode_challenge(&frame, &challenge) != 0 ||
                cv_agent_compute_server_tag(
                    &arena, (const unsigned char *)proto_agent,
                    (const unsigned char *)client_nonce,
                    challenge.server_nonce, allow_all, timeout_seconds, salt,
                    anchor, CV_BUILD_VERSION, strlen(CV_BUILD_VERSION),
                    (unsigned char *)expected_tag, err, err_size) != 0) {
                snprintf(err, err_size, "agent returned invalid grant reply");
                goto done;
            }
            if (!cv_constant_time_equal(
                    challenge.server_tag, (const unsigned char *)expected_tag,
                    CV_AGENT_PROOF_TAG_LEN)) {
                snprintf(err, err_size, "agent failed authentication");
                goto done;
            }
            if (cv_agent_compute_client_proof(
                    &arena, (const unsigned char *)proto_client,
                    (const unsigned char *)client_nonce,
                    challenge.server_nonce, allow_all, timeout_seconds, salt,
                    anchor, CV_BUILD_VERSION, strlen(CV_BUILD_VERSION),
                    (unsigned char *)challenge_tag,
                    (unsigned char *)version_tag, err, err_size) != 0) {
                snprintf(err, err_size, "cannot compute grant proof");
                goto done;
            }
            if (cv_agent_format_proof(
                    &proof, (const unsigned char *)challenge_tag,
                    (const unsigned char *)version_tag) != 0) {
                snprintf(err, err_size, "cannot format grant proof");
                goto done;
            }
        }
    }
    cv_agent_parsed_reply_clear(&parsed);
    if (transport->exchange(transport->ctx, &proof, &reply, &arena,
                            "agent did not answer grant proof", err,
                            err_size) != 0) {
        goto done;
    }
    if (cv_agent_parse_reply((const unsigned char *)reply.data, reply.len,
                             &parsed) != 0) {
        snprintf(err, err_size, "agent returned invalid grant reply");
        goto done;
    }
    switch (parsed.code) {
    case CV_AGENT_RESULT_OK:
        rc = 0;
        break;
    case CV_AGENT_RESULT_WRONG_PASSPHRASE:
    case CV_AGENT_RESULT_INCOMPATIBLE_VERSION:
        rc = 1;
        break;
    default:
        rc = grant_reply_error(allow_all, &parsed, err, err_size);
        break;
    }

done:
    if (opened) {
        transport->close(transport->ctx);
    }
    cv_agent_parsed_reply_clear(&parsed);
    cv_agent_buffer_clear(&reply);
    cv_agent_buffer_clear(&proof);
    cv_agent_buffer_clear(&request);
    cv_secret_arena_release(&arena);
    return rc;
}
