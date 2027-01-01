#ifndef CV_AGENT_CORE_H
#define CV_AGENT_CORE_H

#include <stddef.h>
#include <stdint.h>

#include "credential.h"

#define CV_AGENT_VAULT_PATH_MAX 4096
#define CV_AGENT_PROTO_IDENTIFIER "VALLPROT"
#define CV_AGENT_PROTO_IDENTIFIER_LEN 8u
#define CV_AGENT_PROTO_VERSION 4u
/* Stable lock prefix outside the versioned protocol. Every agent must accept
 * this prefix before protocol identifier/version/frame validation. Future
 * clients may append extension bytes after the prefix; agents act on the
 * prefix and ignore the extensions. */
#define CV_AGENT_LOCK_MAGIC "VALOCK01"
#define CV_AGENT_LOCK_MAGIC_LEN 8u
#define CV_AGENT_FRAME_HEADER_SIZE 16u
#define CV_AGENT_FRAME_MIN 12u
#define CV_AGENT_FRAME_MAX 16384u
#define CV_AGENT_WIRE_MAX (CV_AGENT_FRAME_MAX + 4u)
#define CV_AGENT_REQUEST_MAX CV_AGENT_WIRE_MAX
#define CV_AGENT_REPLY_MAX CV_AGENT_WIRE_MAX
#define CV_AGENT_WAIT_MS 2000
#define CV_AGENT_MAX_CONNS 32
#define CV_AGENT_IO_TIMEOUT_MS 1000
#define CV_AGENT_TIMEOUT_MAX 31536000UL
#define CV_AGENT_ANCESTOR_MAX 64
#define CV_AGENT_CHALLENGE_LEN 12
#define CV_AGENT_CLIENT_NONCE_LEN 12
#define CV_AGENT_SERVER_NONCE_LEN 12
#define CV_AGENT_PROOF_TAG_LEN 32
#define CV_AGENT_PROTO_KEY_LEN 32
#define CV_AGENT_VAULT_SALT_LEN 16

/* A process identity is a PID paired with its platform start/creation time. */
typedef struct {
    unsigned long long pid;
    unsigned long long start;
} cv_process_identity;

int cv_process_identity_equal(const cv_process_identity *a,
                              const cv_process_identity *b);
int cv_process_start_not_after(unsigned long long parent_start,
                               unsigned long long child_start);
/* Verify that a captured shell anchor is still the live parent of the
 * connecting client process and that parent/child start times are monotonic.
 * Returns 1 on success and 0 on missing, mismatch, reparenting, or reuse. */
int cv_verify_parent_anchor(const cv_process_identity *captured,
                            const cv_process_identity *client,
                            const cv_process_identity *current_parent);

typedef struct {
    cv_process_identity anchor;
    unsigned long long deadline_ms;
} cv_shell_grant;

typedef struct {
    cv_shell_grant *shell;
    size_t shell_count;
    size_t shell_cap;
    unsigned long long *global;
    size_t global_count;
    size_t global_cap;
} cv_grant_state;

typedef int (*cv_anchor_alive_fn)(const cv_process_identity *anchor,
                                  void *ctx);
typedef int (*cv_shell_grant_match_fn)(const cv_shell_grant *grant, void *ctx);

void cv_grant_state_init(cv_grant_state *state);
void cv_grant_state_free(cv_grant_state *state);
int cv_grant_state_add_shell(cv_grant_state *state,
                             const cv_process_identity *anchor,
                             unsigned long long deadline_ms);
int cv_grant_state_add_global(cv_grant_state *state,
                              unsigned long long deadline_ms);
void cv_grant_state_prune(cv_grant_state *state, unsigned long long now_ms,
                          cv_anchor_alive_fn alive, void *ctx);
int cv_grant_state_has_grants(const cv_grant_state *state);
unsigned long long cv_grant_state_next_deadline(const cv_grant_state *state);
int cv_grant_state_authorizes_shell(const cv_grant_state *state,
                                    cv_shell_grant_match_fn match, void *ctx);

int cv_constant_time_equal(const unsigned char *a, const unsigned char *b,
                           size_t len);

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t limit;
    cv_secret_arena *arena;
} cv_agent_buffer;

void cv_agent_buffer_init_arena(cv_agent_buffer *buf, size_t limit,
                                cv_secret_arena *arena);
int cv_agent_buffer_append(cv_agent_buffer *buf, const char *data, size_t len);
int cv_agent_buffer_append_str(cv_agent_buffer *buf, const char *text);
void cv_agent_buffer_clear(cv_agent_buffer *buf);

typedef enum {
    CV_AGENT_OPCODE_GET_REQUEST = 0x01,
    CV_AGENT_OPCODE_GRANT_REQUEST = 0x02,
    CV_AGENT_OPCODE_PROOF = 0x03,
    CV_AGENT_OPCODE_LOCK = 0x04,
    CV_AGENT_OPCODE_OK = 0x80,
    CV_AGENT_OPCODE_CREDENTIAL = 0x81,
    CV_AGENT_OPCODE_NONE = 0x82,
    CV_AGENT_OPCODE_CHALLENGE = 0x83,
    CV_AGENT_OPCODE_WRONG_PASSPHRASE = 0xE1,
    CV_AGENT_OPCODE_INCOMPATIBLE_VERSION = 0xE2,
    CV_AGENT_OPCODE_ERR = 0xE3
} cv_agent_opcode;

typedef enum {
    CV_AGENT_ERR_MALFORMED = 1,
    CV_AGENT_ERR_VERSION = 2,
    CV_AGENT_ERR_UNAUTHORIZED = 3,
    CV_AGENT_ERR_INTERNAL = 4
} cv_agent_err_code;

typedef enum {
    CV_AGENT_GRANT_SHELL = 1,
    CV_AGENT_GRANT_GLOBAL = 2
} cv_agent_grant_type;

enum cv_agent_conn_state {
    CV_AGENT_CONN_READ = 0,
    CV_AGENT_CONN_WRITE = 1
};

typedef struct {
    uint16_t proto_version;
    uint8_t opcode;
    uint8_t flags;
    const unsigned char *payload;
    size_t payload_len;
} cv_agent_frame;

typedef struct {
    const unsigned char *data;
    size_t len;
    size_t pos;
} cv_agent_field_reader;

/* Parse one complete canonical wire frame. Returns 0 on success, -1 on a
 * malformed frame, and -2 on an unsupported protocol version; err_code is set
 * to 1 (malformed) or 2 (version) on failure. */
int cv_agent_frame_parse(const unsigned char *data, size_t len,
                         cv_agent_frame *out, uint16_t *err_code);
int cv_agent_frame_opcode_known(uint8_t opcode);

void cv_agent_field_reader_init(cv_agent_field_reader *reader,
                                const unsigned char *payload,
                                size_t payload_len);
/* Return 1 for a field, 0 at the end, and -1 when the field framing is
 * malformed. */
int cv_agent_field_reader_next(cv_agent_field_reader *reader,
                               const unsigned char **field, size_t *field_len);

int cv_agent_frame_begin(cv_agent_buffer *out, uint8_t opcode);
int cv_agent_frame_append_field(cv_agent_buffer *out, const void *data,
                                size_t len);
int cv_agent_frame_append_u8(cv_agent_buffer *out, uint8_t value);
int cv_agent_frame_append_u16(cv_agent_buffer *out, uint16_t value);
int cv_agent_frame_append_u32(cv_agent_buffer *out, uint32_t value);
int cv_agent_frame_finish(cv_agent_buffer *out);

typedef enum {
    CV_AGENT_OP_GET = CV_AGENT_OPCODE_GET_REQUEST
} cv_agent_op;

typedef struct {
    cv_agent_op op;
    int has_vault_path;
    char vault_path[CV_AGENT_VAULT_PATH_MAX];
    cv_entry *entry;
    cv_secret_arena arena;
} cv_agent_request;

typedef struct {
    int grant_type;
    unsigned long timeout_seconds;
    const unsigned char *client_nonce;
    const unsigned char *vault_salt;
    int has_anchor;
    cv_process_identity anchor;
} cv_agent_grant_request;

typedef struct {
    const unsigned char *challenge_tag;
    const unsigned char *version_tag;
} cv_agent_proof;

typedef struct {
    const unsigned char *server_nonce;
    const unsigned char *server_tag;
} cv_agent_challenge;

typedef enum {
    CV_AGENT_PHASE_REQUEST = 0,
    CV_AGENT_PHASE_PROOF = 1,
    CV_AGENT_PHASE_FINAL = 2
} cv_agent_phase;

typedef struct {
    cv_agent_buffer reply_data;
    cv_agent_buffer request_buf;
    cv_secret_arena *arena;
    cv_agent_phase phase;
    unsigned char *challenge;
    int grant_pending;
    int grant_is_shell;
    unsigned long grant_timeout;
    unsigned char grant_client_nonce[CV_AGENT_CLIENT_NONCE_LEN];
    unsigned char grant_vault_salt[CV_AGENT_VAULT_SALT_LEN];
    int grant_has_anchor;
    cv_process_identity grant_anchor;
    int lock_requested;
    int lock_stable;
    int keep_after_reply;
    size_t reply_sent;
    void *owner;
} cv_agent_protocol;

typedef struct {
    const char *bound_vault_path;
    const unsigned char *key;
    const unsigned char *salt;
    const unsigned char *proto_client;
    const unsigned char *proto_agent;
    cv_grant_state *state;
    cv_secret_arena *arena;
    int fatal;
    cv_anchor_alive_fn anchor_alive;
    void *anchor_ctx;
    int (*now_ms)(void *ctx, unsigned long long *now_out);
    void *time_ctx;
    int (*resolve_shell_anchor)(void *ctx, void *owner,
                                const cv_process_identity *captured,
                                cv_process_identity *anchor_out);
    int (*shell_grant_authorized)(void *ctx, void *owner,
                                  const cv_grant_state *state);
    int (*random_bytes)(void *ctx, unsigned char *buf, size_t len);
    void *random_ctx;
    void *policy_ctx;
} cv_agent_server;

void cv_agent_protocol_init(cv_agent_protocol *conn, cv_secret_arena *arena,
                            void *owner);
void cv_agent_protocol_clear(cv_agent_protocol *conn);
void cv_agent_protocol_reset_reply(cv_agent_protocol *conn);
void cv_agent_protocol_reset_request(cv_agent_protocol *conn);
void cv_agent_protocol_consume_challenge(cv_agent_protocol *conn);
int cv_agent_protocol_format_error(cv_agent_protocol *conn, uint16_t code);
int cv_agent_protocol_error_reply(cv_agent_protocol *conn, uint16_t code);
int cv_agent_protocol_take_frame(const cv_agent_protocol *conn,
                                 cv_agent_frame *frame, uint16_t *err_code);
int cv_agent_protocol_handle_frame(cv_agent_protocol *conn,
                                   cv_agent_server *server,
                                   const cv_agent_frame *frame);

int cv_agent_validate_vault_key(const char *vault_path,
                                const unsigned char *key,
                                const unsigned char *salt, char *err,
                                size_t err_size);
int cv_agent_vault_valid(const char *vault_path, const unsigned char *key,
                         const unsigned char *salt);
int cv_agent_handle_request(const cv_agent_request *req,
                            const char *bound_vault_path,
                            const unsigned char *key,
                            const unsigned char *salt,
                            cv_agent_buffer *reply, int *fatal);

typedef struct {
    void *ctx;
    /* Open transport. Return 0 connected, 1 when no agent exists, -1 error. */
    int (*open)(void *ctx, char *err, size_t err_size);
    /* Write one request frame and read one reply frame with bounded I/O. */
    int (*exchange)(void *ctx, const cv_agent_buffer *request,
                    cv_agent_buffer *reply, cv_secret_arena *arena,
                    const char *failure, char *err, size_t err_size);
    void (*close)(void *ctx);
} cv_agent_client_transport;

/* Register or refresh a grant over an already-verified transport. Return 0
 * accepted, 1 replace the running agent, 2 when no agent exists, and -1 on
 * connection, protocol, or authentication failure. */
int cv_agent_client_grant_request(const cv_agent_client_transport *transport,
                                  int allow_all, unsigned timeout_seconds,
                                  const unsigned char *key,
                                  const unsigned char salt
                                      [CV_AGENT_VAULT_SALT_LEN],
                                  const cv_process_identity *anchor,
                                  char *err, size_t err_size);

typedef enum {
    CV_AGENT_RESULT_OK = 0,
    CV_AGENT_RESULT_NONE = 1,
    CV_AGENT_RESULT_CRED = 2,
    CV_AGENT_RESULT_ERR_PATH = 3,
    CV_AGENT_RESULT_ERR_AMBIGUOUS = 4,
    CV_AGENT_RESULT_ERR_FAILED = 5,
    CV_AGENT_RESULT_ERR_INVALID = 6,
    CV_AGENT_RESULT_CHALLENGE = 7,
    CV_AGENT_RESULT_WRONG_PASSPHRASE = 8,
    CV_AGENT_RESULT_INCOMPATIBLE_VERSION = 9
} cv_agent_result_code;

typedef struct {
    cv_agent_result_code code;
    uint16_t err_code;
    cv_entry *credential;
    cv_secret_arena arena;
} cv_agent_parsed_reply;

typedef enum {
    CV_AGENT_CLIENT_FALLBACK = 0,
    CV_AGENT_CLIENT_OK = 1,
    CV_AGENT_CLIENT_NONE = 2,
    CV_AGENT_CLIENT_CRED = 3,
    CV_AGENT_CLIENT_AMBIGUOUS = 4,
    CV_AGENT_CLIENT_ERROR = 5,
    CV_AGENT_CLIENT_WRONG_PASSPHRASE = 6,
    CV_AGENT_CLIENT_INCOMPATIBLE_VERSION = 7
} cv_agent_client_status;

typedef struct {
    cv_agent_client_status status;
    cv_entry *credential;
    char fallback_reason[128];
    cv_secret_arena arena;
} cv_agent_client_result;

void cv_agent_client_init(cv_agent_client_result *result);
void cv_agent_client_clear(cv_agent_client_result *result);

void cv_agent_request_clear(cv_agent_request *request);
int cv_agent_request_copy(cv_agent_request *request, cv_agent_op op,
                          const char *vault_path, const cv_entry *entry);
int cv_agent_format_request(cv_agent_buffer *out,
                            const cv_agent_request *request);
int cv_agent_parse_get_request(const cv_agent_frame *frame,
                               cv_agent_request *out);

int cv_agent_format_lock(cv_agent_buffer *out);
int cv_agent_format_stable_lock(cv_agent_buffer *out);
/* Return 1 when the buffer starts with the complete stable lock prefix, 0 when
 * it is a prefix that still needs more bytes, and -1 when it is not a stable
 * lock request. */
int cv_agent_protocol_starts_stable_lock(const cv_agent_buffer *buf);
int cv_agent_protocol_handle_stable_lock(cv_agent_protocol *conn);
int cv_agent_format_ok(cv_agent_buffer *out);
int cv_agent_format_none(cv_agent_buffer *out);
int cv_agent_format_wrong_passphrase(cv_agent_buffer *out);
int cv_agent_format_incompatible_version(cv_agent_buffer *out);
int cv_agent_format_err(cv_agent_buffer *out, uint16_t code);
int cv_agent_format_credential_reply(cv_agent_buffer *out,
                                     const cv_entry *credential);
int cv_agent_format_grant_request(cv_agent_buffer *out, int allow_all,
                                  unsigned timeout_seconds,
                                  const unsigned char client_nonce
                                      [CV_AGENT_CLIENT_NONCE_LEN],
                                  const unsigned char vault_salt
                                      [CV_AGENT_VAULT_SALT_LEN],
                                  const cv_process_identity *anchor);
int cv_agent_decode_grant_request(const cv_agent_frame *frame,
                                  cv_agent_grant_request *out);
int cv_agent_format_challenge(
    cv_agent_buffer *out,
    const unsigned char server_nonce[CV_AGENT_SERVER_NONCE_LEN],
    const unsigned char server_tag[CV_AGENT_PROOF_TAG_LEN]);
int cv_agent_decode_challenge(const cv_agent_frame *frame,
                              cv_agent_challenge *out);
int cv_agent_format_proof(
    cv_agent_buffer *out,
    const unsigned char challenge_tag[CV_AGENT_PROOF_TAG_LEN],
    const unsigned char version_tag[CV_AGENT_PROOF_TAG_LEN]);
int cv_agent_decode_proof(const cv_agent_frame *frame, cv_agent_proof *out);

int cv_agent_derive_proto_keys(cv_secret_arena *arena,
                               const unsigned char key[CV_VAULT_KEY_LEN],
                               unsigned char *k_proto_client,
                               unsigned char *k_proto_agent, char *err,
                               size_t err_size);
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
    size_t err_size);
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
    size_t err_size);

int cv_agent_parse_reply(const unsigned char *data, size_t len,
                         cv_agent_parsed_reply *parsed);
void cv_agent_parsed_reply_clear(cv_agent_parsed_reply *parsed);

#endif
