#ifndef CV_AGENT_H
#define CV_AGENT_H

#include <stddef.h>

#include "agent_core.h"

/* Build the agent socket path from XDG_RUNTIME_DIR or HOME. */
int cv_agent_socket_path(char *out, size_t out_size, char *err,
                         size_t err_size);

/* Execute one grant-authorized credential get request through a running
 * agent. There is no one-shot path. Any unavailable, refused, or unrecognized
 * agent path yields CV_AGENT_CLIENT_FALLBACK without exposing a secret. */
int cv_agent_execute_request(const cv_agent_request *request,
                             cv_agent_client_result *result);

/* Stop the agent. Return 1 if one was stopped, 0 if none was running,
 * and -1 on error with err set. */
int cv_agent_lock(char *err, size_t err_size);

/* Capture the plain-unlock shell anchor (immediate parent or Windows MSYS
 * persistent shell) before prompting for a passphrase or deriving keys. */
int cv_agent_capture_anchor(cv_process_identity *anchor, char *err,
                            size_t err_size);

/* Add or refresh a grant on the shared agent using the verified derived K_enc
 * and bound salt identity, replacing the agent only when it holds a different
 * valid key or compiled version. anchor is the previously captured shell
 * anchor for plain unlock and NULL for allow_all. The key and salt reach a
 * newly started agent only through the internal startup path. */
int cv_agent_start(const char *vault_path, const unsigned char *key,
                   const unsigned char salt[CV_VAULT_SALT_LEN],
                   const cv_process_identity *anchor,
                   unsigned timeout_seconds, int allow_all, char *err,
                   size_t err_size);

#ifdef _WIN32
int cv_agent_daemon_main(int argc, char **argv);
#endif

#ifdef CV_TEST_HOOKS
void cv_test_agent_set_start_mode(int mode);
void cv_test_agent_set_lock_mode(int mode);
void cv_test_agent_set_capture_mode(int mode);
void cv_test_agent_set_start_fail_observer(void (*fn)(void));
#endif

#endif
