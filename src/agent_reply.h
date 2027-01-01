#ifndef CV_AGENT_REPLY_H
#define CV_AGENT_REPLY_H

#include <stddef.h>
#include <string.h>

enum cv_agent_reply_kind {
    CV_AGENT_REPLY_NONE = 0,
    CV_AGENT_REPLY_OK = 1,
    CV_AGENT_REPLY_ERR = 2,
    CV_AGENT_REPLY_WRONG_PASSPHRASE = 3,
    CV_AGENT_REPLY_INCOMPATIBLE_VERSION = 4,
    CV_AGENT_REPLY_DATA = 5
};

/* Return 1 with the next reply chunk, 0 when the reply is complete, and -1
 * when no reply is pending. For CV_AGENT_REPLY_DATA, data_buf/data_len is
 * the complete canonical reply line. */
static inline int cv_agent_reply_next(enum cv_agent_reply_kind kind,
                                      const char *data_buf, size_t data_len,
                                      size_t sent, const char **data,
                                      size_t *len)
{
    static const char ok_msg[] = "OK\n";
    static const char err_msg[] = "ERR\n";
    static const char wrong_msg[] = "WRONG_PASSPHRASE\n";
    static const char version_msg[] = "INCOMPATIBLE_VERSION\n";

    if (data == NULL || len == NULL) {
        return -1;
    }
    if (kind == CV_AGENT_REPLY_DATA) {
        if (data_buf == NULL && data_len > 0) {
            return -1;
        }
        if (sent >= data_len) {
            return 0;
        }
        *data = data_buf + sent;
        *len = data_len - sent;
        return 1;
    }
    if (kind == CV_AGENT_REPLY_OK) {
        if (sent >= sizeof(ok_msg) - 1) {
            return 0;
        }
        *data = ok_msg + sent;
        *len = sizeof(ok_msg) - 1 - sent;
        return 1;
    }
    if (kind == CV_AGENT_REPLY_ERR) {
        if (sent >= sizeof(err_msg) - 1) {
            return 0;
        }
        *data = err_msg + sent;
        *len = sizeof(err_msg) - 1 - sent;
        return 1;
    }
    if (kind == CV_AGENT_REPLY_WRONG_PASSPHRASE) {
        if (sent >= sizeof(wrong_msg) - 1) {
            return 0;
        }
        *data = wrong_msg + sent;
        *len = sizeof(wrong_msg) - 1 - sent;
        return 1;
    }
    if (kind == CV_AGENT_REPLY_INCOMPATIBLE_VERSION) {
        if (sent >= sizeof(version_msg) - 1) {
            return 0;
        }
        *data = version_msg + sent;
        *len = sizeof(version_msg) - 1 - sent;
        return 1;
    }
    return -1;
}

#endif
