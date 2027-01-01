#include "envfile.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CV_DOTENV_MAX_VARS 1024u

static void set_err(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;

    if (err == NULL || err_size == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static int is_ws(unsigned char c)
{
    return c == ' ' || c == '\t';
}

static int is_key_start(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static int is_key_char(unsigned char c)
{
    return is_key_start(c) || (c >= '0' && c <= '9');
}

int cv_dotenv_parse(cv_secret_arena *arena, const unsigned char *text,
                    size_t len, cv_env_var **vars_out, size_t *count_out,
                    char *err, size_t err_size)
{
    size_t max_vars = 1;
    size_t pos = 0;
    size_t count = 0;
    size_t str_pos = 0;
    size_t strings_cap;
    cv_env_var *vars = NULL;
    char *strings = NULL;

    if (vars_out != NULL) *vars_out = NULL;
    if (count_out != NULL) *count_out = 0;
    if (arena == NULL || vars_out == NULL || count_out == NULL ||
        (text == NULL && len > 0)) {
        set_err(err, err_size, "invalid dotenv input");
        return -1;
    }
    if (memchr(text, '\0', len) != NULL) {
        set_err(err, err_size, "dotenv file contains a NUL byte");
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        if (text[i] == '\n') {
            max_vars++;
        }
    }
    if (max_vars > CV_DOTENV_MAX_VARS) {
        set_err(err, err_size, "dotenv file has too many lines");
        return -1;
    }
    if (len > SIZE_MAX - max_vars * 2u - 1u) {
        set_err(err, err_size, "dotenv file is too large");
        return -1;
    }
    strings_cap = len + max_vars * 2u + 1u;
    if (cv_secret_arena_alloc(arena, sizeof(*vars) * max_vars,
                              (void **)&vars, err, err_size) != 0 ||
        cv_secret_arena_alloc(arena, strings_cap, (void **)&strings, err,
                              err_size) != 0) {
        return -1;
    }
    while (pos < len) {
        size_t line_start = pos;
        size_t line_end;
        size_t p;
        size_t key_start;
        size_t key_len;
        const unsigned char *line;
        size_t line_len;
        size_t value_start;
        size_t value_len;
        int quoted = 0;
        unsigned char quote_char = 0;

        while (pos < len && text[pos] != '\n') pos++;
        line_end = pos;
        if (pos < len && text[pos] == '\n') pos++;
        if (line_end > line_start && text[line_end - 1] == '\r') {
            line_end--;
        }
        line = text + line_start;
        line_len = line_end - line_start;
        p = 0;
        while (p < line_len && is_ws(line[p])) p++;
        if (p == line_len || line[p] == '#') {
            continue;
        }
        if (p + 6 <= line_len && memcmp(line + p, "export", 6) == 0 &&
            p + 6 < line_len && is_ws(line[p + 6])) {
            p += 6;
            while (p < line_len && is_ws(line[p])) p++;
        }
        key_start = p;
        if (p >= line_len || !is_key_start(line[p])) {
            set_err(err, err_size, "invalid dotenv key");
            return -1;
        }
        p++;
        while (p < line_len && is_key_char(line[p])) p++;
        key_len = p - key_start;
        while (p < line_len && is_ws(line[p])) p++;
        if (p >= line_len || line[p] != '=') {
            set_err(err, err_size, "invalid dotenv assignment");
            return -1;
        }
        p++;
        value_start = p;
        while (p < line_len && is_ws(line[p])) p++;
        if (p < line_len && (line[p] == '\'' || line[p] == '"')) {
            quoted = 1;
            quote_char = line[p++];
            value_start = p;
            if (quote_char == '\'') {
                while (p < line_len && line[p] != '\'') p++;
                if (p >= line_len) {
                    set_err(err, err_size, "unterminated dotenv quote");
                    return -1;
                }
                value_len = p - value_start;
                p++;
            } else {
                size_t out_len = 0;
                int closed = 0;
                while (p < line_len) {
                    if (line[p] == '"') {
                        closed = 1;
                        p++;
                        break;
                    }
                    if (line[p] == '\\') {
                        if (p + 1 >= line_len) break;
                        p++;
                        if (line[p] != 'n' && line[p] != 'r' &&
                            line[p] != 't' && line[p] != '"' &&
                            line[p] != '\\') {
                            set_err(err, err_size,
                                    "invalid dotenv escape");
                            return -1;
                        }
                    }
                    out_len++;
                    p++;
                }
                if (!closed) {
                    set_err(err, err_size, "unterminated dotenv quote");
                    return -1;
                }
                value_len = out_len;
            }
            while (p < line_len && is_ws(line[p])) p++;
            if (p < line_len && line[p] == '#') {
                p = line_len;
            }
            if (p != line_len) {
                set_err(err, err_size, "trailing data after dotenv value");
                return -1;
            }
        } else {
            size_t raw_start = value_start;
            size_t raw_end = line_len;
            size_t comment = line_len;
            for (size_t i = raw_start; i < line_len; i++) {
                if (line[i] == '#' && i > raw_start &&
                    is_ws(line[i - 1])) {
                    comment = i;
                    break;
                }
            }
            raw_end = comment;
            while (raw_start < raw_end && is_ws(line[raw_start])) raw_start++;
            while (raw_end > raw_start && is_ws(line[raw_end - 1])) raw_end--;
            value_start = raw_start;
            value_len = raw_end - raw_start;
        }
        {
            char *name_dst;
            char *value_dst;
            if (str_pos > strings_cap ||
                key_len + 1 > strings_cap - str_pos) {
                goto too_large;
            }
            name_dst = strings + str_pos;
            memcpy(name_dst, line + key_start, key_len);
            name_dst[key_len] = '\0';
            str_pos += key_len + 1;
            for (size_t j = 0; j < count; j++) {
                if (strcmp(vars[j].name, name_dst) == 0) {
                    set_err(err, err_size, "duplicate dotenv key");
                    return -1;
                }
            }
            value_dst = strings + str_pos;
            if (str_pos + value_len + 1 > strings_cap) goto too_large;
            if (quoted && quote_char == '"') {
                size_t src = value_start;
                size_t dst_pos = 0;
                while (dst_pos < value_len) {
                    if (line[src] == '\\') {
                        src++;
                        switch (line[src]) {
                        case 'n': value_dst[dst_pos++] = '\n'; break;
                        case 'r': value_dst[dst_pos++] = '\r'; break;
                        case 't': value_dst[dst_pos++] = '\t'; break;
                        case '"': value_dst[dst_pos++] = '"'; break;
                        case '\\': value_dst[dst_pos++] = '\\'; break;
                        default: break;
                        }
                        src++;
                    } else {
                        value_dst[dst_pos++] = (char)line[src++];
                    }
                }
            } else {
                memcpy(value_dst, line + value_start, value_len);
            }
            value_dst[value_len] = '\0';
            str_pos += value_len + 1;
            vars[count].name = name_dst;
            vars[count].value = value_dst;
            count++;
        }
    }
    *vars_out = vars;
    *count_out = count;
    return 0;

too_large:
    set_err(err, err_size, "dotenv file is too large");
    return -1;
}
