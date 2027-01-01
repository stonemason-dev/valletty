#ifndef CV_ENVFILE_H
#define CV_ENVFILE_H

#include <stddef.h>

#include "secure.h"

typedef struct cv_env_var {
    const char *name;
    const char *value;
} cv_env_var;

/* Parse dotenv text allocated from arena. Variables and their strings live
 * in arena and are wiped when the arena is released. */
int cv_dotenv_parse(cv_secret_arena *arena, const unsigned char *text,
                    size_t len, cv_env_var **vars_out, size_t *count_out,
                    char *err, size_t err_size);

#endif
