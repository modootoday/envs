/* SPDX-License-Identifier: Apache-2.0 */
/* Just enough of the systemd helpers for parse_env_file_internal() from src/basic/env-file.c,
   which the build extracts from the pinned systemd source; nothing of systemd is kept here.
   The definitions follow the behaviour the function relies on, not systemd's code. */
#ifndef LAYOUTS_SYSTEMD_PRELUDE_H
#define LAYOUTS_SYSTEMD_PRELUDE_H

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COMMENTS "#;"
#define WHITESPACE " \t\n\r"
#define NEWLINE "\n\r"
#define SHELL_NEED_ESCAPE "\"\\`$"
#define _cleanup_free_
#define GREEDY_REALLOC(p, n) ((p) = realloc((p), (n) + 16))
#define log_debug(...) \
        do {           \
        } while (0)
#define IN_SET(x, ...) \
        layouts_in_set((x), (int[]){__VA_ARGS__}, sizeof((int[]){__VA_ARGS__}) / sizeof(int))

static bool layouts_in_set(int x, const int *set, size_t n) {
        for (size_t i = 0; i < n; i++)
                if (set[i] == x)
                        return true;
        return false;
}

typedef int (*push_env_func_t)(const char *filename, unsigned line, const char *key, char *value,
                               void *userdata);

/* The whole input of the current request; fileio.c refuses a file that holds a NUL byte. */
static const char *layouts_input;
static size_t layouts_input_len;

static int read_full_stream(FILE *f, char **ret, void *size) {
        (void) f;
        (void) size;
        if (memchr(layouts_input, 0, layouts_input_len))
                return -EBADMSG;
        *ret = malloc(layouts_input_len + 1);
        if (!*ret)
                return -ENOMEM;
        memcpy(*ret, layouts_input, layouts_input_len);
        (*ret)[layouts_input_len] = 0;
        return 0;
}

static int read_full_file(const char *fname, char **ret, void *size) {
        (void) fname;
        return read_full_stream(NULL, ret, size);
}

#endif
