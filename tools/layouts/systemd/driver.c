/* SPDX-License-Identifier: Apache-2.0 */
/* Reference harness for systemd EnvironmentFile=: reads one hex-encoded file per line on stdin
   and prints "OK\t<key hex>:<value hex>,..." or "ERR\t<errno>" per line. The reader itself is
   parse_env_file_internal() from the pinned systemd source, extracted at build time into
   env-file-internal.c; this file only stands in for what execute.c does around it:
   load_env_file_push (valid UTF-8, a later key replaces an earlier one in place) and
   strv_env_clean (names hold only ASCII letters, digits and underscores, not first a digit). */
#include "prelude.h"

#include "env-file-internal.c"

#define MAX_KEYS 65536

static char *keys[MAX_KEYS];
static char *values[MAX_KEYS];
static size_t n_keys;

/* RFC 3629 well-formed UTF-8: no overlong forms, no surrogates, nothing past U+10FFFF. */
static bool utf8_valid(const char *s) {
        const unsigned char *p = (const unsigned char *) s;
        while (*p) {
                unsigned char c = *p;
                size_t len;
                unsigned min;
                unsigned cp;
                if (c < 0x80) {
                        p++;
                        continue;
                } else if ((c & 0xe0) == 0xc0) {
                        len = 2, min = 0x80, cp = c & 0x1f;
                } else if ((c & 0xf0) == 0xe0) {
                        len = 3, min = 0x800, cp = c & 0x0f;
                } else if ((c & 0xf8) == 0xf0) {
                        len = 4, min = 0x10000, cp = c & 0x07;
                } else {
                        return false;
                }
                for (size_t i = 1; i < len; i++) {
                        if ((p[i] & 0xc0) != 0x80)
                                return false;
                        cp = (cp << 6) | (p[i] & 0x3f);
                }
                if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
                        return false;
                p += len;
        }
        return true;
}

static bool name_valid(const char *k) {
        if (!*k || (*k >= '0' && *k <= '9'))
                return false;
        for (const char *p = k; *p; p++) {
                bool ok = (*p >= '0' && *p <= '9') || (*p >= 'A' && *p <= 'Z') ||
                          (*p >= 'a' && *p <= 'z') || *p == '_';
                if (!ok)
                        return false;
        }
        return true;
}

static int push(const char *filename, unsigned line, const char *key, char *value, void *userdata) {
        (void) filename;
        (void) line;
        (void) userdata;
        if (!utf8_valid(key) || (value && !utf8_valid(value)))
                return -EINVAL;
        for (size_t i = 0; i < n_keys; i++) {
                if (strcmp(keys[i], key) == 0) {
                        free(values[i]);
                        values[i] = strdup(value ? value : "");
                        free(value);
                        return 0;
                }
        }
        if (n_keys == MAX_KEYS)
                return -E2BIG;
        keys[n_keys] = strdup(key);
        values[n_keys] = strdup(value ? value : "");
        n_keys++;
        free(value);
        return 0;
}

static void print_hex(const char *s) {
        for (const unsigned char *p = (const unsigned char *) s; *p; p++)
                printf("%02x", *p);
}

static int unhex(char c) {
        if (c >= '0' && c <= '9')
                return c - '0';
        if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
        return -1;
}

int main(void) {
        char *line = NULL;
        size_t cap = 0;
        ssize_t got;
        while ((got = getline(&line, &cap, stdin)) >= 0) {
                while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r'))
                        line[--got] = 0;
                if (got % 2 != 0)
                        return 2;
                char *input = malloc((size_t) got / 2 + 1);
                for (ssize_t i = 0; i < got; i += 2) {
                        int hi = unhex(line[i]), lo = unhex(line[i + 1]);
                        if (hi < 0 || lo < 0)
                                return 2;
                        input[i / 2] = (char) (hi * 16 + lo);
                }
                layouts_input = input;
                layouts_input_len = (size_t) got / 2;
                n_keys = 0;
                int r = parse_env_file_internal(NULL, "input", push, NULL);
                if (r < 0) {
                        printf("ERR\t%d\n", r);
                } else {
                        printf("OK\t");
                        bool first = true;
                        for (size_t i = 0; i < n_keys; i++) {
                                if (!name_valid(keys[i]))
                                        continue;
                                if (!first)
                                        putchar(',');
                                first = false;
                                print_hex(keys[i]);
                                putchar(':');
                                print_hex(values[i]);
                        }
                        putchar('\n');
                }
                for (size_t i = 0; i < n_keys; i++) {
                        free(keys[i]);
                        free(values[i]);
                }
                free(input);
        }
        free(line);
        return 0;
}
