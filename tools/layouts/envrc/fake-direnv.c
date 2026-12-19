/* SPDX-License-Identifier: Apache-2.0 */
/* Stand-in for the direnv binary inside the stdlib. dump writes the raw
   environment as NUL-terminated KEY=VALUE entries, dotenv logs its arguments,
   everything else is silent. A compiled program leaves the environment as
   bash exported it, which a shell or Python stand-in would not. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern char **environ;

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "dump") == 0) {
        for (char **e = environ; *e; e++) {
            fwrite(*e, 1, strlen(*e) + 1, stdout);
        }
        return 0;
    }
    if (argc > 2 && strcmp(argv[1], "dotenv") == 0) {
        const char *log = getenv("ENVS_HARNESS_LOG");
        if (!log) {
            return 0;
        }
        FILE *f = fopen(log, "ab");
        if (!f) {
            return 0;
        }
        fprintf(f, "%d", argc - 3);
        fputc(0, f);
        for (int i = 3; i < argc; i++) {
            fwrite(argv[i], 1, strlen(argv[i]) + 1, f);
        }
        fclose(f);
    }
    return 0;
}
