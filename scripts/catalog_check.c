#include <stdio.h>
#include <string.h>

/* Same public-catalog rule as scripts/catalog_check.py. */

int main(void) {
    char line[256];
    char private_id[80] = {0};
    int rows = 0;
    int inside = 0;
    while (fgets(line, sizeof line, stdin) != NULL) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
            line[--n] = 0;
        }
        if (strcmp(line, "CATALOG_BEGIN") == 0) {
            inside = 1;
            continue;
        }
        if (strcmp(line, "CATALOG_END") == 0) {
            inside = 0;
            continue;
        }
        if (strncmp(line, "PRIVATE=", 8) == 0) {
            snprintf(private_id, sizeof private_id, "%s", line + 8);
            continue;
        }
        if (!inside || line[0] == 0) {
            continue;
        }
        char *bar = strchr(line, '|');
        if (bar == NULL || (size_t)(bar - line) != 32 || bar[1] == 0) {
            fprintf(stderr, "rejected %s\n", line);
            return 1;
        }
        if (strncmp(line, private_id, 32) == 0 || strstr(line, "secret") != NULL) {
            fprintf(stderr, "rejected %s\n", line);
            return 1;
        }
        rows++;
    }
    if (private_id[0] == 0 || rows == 0) {
        fprintf(stderr, "fixture incomplete\n");
        return 1;
    }
    printf("CATALOG_OK rows=%d\n", rows);
    return 0;
}
