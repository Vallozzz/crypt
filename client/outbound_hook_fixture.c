/* Optional synthetic Windows/macOS/Linux fixture for real hook process tests.
 * Compile as a standalone executable; never linked into Crypt or installed. */
#define _CRT_SECURE_NO_WARNINGS
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <time.h>
#endif

int main(int argc, char **argv) {
    /* The test runner sets this variable to our path. The child should not
     * inherit it (or the rest of the app's environment). */
    if (getenv("CRYPT_HOOK_TEST_EXE") != NULL) return 91;
#ifdef _WIN32
    if (_setmode(_fileno(stdin), _O_BINARY) < 0) return 92;
#endif
    if (argc != 3) return 93;
    if (strcmp(argv[1], "sleep") == 0) {
        char *end = NULL;
        unsigned long ms = strtoul(argv[2], &end, 10);
        if (!end || *end != '\0' || ms > 60000UL) return 94;
#ifdef _WIN32
        Sleep((DWORD)ms);
#else
        struct timespec delay = {(time_t)(ms / 1000UL), (long)((ms % 1000UL) * 1000000UL)};
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
#endif
        return 0;
    }
    if (strcmp(argv[1], "exit") == 0) {
        return strcmp(argv[2], "17") == 0 ? 17 : 95;
    }
    if (strcmp(argv[1], "copy") != 0) return 96;
    unsigned char data[4097];
    size_t count = 0;
    while (count < sizeof(data)) {
        size_t n = fread(data + count, 1, sizeof(data) - count, stdin);
        count += n;
        if (n == 0) break;
    }
    if (ferror(stdin) || count == sizeof(data) || count == 0) return 97;
    FILE *out = fopen(argv[2], "wb");
    if (!out) return 98;
    int ok = fwrite(data, 1, count, out) == count;
    if (fclose(out) != 0) ok = 0;
    return ok ? 0 : 99;
}
