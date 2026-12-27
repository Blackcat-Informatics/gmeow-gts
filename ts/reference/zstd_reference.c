// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// The reference encoder of GTS v2 (P7 section 4.4) as a filter for verification runs.
//
// `zstd_reference --version` prints the version number of the linked libzstd. With no argument the
// program reads one payload from standard input and writes the one zstd frame that
// ZSTD_compress2 gives it with the compression level 12 and the window log 26, every other
// parameter left to the library and no worker thread.
//
// Build against libzstd 1.5.7 (version number 10507):
//   cc -O2 zstd_reference.c $(pkg-config --cflags --libs libzstd) -o zstd_reference
// The engine reaches the program only through the environment variable GTS_ZSTD_REFERENCE, which
// names its path, and holds the reference encoder only when the version number is 10507.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("%u\n", ZSTD_versionNumber());
        return 0;
    }
    if (argc != 1) {
        fprintf(stderr, "usage: zstd_reference [--version] < payload > frame\n");
        return 2;
    }
    size_t capacity = 1 << 16, length = 0;
    unsigned char *input = malloc(capacity);
    if (input == NULL) return 1;
    for (;;) {
        if (length == capacity) {
            capacity *= 2;
            unsigned char *grown = realloc(input, capacity);
            if (grown == NULL) return 1;
            input = grown;
        }
        size_t read = fread(input + length, 1, capacity - length, stdin);
        length += read;
        if (read == 0) break;
    }
    size_t bound = ZSTD_compressBound(length);
    unsigned char *output = malloc(bound);
    ZSTD_CCtx *context = ZSTD_createCCtx();
    if (output == NULL || context == NULL) return 1;
    size_t status = ZSTD_CCtx_setParameter(context, ZSTD_c_compressionLevel, 12);
    if (!ZSTD_isError(status)) status = ZSTD_CCtx_setParameter(context, ZSTD_c_windowLog, 26);
    if (!ZSTD_isError(status)) status = ZSTD_compress2(context, output, bound, input, length);
    if (ZSTD_isError(status)) {
        fprintf(stderr, "libzstd: %s\n", ZSTD_getErrorName(status));
        return 1;
    }
    fwrite(output, 1, status, stdout);
    ZSTD_freeCCtx(context);
    return 0;
}
