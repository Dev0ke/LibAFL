/*
 * SymX Hybrid Fuzzer — Test Target
 *
 * A small program with multiple branches that exercise symbolic execution.
 * It both:
 *   - exports LLVMFuzzerTestOneInput(buf, len)  (for libafl_qemu in-process fuzzing), and
 *   - has a main() that reads a file named "testfile" and calls LLVMFuzzerTestOneInput
 *     (for symx / SymFit QEMU concolic execution: `symqemu test testfile`).
 *
 * The "magic" branches (1,3,3,7 and a 32-bit value) are deliberately hard for pure
 * random fuzzing but trivially solvable by a concolic engine, so hybrid runs visibly
 * outperform coverage-only runs.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* The function under test — shared by both the fuzzer and the concolic runner. */
int LLVMFuzzerTestOneInput(const unsigned char *buf, size_t len) {
    if (len < 1) {
        return 0;
    }

    /* Branch 1: first byte */
    if (buf[0] == 'A') {
        puts("B1:A");
    } else {
        puts("B1:!A");
    }

    /* Branch 2: length */
    if (len > 5) {
        puts("B2:len>5");
    } else {
        puts("B2:len<=5");
    }

    /* Branch 3: a 4-byte magic sequence — hard for random, easy for concolic */
    if (len >= 4 && buf[0] == 1 && buf[1] == 3 && buf[2] == 3 && buf[3] == 7) {
        /* "crash" path: trigger an obvious fault to be caught as a solution */
        volatile int *p = (volatile int *)0xdeadbeef;
        *p = 0x1337;
        return 0;
    }

    /* Branch 4: a 32-bit little-endian comparison — also concolic-friendly */
    if (len >= 4) {
        unsigned int v = (unsigned int)buf[0]
                       | ((unsigned int)buf[1] << 8)
                       | ((unsigned int)buf[2] << 16)
                       | ((unsigned int)buf[3] << 24);
        if (v == 0xCAFEBABE) {
            puts("B4:cafebabe");
        }
    }

    /* Branch 5: a nested conditional reachable only with a specific byte */
    if (len >= 8 && buf[4] == 'X' && buf[5] == 'Y' && buf[6] == 'Z' && buf[7] == 'W') {
        puts("B5:XYZW");
    }

    return 0;
}

#ifndef SHARED_LIB
/* Standalone entry point: read "testfile" and run the function under test.
 * This is the mode used by SymFit: `symqemu test testfile`
 * (TAINT_OPTIONS=taint_file=testfile makes the file bytes symbolic). */
int main(void) {
    unsigned char buf[4096];
    FILE *f = fopen("testfile", "rb");
    if (!f) {
        fprintf(stderr, "Failed to open testfile\n");
        return 1;
    }
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    LLVMFuzzerTestOneInput(buf, n);
    return 0;
}
#endif
