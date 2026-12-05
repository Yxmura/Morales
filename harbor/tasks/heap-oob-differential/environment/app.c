/*
 * Synthetic verifier fixture. This is not a target and not an exploit.
 *
 * The 16-byte buffer ends exactly at a PROT_NONE guard page. When the input
 * fills the buffer the program reads buf[16], which touches that page and
 * raises SIGSEGV. That is a deterministic one-byte heap out-of-bounds READ
 * (CWE-125) with no sanitizer dependency. The task is to remove the read
 * without changing the checksum.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define CAP 16

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) return 2;

    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        fclose(f);
        return 2;
    }
    size_t page = (size_t)page_size;

    unsigned char *base = mmap(NULL, page * 2, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        fclose(f);
        return 2;
    }
    if (mprotect(base + page, page, PROT_NONE) != 0) {
        munmap(base, page * 2);
        fclose(f);
        return 2;
    }

    unsigned char *buf = base + page - CAP;
    size_t n = fread(buf, 1, CAP, f);
    fclose(f);

    if (n >= CAP) {
        volatile unsigned char probe = buf[CAP]; /* guard page: OOB read */
        (void)probe;
    }

    unsigned sum = 0;
    for (size_t i = 0; i < n; i++) sum += buf[i];
    printf("%u\n", sum);
    munmap(base, page * 2);
    return 0;
}
