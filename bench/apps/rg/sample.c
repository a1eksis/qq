// Linux launcher. Cache preparation only visits files in the private projection.
#define _GNU_SOURCE
#include <fcntl.h>
#include <ftw.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int cold;
static size_t page_size, files, pages, resident;

static int prepare(const char *path, const struct stat *st, int type, struct FTW *info) {
    (void)info;
    if (type == FTW_D) return 0;
    if (type != FTW_F || !S_ISREG(st->st_mode)) return 1;
    files++;
    size_t size = st->st_size;
    if (!size) return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return 1;
    if (cold && posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED)) return 1;
    size_t count = (size + page_size - 1) / page_size;
    void *addr = mmap(NULL, size, PROT_NONE, MAP_PRIVATE, fd, 0);
    unsigned char *vec = malloc(count);
    if (addr == MAP_FAILED || !vec || mincore(addr, size, vec)) return 1;
    size_t cached = 0;
    for (size_t i = 0; i < count; i++) cached += vec[i] & 1;
    if (!cold && cached < count) {
        static unsigned char buf[65536];
        ssize_t n;
        do n = read(fd, buf, sizeof(buf)); while (n > 0);
        if (n < 0 || mincore(addr, size, vec)) return 1;
        cached = 0;
        for (size_t i = 0; i < count; i++) cached += vec[i] & 1;
    }
    free(vec);
    pages += count;
    resident += cached;
    return munmap(addr, size) || close(fd);
}

static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) _exit(125);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc < 3 || (strcmp(argv[1], "cold") && strcmp(argv[1], "warm"))) return 125;
    cold = !strcmp(argv[1], "cold");
    page_size = (size_t)sysconf(_SC_PAGESIZE);
    if (nftw(".", prepare, 32, FTW_PHYS) || !pages) return 125;
    uint64_t start = now();
    pid_t pid = fork();
    if (pid < 0) return 125;
    if (!pid) {
        alarm(180);
        execv(argv[2], argv + 2);
        _exit(126);
    }
    int status;
    struct rusage u;
    if (wait4(pid, &status, 0, &u) != pid) return 125;
    uint64_t ns = now() - start;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    fprintf(stderr, "%" PRIu64 " %ld %ld %ld %zu %zu %zu\n",
            ns, u.ru_maxrss, u.ru_nivcsw, u.ru_inblock, files, pages, resident);
    return 0;
}
