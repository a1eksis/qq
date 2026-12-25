#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long long monotonic_ns(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return -1;
    return (long long)value.tv_sec * 1000000000LL + value.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    long long start = monotonic_ns();
    if (start < 0) return 3;
    pid_t child = fork();
    if (child < 0) return 4;
    if (child == 0) {
        execv(argv[1], argv + 1);
        _exit(127);
    }
    int status = 0;
    struct rusage usage;
    while (wait4(child, &status, 0, &usage) != child) {
        if (errno != EINTR) return 5;
    }
    long long end = monotonic_ns();
    if (end < start) return 6;
    printf("%lld %ld %ld\n", end - start, usage.ru_maxrss, usage.ru_minflt);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 7;
}
