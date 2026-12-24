// A new process keeps the Python driver's resident heap out of child ru_maxrss.
#define _GNU_SOURCE
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) _exit(125);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc < 2) return 125;
    uint64_t start = now();
    pid_t child = fork();
    if (child < 0) return 125;
    if (!child) {
        alarm(120);
        execv(argv[1], argv + 1);
        _exit(126);
    }
    int status;
    struct rusage usage;
    if (wait4(child, &status, 0, &usage) != child) return 125;
    uint64_t ns = now() - start;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    fprintf(stderr, "%" PRIu64 " %ld %ld\n", ns, usage.ru_maxrss, usage.ru_nivcsw);
    return 0;
}
