#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <time.h>

static int clocks, waits;

static int mode(void) {
    const char *name = getenv("QQ_REACTOR_CASE");
    if (name && !strcmp(name, "initial")) return 1;
    if (name && !strcmp(name, "retry")) return 2;
    if (name && !strcmp(name, "stale")) return 3;
    if (name && !strcmp(name, "zero")) return 4;
    if (name && !strcmp(name, "backwards")) return 5;
    if (name && !strcmp(name, "expired")) return 6;
    return 0;
}

int __wrap_clock_gettime(clockid_t id, struct timespec *out) {
    assert(id == CLOCK_MONOTONIC && out);
    ++clocks;
    int m = mode();
    if ((m == 1 && clocks == 1) || ((m == 2 || m == 3) && clocks == 2)) {
        *out = (struct timespec){444, 321};
        errno = m == 1 ? EPERM : EINVAL;
        return -1;
    }
    if (m == 4) *out = (struct timespec){0, (clocks - 1) * 1000000};
    else if (m == 5 && clocks == 2) *out = (struct timespec){41, 0};
    else if (m == 6) *out = clocks == 1 ? (struct timespec){42, 999100000}
                                         : (struct timespec){43, 59100000};
    else *out = (struct timespec){42, 0};
    return 0;
}

int __wrap_epoll_wait(int fd, struct epoll_event *es, int count, int ms) {
    assert(fd >= 0 && es && count == 64);
    ++waits;
    int m = mode();
    assert(ms == ((m == 4 && waits == 2) ? 59 : 60));
    if ((m == 2 || m == 4 || m == 5 || m == 6) && waits == 1) { errno = EINTR; return -1; }
    if (m == 3 && waits == 1) {
        es[0].events = EPOLLIN;
        es[0].data.u64 = 16;
        return 1;
    }
    return 0;
}

__attribute__((destructor))
static void check_calls(void) {
    int m = mode();
    assert(clocks == (m == 0 || m == 1 ? 1 : 2));
    assert(waits == (m == 1 ? 0 : m == 4 ? 2 : 1));
}
