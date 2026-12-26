/* Advance time only for the empty polls issued by the timer-only fixture. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

static _Thread_local uint64_t elapsed_ms;

int clock_gettime(clockid_t id, struct timespec *ts) {
    if (id == CLOCK_MONOTONIC) {
        ts->tv_sec = 1000 + elapsed_ms / 1000;
        ts->tv_nsec = (elapsed_ms % 1000) * 1000000;
        return 0;
    }
    int (*real_clock)(clockid_t, struct timespec *) = dlsym(RTLD_NEXT, "clock_gettime");
    return real_clock(id, ts);
}

int poll(struct pollfd *fds, nfds_t count, int timeout) {
    if (count == 0 && timeout > 0) {
        elapsed_ms += (unsigned int)timeout;
        fprintf(stderr, "timer poll %d\n", timeout);
        return 0;
    }
    int (*real_poll)(struct pollfd *, nfds_t, int) = dlsym(RTLD_NEXT, "poll");
    return real_poll(fds, count, timeout);
}
