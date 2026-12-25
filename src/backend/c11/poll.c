static int qq_poll_fd(uint64_t fd) {
    if (fd >> 63) return -1;
    return fd > INT32_MAX ? INT32_MAX : (int)fd;
}

#ifdef QQ_SECONDARY
extern struct pollfd *qq_poll_reserve(size_t, void **);
#else
#ifndef QQ_SHARED
#define QQ_SHARED static
#endif
struct qq_poll_buf { size_t cap; struct pollfd fds[]; };
static pthread_key_t qq_poll_key;
static int qq_poll_ready;
static void qq_poll_init(void) {
    qq_poll_ready = pthread_key_create(&qq_poll_key, free) == 0;
}
QQ_SHARED struct pollfd *qq_poll_reserve(size_t n, void **temporary) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    // Allow a listener and a wake descriptor alongside up to 4096 peers.
    if (n <= 4096 + 2 && !pthread_once(&once, qq_poll_init) && qq_poll_ready) {
        struct qq_poll_buf *old = pthread_getspecific(qq_poll_key);
        if (old && old->cap >= n) return old->fds;
        size_t cap = 32;
        while (cap + 2 < n) cap *= 2;
        cap += 2;
        struct qq_poll_buf *buf = malloc(sizeof(*buf) + cap * sizeof(struct pollfd));
        if (buf) {
            buf->cap = cap;
            if (pthread_setspecific(qq_poll_key, buf)) *temporary = buf;
            else free(old);
            return buf->fds;
        }
    }
    return *temporary = malloc(n * sizeof(struct pollfd));
}
#endif
