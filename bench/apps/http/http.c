// One libevent loop per worker. Linux passes TCP_NODELAY on to accepted sockets.
#include <arpa/inet.h>
#include <event2/buffer.h>
#include <event2/event.h>
#include <event2/http.h>
#include <event2/thread.h>
#include <jansson.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static _Atomic uint64_t accounts[64], regions[64];

static json_t *update(struct evhttp_request *req) {
    if (evhttp_request_get_command(req) != EVHTTP_REQ_POST ||
        strcmp(evhttp_request_get_uri(req), "/usage"))
        return NULL;
    struct evbuffer *buf = evhttp_request_get_input_buffer(req);
    const char *data = (const char *)evbuffer_pullup(buf, -1);
    if (!data) return NULL;
    json_t *v = json_loadb(data, evbuffer_get_length(buf), 0, NULL);
    if (!v) return NULL;
    json_int_t account, region, units;
    int bad = json_unpack(v, "{s:I,s:I,s:I}", "account", &account, "region", &region, "units", &units);
    json_decref(v);
    if (bad || account < 1 || account > 64 || region < 1 || region > 64 ||
        units < 1 || units > 1000000)
        return NULL;
    uint64_t a = atomic_fetch_add(&accounts[account - 1], units) + units;
    uint64_t r = atomic_fetch_add(&regions[region - 1], units) + units;
    json_t *reply = json_pack("{s:I,s:I,s:I,s:I}", "account", account, "region", region,
                              "account_units", (json_int_t)a, "region_units", (json_int_t)r);
    if (!reply) abort();
    return reply;
}

static void serve(struct evhttp_request *req, void *arg) {
    (void)arg;
    json_t *reply = update(req);
    int status = reply ? 200 : 400;
    char data[128] = "{}";
    size_t n = 2;
    if (reply) {
        n = json_dumpb(reply, data, sizeof data, JSON_COMPACT);
        json_decref(reply);
        if (!n || n > sizeof data) abort();
    }
    struct evbuffer *buf = evbuffer_new();
    if (!buf || evbuffer_add(buf, data, n)) abort();
    if (evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type", "application/json"))
        abort();
    evhttp_send_reply(req, status, NULL, buf);
    evbuffer_free(buf);
}

static void *run(void *arg) {
    int fd = dup(*(int *)arg);
    struct event_base *base = event_base_new();
    if (fd < 0 || !base) abort();
    struct evhttp *server = evhttp_new(base);
    if (!server || evhttp_accept_socket(server, fd)) abort();
    evhttp_set_max_body_size(server, 1024);
    evhttp_set_gencb(server, serve, NULL);
    event_base_dispatch(base);
    abort();
}

int main(int argc, char **argv) {
    char *end;
    if (argc != 2) return 2;
    long workers = strtol(argv[1], &end, 10);
    if (*end || workers < 1 || workers > 256) return 2;
    if (evthread_use_pthreads()) return 1;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof addr;
    if (fd < 0 || setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) ||
        bind(fd, (struct sockaddr *)&addr, len) || listen(fd, SOMAXCONN) ||
        getsockname(fd, (struct sockaddr *)&addr, &len))
        return 1;
    pthread_t threads[256];
    for (long i = 0; i < workers; i++)
        if (pthread_create(&threads[i], NULL, run, &fd)) return 1;
    printf("PORT %d\n", ntohs(addr.sin_port));
    fflush(stdout);
    pthread_join(threads[0], NULL);
    return 1;
}
