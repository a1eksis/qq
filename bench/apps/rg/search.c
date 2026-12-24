#define _GNU_SOURCE
#define PCRE2_CODE_UNIT_WIDTH 8
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pcre2.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef unsigned char byte;

typedef struct Dir {
    struct Dir *next;
    char path[];
} Dir;

static struct {
    pthread_mutex_t mutex;
    pthread_cond_t ready;
    Dir *dirs;
    unsigned active;
} pool = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, NULL, 0};

static struct {
    pcre2_code *regex;
    const char *literal;
    size_t len;
} query;

static void *resize(void *ptr, size_t n) {
    void *out = realloc(ptr, n);
    if (!out) exit(1);
    return out;
}

static void publish(const char *path) {
    size_t n = strlen(path) + 1;
    Dir *dir = resize(NULL, sizeof(Dir) + n);
    memcpy(dir->path, path, n);
    pthread_mutex_lock(&pool.mutex);
    dir->next = pool.dirs;
    pool.dirs = dir;
    pthread_cond_signal(&pool.ready);
    pthread_mutex_unlock(&pool.mutex);
}

static Dir *take(void) {
    pthread_mutex_lock(&pool.mutex);
    while (!pool.dirs && pool.active) pthread_cond_wait(&pool.ready, &pool.mutex);
    Dir *dir = pool.dirs;
    if (dir) {
        pool.dirs = dir->next;
        pool.active++;
    }
    pthread_mutex_unlock(&pool.mutex);
    return dir;
}

typedef struct {
    pcre2_match_data *match;
    byte *block;
    size_t cap;
} Worker;

static size_t count(Worker *w, const byte *p, size_t n) {
    const byte *limit = p + n;
    size_t hits = 0;
    while (p < limit) {
        const byte *at = p;
        if (query.len) at = memmem(p, limit - p, query.literal, query.len);
        if (!at) break;
        const byte *after = at + query.len;
        const byte *end = memchr(after, '\n', limit - after);
        if (!end) end = limit;
        if (query.regex) {
            const byte *prev = memrchr(p, '\n', at - p);
            if (prev) p = prev + 1;
            int rc = pcre2_jit_match(query.regex, p, end - p, 0, 0, w->match, NULL);
            if (rc == PCRE2_ERROR_JIT_STACKLIMIT)
                rc = pcre2_match(query.regex, p, end - p, 0, PCRE2_NO_JIT, w->match, NULL);
            if (rc < 0 && rc != PCRE2_ERROR_NOMATCH) exit(1);
            hits += rc >= 0;
        } else {
            hits++;
        }
        if (end == limit) break;
        p = end + 1;
    }
    return hits;
}

static void scan(Worker *w, const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) exit(1);
    size_t used = 0, hits = 0;
    for (;;) {
        if (used == w->cap) {
            if (w->cap > SIZE_MAX / 2) exit(1);
            w->cap *= 2;
            w->block = resize(w->block, w->cap);
        }
        byte *p = w->block + used;
        ssize_t n = read(fd, p, w->cap - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) exit(1);
        if (!n) {
            hits += count(w, w->block, used);
            break;
        }
        if (memchr(p, 0, n)) {
            hits = 0;
            break;
        }
        byte *last = memrchr(p, '\n', n);
        if (!last) {
            used += n;
            continue;
        }
        hits += count(w, w->block, last + 1 - w->block);
        used = (size_t)n - (size_t)(last + 1 - p);
        memmove(w->block, last + 1, used);
    }
    if (close(fd)) exit(1);
    if (hits && printf("%s%c%zu\n", path, 0, hits) < 0) exit(1);
}

static void visit(Worker *w, const char *parent) {
    DIR *dir = opendir(parent);
    if (!dir) exit(1);
    char *path = NULL;
    size_t base = strlen(parent), cap = 0;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) {
            if (errno) exit(1);
            break;
        }
        if (e->d_name[0] == '.') continue;
        unsigned kind = e->d_type;
        if (kind == DT_UNKNOWN) {
            struct stat st;
            if (fstatat(dirfd(dir), e->d_name, &st, AT_SYMLINK_NOFOLLOW)) exit(1);
            kind = IFTODT(st.st_mode);
        }
        if (kind != DT_REG && kind != DT_DIR) continue;
        size_t n = strlen(e->d_name) + 1;
        if (base + 1 + n > cap) {
            cap = base + 1 + n;
            path = resize(path, cap);
            memcpy(path, parent, base);
            path[base] = '/';
        }
        memcpy(path + base + 1, e->d_name, n);
        if (kind == DT_DIR) publish(path);
        else scan(w, path);
    }
    free(path);
    if (closedir(dir)) exit(1);
}

static void *worker(void *arg) {
    (void)arg;
    Worker w = {NULL, resize(NULL, 65536), 65536};
    if (query.regex) {
        w.match = pcre2_match_data_create_from_pattern(query.regex, NULL);
        if (!w.match) exit(1);
    }
    for (Dir *dir; (dir = take());) {
        visit(&w, dir->path);
        free(dir);
        pthread_mutex_lock(&pool.mutex);
        if (--pool.active == 0) pthread_cond_broadcast(&pool.ready);
        pthread_mutex_unlock(&pool.mutex);
    }
    pcre2_match_data_free(w.match);
    free(w.block);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 4 || !*argv[3] || strchr(argv[3], '\n')) return 2;
    if (strspn(argv[1], "0123456789") != strlen(argv[1])) return 2;
    unsigned long n = strtoul(argv[1], NULL, 10);
    if (!n || n > 64) return 2;
    if (!strcmp(argv[2], "fixed")) {
        query.literal = argv[3];
        query.len = strlen(argv[3]);
    } else if (!strcmp(argv[2], "regex")) {
        int err;
        PCRE2_SIZE offset;
        query.regex = pcre2_compile((PCRE2_SPTR)argv[3], PCRE2_ZERO_TERMINATED, 0, &err, &offset, NULL);
        if (!query.regex) return 2;
        if (pcre2_jit_compile(query.regex, PCRE2_JIT_COMPLETE)) return 1;
        // Leading plain bytes are required unless an alternative, inline
        // option or quantifier can bypass them.
        if (!strchr(argv[3], '|') && !strstr(argv[3], "(?") && !strstr(argv[3], "(*")) {
            query.literal = argv[3];
            query.len = strcspn(argv[3], ".^$?*+()[]{}\\");
            char next = argv[3][query.len];
            if (query.len && next && strchr("*?{", next)) query.len--;
        }
    } else return 2;
    publish(".");
    pthread_t threads[64];
    for (unsigned long i = 0; i < n; i++)
        if (pthread_create(&threads[i], NULL, worker, NULL)) return 1;
    for (unsigned long i = 0; i < n; i++)
        if (pthread_join(threads[i], NULL)) return 1;
    pcre2_code_free(query.regex);
    return fflush(stdout) || ferror(stdout);
}
