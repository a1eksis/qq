#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

enum { BLOCK = 128 * 1024, MAX_WORKERS = 64 };
typedef struct {
    char *name;
    uint64_t size;
    unsigned char sha[32];
    uint32_t crc;
} Record;
typedef struct {
    Record *items;
    size_t n, cap;
} Files;
typedef struct {
    const char *root;
    Record *start;
    size_t n;
    bool ok;
} Worker;

static char *join(const char *a, const char *b) {
    size_t n = strlen(a), m = strlen(b);
    if (n > SIZE_MAX - 2 || m > SIZE_MAX - 2 - n) return NULL;
    char *s = malloc(n + m + 2);
    if (!s) return NULL;
    memcpy(s, a, n);
    if (n && s[n-1] != '/') s[n++] = '/';
    memcpy(s + n, b, m + 1);
    return s;
}

static bool add(Files *files, char *name) {
    if (files->n == UINT32_MAX || strlen(name) > UINT32_MAX) return false;
    if (files->n == files->cap) {
        size_t cap = files->cap ? 2 * files->cap : 128;
        Record *new_items = reallocarray(files->items, cap, sizeof(Record));
        if (!new_items) return false;
        files->items = new_items;
        files->cap = cap;
    }
    files->items[files->n++].name = name;
    return true;
}

static bool collect(Files *files, const char *root, const char *rel) {
    char *path = join(root, rel);
    if (!path) return false;
    DIR *dir = opendir(path);
    free(path);
    if (!dir) return false;
    bool ok = true;
    while (ok) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) {
            ok = errno == 0;
            break;
        }
        const char *leaf = e->d_name;
        if (!strcmp(leaf, ".") || !strcmp(leaf, "..")) continue;
        unsigned kind = e->d_type;
        if (kind == DT_UNKNOWN) {
            struct stat st;
            if (fstatat(dirfd(dir), leaf, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                ok = false;
                break;
            }
            kind = IFTODT(st.st_mode);
        }
        if (kind != DT_DIR && kind != DT_REG) continue;
        char *name = join(rel, leaf);
        if (!name) {
            ok = false;
            break;
        }
        if (kind == DT_DIR) ok = collect(files, root, name);
        else if (add(files, name)) continue;
        else ok = false;
        free(name);
    }
    return closedir(dir) == 0 && ok;
}

static int by_name(const void *a, const void *b) {
    return strcmp(((const Record *)a)->name, ((const Record *)b)->name);
}

static bool digest(const char *root, Record *r, EVP_MD_CTX *ctx, unsigned char *block) {
    char *path = join(root, r->name);
    if (!path) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    free(path);
    if (fd < 0) return false;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    r->size = 0;
    uLong crc = crc32(0, Z_NULL, 0);
    while (ok) {
        ssize_t n = read(fd, block, BLOCK);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            ok = n == 0;
            break;
        }
        ok = EVP_DigestUpdate(ctx, block, (size_t)n) == 1;
        crc = crc32(crc, block, (uInt)n);
        r->size += (uint64_t)n;
    }
    r->crc = (uint32_t)crc;
    unsigned int length = 0;
    return close(fd) == 0 && ok && EVP_DigestFinal_ex(ctx, r->sha, &length) == 1 && length == 32;
}

static void *work(void *arg) {
    Worker *w = arg;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char *block = malloc(BLOCK);
    w->ok = ctx && block;
    for (size_t i = 0; w->ok && i < w->n; ++i)
        w->ok = digest(w->root, w->start + i, ctx, block);
    free(block);
    EVP_MD_CTX_free(ctx);
    return NULL;
}

static bool hash_all(const char *root, Files *files, size_t n) {
    if (!files->n) {
        fputs("fewer hash workers available than requested\n", stderr);
        return true;
    }
    bool reduced = files->n < n;
    if (reduced) n = files->n;
    Worker workers[MAX_WORKERS] = {0};
    pthread_t threads[MAX_WORKERS];
    for (size_t i = 0; i < n; ++i) {
        size_t start = files->n * i / n, end = files->n * (i + 1) / n;
        workers[i] = (Worker){root, files->items + start, end - start, false};
    }
    size_t started = 1;
    while (started < n) {
        if (pthread_create(&threads[started], NULL, work, &workers[started])) break;
        ++started;
    }
    // Finish the manifest and flag a reduced worker count so the runner rejects this sample.
    if (reduced || started < n) fputs("fewer hash workers available than requested\n", stderr);
    work(&workers[0]);
    bool ok = workers[0].ok;
    for (size_t i = 1; i < n; ++i) {
        if (i >= started) work(&workers[i]);
        else if (pthread_join(threads[i], NULL)) _Exit(1);
        ok = ok && workers[i].ok;
    }
    return ok;
}

static bool sync_fd(int fd) {
    int rc;
    do rc = fsync(fd); while (rc < 0 && errno == EINTR);
    return rc == 0;
}

static bool publish(const char *dst, const unsigned char *p, size_t n, bool durable) {
    const char *slash = strrchr(dst, '/');
    const char *name = slash ? slash + 1 : dst;
    if (!*name || !strcmp(name, ".") || !strcmp(name, "..")) return false;
    char *dir = slash ? strndup(dst, (size_t)(name - dst)) : strdup(".");
    if (!dir) return false;
    int parent = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    free(dir);
    if (parent < 0) return false;
    bool ok = false;
    for (unsigned i = 0; i < 32; ++i) {
        char tmp[64];
        int len = snprintf(tmp, sizeof tmp, ".qhash-%ld-%u", (long)getpid(), i);
        if (len < 0 || (size_t)len >= sizeof tmp) break;
        if (!strcmp(tmp, name)) continue;
        int fd = openat(parent, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) {
            if (errno == EEXIST) continue;
            break;
        }
        while (n) {
            ssize_t wrote = write(fd, p, n > SSIZE_MAX ? SSIZE_MAX : n);
            if (wrote < 0 && errno == EINTR) continue;
            if (wrote <= 0) break;
            p += wrote;
            n -= (size_t)wrote;
        }
        ok = !n && (!durable || sync_fd(fd));
        if (close(fd) != 0) ok = false;
        if (ok) ok = renameat(parent, tmp, parent, name) == 0;
        if (!ok) unlinkat(parent, tmp, 0);
        else if (durable) ok = sync_fd(parent);
        break;
    }
    return close(parent) == 0 && ok;
}

static void put_le(unsigned char **out, uint64_t value, size_t bytes) {
    for (size_t i = 0; i < bytes; ++i) {
        *(*out)++ = (unsigned char)value;
        value >>= 8;
    }
}

static bool manifest(const char *dst, const Files *files, bool durable) {
    static const char key[] = "qq-hash benchmark key";
    size_t size = 44;
    for (size_t i = 0; i < files->n; ++i) {
        size_t need = 48 + strlen(files->items[i].name);
        if (need > SIZE_MAX - size) return false;
        size += need;
    }
    unsigned char *data = malloc(size);
    if (!data) return false;
    memcpy(data, "QHASH001", 8);
    unsigned char *p = data + 8;
    put_le(&p, files->n, 4);
    for (size_t i = 0; i < files->n; ++i) {
        const Record *r = files->items + i;
        size_t len = strlen(r->name);
        put_le(&p, len, 4);
        memcpy(p, r->name, len);
        p += len;
        put_le(&p, r->size, 8);
        memcpy(p, r->sha, 32);
        p += 32;
        put_le(&p, r->crc, 4);
    }
    unsigned int taglen = 0;
    bool ok = HMAC(EVP_sha256(), key, sizeof key - 1, data, size - 32, p, &taglen) != NULL
              && taglen == 32 && publish(dst, data, size, durable);
    free(data);
    return ok;
}

static char *trim_root_slashes(const char *path) {
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') --len;
    char *trimmed = malloc(len + 1);
    if (!trimmed) return NULL;
    memcpy(trimmed, path, len);
    trimmed[len] = '\0';
    return trimmed;
}

int main(int argc, char **argv) {
    if (argc != 5) return 2;
    bool durable;
    if (!strcmp(argv[4], "--durable")) durable = true;
    else if (!strcmp(argv[4], "--no-fsync")) durable = false;
    else return 2;
    size_t workers = 0;
    for (const char *p = argv[3]; *p; ++p) {
        if (*p < '0' || *p > '9') return 2;
        workers = workers * 10 + (size_t)(*p - '0');
        if (workers > MAX_WORKERS) return 2;
    }
    if (!workers) return 2;
    char *root_check = trim_root_slashes(argv[1]);
    if (!root_check) return 1;
    struct stat st;
    bool root_ok = lstat(root_check, &st) == 0 && S_ISDIR(st.st_mode);
    free(root_check);
    if (!root_ok) return 1;
    Files files = {0};
    bool ok = collect(&files, argv[1], "");
    if (ok && files.n > 1) qsort(files.items, files.n, sizeof(Record), by_name);
    ok = ok && hash_all(argv[1], &files, workers) && manifest(argv[2], &files, durable);
    for (size_t i = 0; i < files.n; ++i) free(files.items[i].name);
    free(files.items);
    return ok ? 0 : 1;
}
