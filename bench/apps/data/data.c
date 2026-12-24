// Linux C17, tomlc17, yyjson and the SipHash reference implementation.
#include <inttypes.h>
#include <locale.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <wchar.h>
#include "siphash.h"
#include "tomlc17.h"
#include "yyjson.h"

enum { LIMIT = 8192 };
static const char header[] = "service,region,status,latency_ms,bytes,note";
typedef struct {
    char title[129], region[129];
    uint64_t min_status, slow_ms;
    bool include_slow;
} Policy;

typedef struct {
    uint64_t service, status, latency, bytes;
    const char *region, *note;
} Event;

typedef struct {
    uint64_t service, hits, bytes, worst;
    char *note;
} Group;

typedef struct {
    Group *groups;
    size_t *slots, len, cap;
    uint64_t rows, invalid, selected;
    unsigned char seed[16];
} Report;

// JSON strings have already been validated by yyjson.
static bool text(const char *s, size_t n, bool check_utf8) {
    mbstate_t state = {0};
    for (size_t i = 0; i < n;) {
        unsigned char c = s[i];
        if (c < 32) return false;
        if (c < 128 || !check_utf8) {
            i++;
        } else {
            wchar_t ch;
            size_t width = mbrtowc(&ch, s + i, n - i, &state);
            if (width == 0 || width > n - i || (uint32_t)ch > 0x10ffff) return false;
            i += width;
        }
    }
    return true;
}

static bool literal(toml_datum_t d, char *dst) {
    if (d.type != TOML_STRING || d.u.str.len < 1 || d.u.str.len > 128 ||
        !text(d.u.s, d.u.str.len, true)) return false;
    memcpy(dst, d.u.s, d.u.str.len + 1);
    return true;
}

// Check spellings that a typed TOML decoder normalizes.
static bool spelling(const char *s) {
    while (*s) {
        s += strspn(s, " \t\r\n");
        if (!*s) break;
        if (*s == '#') {
            s += strcspn(s, "\n");
            continue;
        }
        size_t key = strspn(s, "abcdefghijklmnopqrstuvwxyz_");
        if (!key) return false;
        s += key;
        s += strspn(s, " \t");
        if (*s != '=') return false;
        s++;
        s += strspn(s, " \t");
        if (*s == '\'') {
            s++;
            s += strcspn(s, "'\r\n");
            if (*s != '\'') return false;
            s++;
        } else if (!strncmp(s, "true", 4)) s += 4;
        else if (!strncmp(s, "false", 5)) s += 5;
        else s += strspn(s, "0123456789");
        s += strspn(s, " \t\r");
        if (*s && *s != '\n') return false;
    }
    return true;
}

static bool policy(const char *path, Policy *p) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    char buf[4097];
    size_t n = fread(buf, 1, sizeof buf, f);
    bool ok = n < sizeof buf && !ferror(f);
    fclose(f);
    if (!ok) return false;
    buf[n] = 0;
    if (memchr(buf, 0, n) || !spelling(buf)) return false;
    toml_option_t options = toml_default_option();
    options.check_utf8 = true;
    toml_set_option(options);
    toml_result_t doc = toml_parse(buf, (int)n);
    if (!doc.ok) return false;
    toml_datum_t table = doc.toptab;
    toml_datum_t status = toml_get(table, "min_status");
    toml_datum_t slow = toml_get(table, "slow_ms");
    toml_datum_t flag = toml_get(table, "include_slow");
    ok = table.u.tab.size == 5 && literal(toml_get(table, "title"), p->title)
        && literal(toml_get(table, "region"), p->region)
        && status.type == TOML_INT64 && status.u.int64 >= 100 && status.u.int64 <= 599
        && slow.type == TOML_INT64 && slow.u.int64 >= 0 && slow.u.int64 <= 86400000
        && flag.type == TOML_BOOLEAN;
    if (ok) {
        p->min_status = status.u.int64;
        p->slow_ms = slow.u.int64;
        p->include_slow = flag.u.boolean;
    }
    toml_free(doc);
    return ok;
}

static size_t lookup(const Report *r, uint64_t id) {
    uint64_t h;
    siphash(&id, sizeof id, r->seed, (uint8_t *)&h, sizeof h);
    size_t i = h & (r->cap - 1);
    while (r->slots[i] && r->groups[r->slots[i] - 1].service != id)
        i = (i + 1) & (r->cap - 1);
    return i;
}

static void grow(Report *r) {
    if (r->cap > SIZE_MAX / 2 / sizeof(Group)) exit(1);
    r->cap = r->cap ? r->cap * 2 : 16;
    r->groups = realloc(r->groups, r->cap * sizeof(Group));
    free(r->slots);
    r->slots = calloc(r->cap, sizeof(size_t));
    if (!r->groups || !r->slots) exit(1);
    for (size_t i = 0; i < r->len; i++)
        r->slots[lookup(r, r->groups[i].service)] = i + 1;
}

static bool add(Report *r, const Policy *p, Event e) {
    if (!e.service || e.service > 1000000000 || !*e.region || strlen(e.region) > 32 ||
        e.status < 100 || e.status > 599 || e.latency > 86400000 ||
        e.bytes > 1000000000 || strlen(e.note) > 256) return false;
    if (strcmp(e.region, p->region) ||
        (e.status < p->min_status && !(p->include_slow && e.latency >= p->slow_ms))) return true;
    if (r->len >= r->cap - r->cap / 4) grow(r);
    size_t i = lookup(r, e.service);
    if (!r->slots[i]) {
        char *note = strdup(e.note);
        if (!note) exit(1);
        r->groups[r->len] = (Group){.service = e.service, .note = note};
        r->slots[i] = ++r->len;
    }
    Group *g = &r->groups[r->slots[i] - 1];
    g->hits++;
    g->bytes += e.bytes;
    if (e.latency > g->worst) g->worst = e.latency;
    r->selected++;
    return true;
}

static bool decimal(const char *s, uint64_t *out) {
    if (!*s) return false;
    uint64_t n = 0;
    for (; *s; s++) {
        unsigned digit = (unsigned)(*s - '0');
        if (digit > 9) return false;
        n = n * 10 + digit;
        if (n > 1000000000) return false;
    }
    *out = n;
    return true;
}

static bool csv(Report *r, const Policy *p, char *src) {
    char *v[6];
    for (int i = 0; i < 6; i++) {
        char *out = v[i] = src;
        if (*src == '"') {
            src++;
            for (;;) {
                if (!*src) return false;
                if (*src == '"') {
                    src++;
                    if (*src != '"') break;
                }
                *out++ = *src++;
            }
        } else {
            while (*src && *src != ',') {
                if (*src == '"') return false;
                src++;
            }
            out = src;
        }
        if (*src != (i < 5 ? ',' : 0)) return false;
        if (i < 5) src++;
        *out = 0;
    }
    Event e = {.region = v[1], .note = v[5]};
    return decimal(v[0], &e.service) && decimal(v[2], &e.status) &&
           decimal(v[3], &e.latency) && decimal(v[4], &e.bytes) &&
           text(v[1], strlen(v[1]), true) && text(v[5], strlen(v[5]), true) && add(r, p, e);
}

static bool object(Report *r, const Policy *p, yyjson_val *obj) {
    if (yyjson_obj_size(obj) != 6) return false;
    Event e = {0};
    unsigned seen = 0;
    size_t i, n;
    yyjson_val *k, *v;
    yyjson_obj_foreach(obj, i, n, k, v) {
        if (yyjson_is_uint(v)) {
            uint64_t x = yyjson_get_uint(v);
            if (yyjson_equals_str(k, "service")) { e.service = x; seen |= 1; }
            else if (yyjson_equals_str(k, "status")) { e.status = x; seen |= 2; }
            else if (yyjson_equals_str(k, "latency_ms")) { e.latency = x; seen |= 4; }
            else if (yyjson_equals_str(k, "bytes")) { e.bytes = x; seen |= 8; }
            else return false;
        } else {
            const char *s = yyjson_get_str(v);
            if (!s || !text(s, yyjson_get_len(v), false)) return false;
            if (yyjson_equals_str(k, "region")) { e.region = s; seen |= 16; }
            else if (yyjson_equals_str(k, "note")) { e.note = s; seen |= 32; }
            else return false;
        }
    }
    return seen == 63 && add(r, p, e);
}

static bool json(Report *r, const Policy *p, char *src, size_t n) {
    unsigned char storage[LIMIT * 12 + 512];
    yyjson_alc pool;
    if (!yyjson_alc_pool_init(&pool, storage, sizeof storage)) exit(1);
    yyjson_doc *doc = yyjson_read_opts(src, n, YYJSON_READ_INSITU, &pool, NULL);
    if (!doc) return false;
    bool ok = object(r, p, yyjson_doc_get_root(doc));
    yyjson_doc_free(doc);
    return ok;
}

// One physical line per record. A long row cannot consume its successor.
static bool scan(Report *r, const Policy *p, const char *path, bool is_csv) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    char block[65536], line[LIMIT + 1 + YYJSON_PADDING_SIZE];
    bool first = is_csv, good = true;
    size_t used = 0;
    for (;;) {
        size_t n = fread(block, 1, sizeof block, f);
        size_t pos = 0;
        if (!n && (!used || ferror(f))) break;
        do {
            char *lf = memchr(block + pos, '\n', n - pos);
            size_t len = lf ? (size_t)(lf - block) - pos : n - pos;
            if (used + len <= LIMIT + 1) {
                memcpy(line + used, block + pos, len);
                used += len;
            } else used = LIMIT + 2;
            if (!lf && n) break;
            if (lf && used && used <= LIMIT + 1 && line[used - 1] == '\r') used--;
            bool ok = used <= LIMIT && !memchr(line, 0, used);
            if (ok) memset(line + used, 0, YYJSON_PADDING_SIZE);
            if (first) {
                if (!ok || strcmp(line, header)) { good = false; break; }
                first = false;
            } else {
                r->rows++;
                if (!ok || !(is_csv ? csv(r, p, line) : json(r, p, line, used))) r->invalid++;
            }
            used = 0;
            pos += len + 1;
        } while (pos < n);
        if (!good || !n) break;
    }
    good = good && !first && !ferror(f);
    fclose(f);
    return good;
}

static void escape(const char *s, bool html) {
    for (; *s; s++) {
        if (html) {
            switch (*s) {
                case '&': fputs("&amp;", stdout); continue;
                case '<': fputs("&lt;", stdout); continue;
                case '>': fputs("&gt;", stdout); continue;
                case '"': fputs("&quot;", stdout); continue;
                case '\'': fputs("&#39;", stdout); continue;
            }
        } else if (*s == '"' || *s == '\\') putchar('\\');
        putchar(*s);
    }
}

static void output(const Report *r, const Policy *p) {
    fputs("{\"title\":\"", stdout);
    escape(p->title, false);
    printf("\",\"rows\":%" PRIu64 ",\"invalid\":%" PRIu64 ",\"selected\":%" PRIu64 ",\"services\":[",
           r->rows, r->invalid, r->selected);
    for (size_t i = 0; i < r->len; i++) {
        const Group *g = &r->groups[i];
        if (i) putchar(',');
        printf("{\"service\":%" PRIu64 ",\"hits\":%" PRIu64 ",\"bytes\":%" PRIu64
               ",\"worst_ms\":%" PRIu64 ",\"note\":\"", g->service, g->hits, g->bytes, g->worst);
        escape(g->note, false);
        fputs("\"}", stdout);
    }
    fputs("]}\n<table><caption>", stdout);
    escape(p->title, true);
    fputs("</caption>", stdout);
    for (size_t i = 0; i < r->len; i++) {
        const Group *g = &r->groups[i];
        printf("<tr><td>%" PRIu64 "</td><td>%" PRIu64 "</td><td>%" PRIu64
               "</td><td>%" PRIu64 "</td><td>", g->service, g->hits, g->bytes, g->worst);
        escape(g->note, true);
        fputs("</td></tr>", stdout);
    }
    puts("</table>");
}

static int by_service(const void *a, const void *b) {
    uint64_t left = ((const Group *)a)->service, right = ((const Group *)b)->service;
    return (left > right) - (left < right);
}

int main(int argc, char **argv) {
    if (argc != 5 || strcmp(argv[1], "keyed")) return 2;
    Report r = {0};
    Policy p;
    if (!setlocale(LC_CTYPE, "C.UTF-8") || !policy(argv[2], &p)) return 1;
    if (getrandom(r.seed, sizeof r.seed, 0) != (ssize_t)sizeof r.seed) return 1;
    bool ok = scan(&r, &p, argv[3], true) && scan(&r, &p, argv[4], false);
    if (ok && r.len > 1) qsort(r.groups, r.len, sizeof(Group), by_service);
    if (ok) output(&r, &p);
    for (size_t i = 0; i < r.len; i++) free(r.groups[i].note);
    free(r.groups);
    free(r.slots);
    return ok && !ferror(stdout) && !fflush(stdout) ? 0 : 1;
}
