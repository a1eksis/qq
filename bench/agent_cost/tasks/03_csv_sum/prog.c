#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char DATA[] =
    "101,east,420,ok\n102,west,150,skip\n103,north,bad,ok\n104,south,890,ok\n"
    "105,east,305,ok\n106,west,75,err\n107,north,1250,ok\n108,south,,ok\n"
    "109,east,640,ok\n110,west,95,ok\n";

static bool parse_u(const char *s, size_t n, uint64_t *out) {
    if (n == 0) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char b = (unsigned char)s[i];
        if (b < '0' || b > '9') return false;
        v = v * 10 + (uint64_t)(b - '0');
    }
    *out = v;
    return true;
}

static void parse_csv(const char *src, size_t n, uint64_t *sum, uint64_t *ok) {
    uint64_t s = 0, c = 0;
    size_t i = 0;
    while (i < n) {
        size_t st = i;
        while (i < n && src[i] != '\n') i++;
        const char *line = src + st;
        size_t len = i - st;
        if (i < n) i++;
        size_t c1 = 0; while (c1 < len && line[c1] != ',') c1++;
        if (c1 >= len) continue;
        size_t c2 = c1 + 1; while (c2 < len && line[c2] != ',') c2++;
        if (c2 >= len) continue;
        size_t c3 = c2 + 1; while (c3 < len && line[c3] != ',') c3++;
        if (c3 >= len) continue;
        size_t slen = len - (c3 + 1);
        if (slen == 2 && memcmp(line + c3 + 1, "ok", 2) == 0) {
            uint64_t v = 0;
            if (parse_u(line + c2 + 1, c3 - (c2 + 1), &v)) {
                s += v;
                c++;
            }
        }
    }
    *sum = s;
    *ok = c;
}

int main(void) {
    uint64_t total = 0, count = 0;
    size_t n = sizeof(DATA) - 1;
    for (int k = 0; k < 40000; k++) {
        uint64_t s = 0, ok = 0;
        parse_csv(DATA, n, &s, &ok);
        total += s;
        count += ok;
    }
    printf("%llu\n", (unsigned long long)(total * 1000 + count));
    return 0;
}
