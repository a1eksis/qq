#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char DATA[] =
    "{\"id\":1,\"kind\":\"job\",\"cost\":175,\"ok\":true}\n"
    "{\"id\":2,\"kind\":\"job\",\"cost\":400,\"ok\":false}\n"
    "{\"ok\":true,\"id\":3,\"cost\":250,\"kind\":\"io\"}\n"
    "{\"id\":4,\"cost\":90,\"kind\":\"net\",\"ok\":true}\n"
    "{\"id\":5,\"kind\":\"job\",\"ok\":false,\"cost\":999}\n"
    "{\"kind\":\"cpu\",\"cost\":610,\"ok\":true,\"id\":6}\n"
    "{\"id\":7,\"kind\":\"job\",\"cost\":0,\"ok\":true}\n"
    "{\"ok\":true,\"cost\":315,\"id\":8,\"kind\":\"db\"}\n";

static void extract(const char *src, size_t n, uint64_t *sum, uint64_t *hits) {
    uint64_t s = 0, h = 0;
    size_t i = 0;
    while (i < n) {
        size_t st = i;
        while (i < n && src[i] != '\n') i++;
        const char *line = src + st;
        size_t m = i - st;
        if (i < n) i++;
        uint64_t cost = 0;
        bool ok = false;
        size_t j = 0;
        while (j < m) {
            if (line[j] != '"') { j++; continue; }
            size_t k0 = ++j;
            while (j < m && line[j] != '"') j++;
            const char *key = line + k0;
            size_t klen = j - k0;
            if (j < m) j++;
            while (j < m && line[j] != ':') j++;
            if (j < m) j++;
            if (j < m && line[j] == '"') {
                j++;
                while (j < m && line[j] != '"') j++;
                if (j < m) j++;
            } else if (klen == 4 && memcmp(key, "cost", 4) == 0) {
                uint64_t v = 0;
                while (j < m && line[j] >= '0' && line[j] <= '9') {
                    v = v * 10 + (uint64_t)(line[j] - '0');
                    j++;
                }
                cost = v;
            } else if (klen == 2 && memcmp(key, "ok", 2) == 0) {
                ok = (j + 4 <= m && memcmp(line + j, "true", 4) == 0);
                while (j < m && line[j] != ',' && line[j] != '}') j++;
            } else {
                while (j < m && line[j] != ',' && line[j] != '}') j++;
            }
        }
        if (ok) { s += cost; h++; }
    }
    *sum = s;
    *hits = h;
}

int main(void) {
    uint64_t total = 0, hits = 0;
    size_t n = sizeof(DATA) - 1;
    for (int k = 0; k < 40000; k++) {
        uint64_t s = 0, h = 0;
        extract(DATA, n, &s, &h);
        total += s;
        hits += h;
    }
    printf("%llu\n", (unsigned long long)(total * 1000 + hits));
    return 0;
}
