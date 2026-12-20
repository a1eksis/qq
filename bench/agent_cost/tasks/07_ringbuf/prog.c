#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

enum { CAP = 256, MASK = 255 };

typedef struct {
    uint32_t data[CAP];
    uint64_t head, tail, len;
} Ring;

static bool ring_push(Ring *r, uint32_t v) {
    if (r->len >= CAP) return false;
    r->data[r->tail] = v;
    r->tail = (r->tail + 1) & MASK;
    r->len++;
    return true;
}

static bool ring_pop(Ring *r, uint32_t *out) {
    if (r->len == 0) return false;
    *out = r->data[r->head];
    r->head = (r->head + 1) & MASK;
    r->len--;
    return true;
}

static uint64_t run_ring(uint64_t n) {
    Ring r = {0};
    uint64_t acc = 0;
    for (uint64_t i = 0; i < n; i++) {
        uint32_t v = (uint32_t)((i * 2654435761ULL) & 0xffffffffULL);
        if (!ring_push(&r, v)) {
            uint32_t x = 0;
            if (ring_pop(&r, &x)) acc = (acc * 31ULL) ^ (uint64_t)x;
            ring_push(&r, v);
        }
        if ((i & 1) == 1) {
            uint32_t x = 0;
            if (ring_pop(&r, &x)) acc = (acc * 31ULL) ^ (uint64_t)x;
        }
    }
    return acc ^ r.len;
}

int main(void) {
    printf("%llu\n", (unsigned long long)run_ring(1000000ULL));
    return 0;
}
