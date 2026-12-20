#include <stdint.h>
#include <stdio.h>

static const uint64_t MOD = 1000000007ULL;

static uint64_t fib_sum(uint64_t n) {
    uint64_t a = 0, b = 1, total = 0;
    for (uint64_t i = 0; i < n; i++) {
        total += a;
        if (total >= MOD) total -= MOD;
        uint64_t c = a + b;
        if (c >= MOD) c -= MOD;
        a = b;
        b = c;
    }
    return total;
}

int main(void) {
    uint64_t ans = 0;
    for (uint64_t k = 0; k < 10; k++) {
        ans = (ans + fib_sum(1000000ULL + k)) % MOD;
    }
    printf("%llu\n", (unsigned long long)ans);
    return 0;
}
