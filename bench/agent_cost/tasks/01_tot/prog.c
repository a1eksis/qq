#include <stdint.h>
#include <stdio.h>

static double tot(double p, double q, double r) {
    double s = p * q;
    double t = s * r;
    return s + t;
}

static uint64_t run(uint64_t n) {
    double acc = 0.0;
    for (uint64_t i = 0; i < n; i++) {
        double p = 1.0 + (double)(i % 100) * 0.25;
        double q = 1.0 + (double)(i % 7);
        acc += tot(p, q, 0.0625);
    }
    return (uint64_t)(acc * 64.0);
}

int main(void) {
    printf("%llu\n", (unsigned long long)run(2000000));
    return 0;
}
