#include <stdint.h>
#include <stdio.h>

static uint32_t table[256];

static void init_table(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) {
            c = (c & 1) ? (0xedb88320U ^ (c >> 1)) : (c >> 1);
        }
        table[i] = c;
    }
}

static uint32_t crc_update(uint32_t c, const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        c = table[(c ^ buf[i]) & 0xff] ^ (c >> 8);
    }
    return c;
}

int main(void) {
    init_table();
    uint8_t buf[4096];
    for (int i = 0; i < 4096; i++) buf[i] = (uint8_t)((i * 37 + 17) & 255);
    uint32_t c = 0xffffffffU;
    for (int r = 0; r < 1024; r++) c = crc_update(c, buf, 4096);
    printf("%u\n", c ^ 0xffffffffU);
    return 0;
}
