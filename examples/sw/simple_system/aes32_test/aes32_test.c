#include <stdint.h>
#include "simple_system_common.h"

extern uint32_t aes32esi_test(uint32_t, uint32_t, uint32_t);
extern uint32_t aes32esmi_test(uint32_t, uint32_t, uint32_t);
extern uint32_t aes32dsi_test(uint32_t, uint32_t, uint32_t);
extern uint32_t aes32dsmi_test(uint32_t, uint32_t, uint32_t);

static int passed = 0;
static int total = 0;

static void check(const char *name, uint32_t actual,
                  uint32_t expected) {
    total++;

    if (actual == expected) {
        passed++;
    } else {
        puts(name);
        puts(" actual:   ");
        puthex(actual);
        puts(" expected: ");
        puthex(expected);
        puts(" FAIL\n");
    }
}

static uint32_t expected_value(uint32_t op, uint32_t bs) {
    switch (op) {
    case 0:
        switch (bs) {
        case 0: return 0x1234567C;
        case 1: return 0x1234E178;
        case 2: return 0x12FE5678;
        default: return 0x71345678;
        }
    case 1:
        switch (bs) {
        case 0: return 0x1E305270;
        case 1: return 0xA58323BA;
        case 2: return 0xD8BB13B2;
        default: return 0xD491351B;
        }
    case 2:
        switch (bs) {
        case 0: return 0x12345670;
        case 1: return 0x12340278;
        case 2: return 0x12485678;
        default: return 0x40345678;
        }
    default:
        switch (bs) {
        case 0: return 0x4A5C1E08;
        case 1: return 0x9BF62312;
        case 2: return 0xA3EA1F22;
        default: return 0x4364F18C;
        }
    }
}

static uint32_t run_aes(uint32_t op, uint32_t a,
                        uint32_t b, uint32_t bs) {
    switch (op) {
    case 0: return aes32esi_test(a, b, bs);
    case 1: return aes32esmi_test(a, b, bs);
    case 2: return aes32dsi_test(a, b, bs);
    default: return aes32dsmi_test(a, b, bs);
    }
}

static const char *op_name(uint32_t op) {
    switch (op) {
    case 0: return "AES32ESI";
    case 1: return "AES32ESMI";
    case 2: return "AES32DSI";
    default: return "AES32DSMI";
    }
}

int main(void) {
    uint32_t op, bs;
    uint32_t expected;


    puts("\nAES32 all-byte-selector test\n");

    for (op = 0; op < 4; op++) {
        for (bs = 0; bs < 4; bs++) {
            expected = expected_value(op, bs);

            check(op_name(op),
                  run_aes(op, 0x12345678, 0x00102030, bs),
                  expected);

            check(op_name(op),
                  run_aes(op, 0, 0x00102030, bs),
                  expected ^ 0x12345678);
        }
    }

    puts("\nTests passed: ");
    puthex((uint32_t)passed);
    puts(" / ");
    puthex((uint32_t)total);
    puts("\n");

    if (passed == total)
        puts("ALL TESTS PASSED\n");
    else
        puts("TEST FAILURE\n");

    sim_halt();
    return 0;
}
