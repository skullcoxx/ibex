#include <stdint.h>
#include "simple_system_common.h"
#include "aes32_directed_vectors.h"

extern uint32_t aes32esi_test(uint32_t, uint32_t, uint32_t);
extern uint32_t aes32esmi_test(uint32_t, uint32_t, uint32_t);
extern uint32_t aes32dsi_test(uint32_t, uint32_t, uint32_t);
extern uint32_t aes32dsmi_test(uint32_t, uint32_t, uint32_t);

static uint32_t run_aes(const aes32_directed_vector_t *v)
{
    switch (v->op) {
    case 0:
        return aes32esi_test(v->rs1, v->rs2, v->bs);
    case 1:
        return aes32esmi_test(v->rs1, v->rs2, v->bs);
    case 2:
        return aes32dsi_test(v->rs1, v->rs2, v->bs);
    default:
        return aes32dsmi_test(v->rs1, v->rs2, v->bs);
    }
}

int main(void)
{
    uint32_t i;
    uint32_t passed = 0;
    uint32_t failed = 0;
    uint32_t actual;

    puts("\nAES32 directed corner-case verification\n");

    for (i = 0; i < AES32_DIRECTED_VECTOR_COUNT; i++) {
        actual = run_aes(&aes32_directed_vectors[i]);

        if (actual == aes32_directed_vectors[i].expected) {
            passed++;
        } else {
            failed++;

            puts("FAIL vector: ");
            puthex(i);
            puts(" op: ");
            puthex(aes32_directed_vectors[i].op);
            puts(" bs: ");
            puthex(aes32_directed_vectors[i].bs);
            puts(" actual: ");
            puthex(actual);
            puts(" expected: ");
            puthex(aes32_directed_vectors[i].expected);
            puts("\n");
        }
    }

    puts("Passed: ");
    puthex(passed);
    puts("\nFailed: ");
    puthex(failed);
    puts("\n");

    if (failed == 0)
        puts("ALL DIRECTED TESTS PASSED\n");
    else
        puts("DIRECTED TEST FAILURE\n");

    sim_halt();
    return 0;
}
