#include <stdint.h>
#include "simple_system_common.h"

extern uint32_t aes32_raw_rs2_test(void);

int main(void)
{
uint32_t actual;
uint32_t expected = 0xB1A159F8;

puts("\nAES32 RAW rs2 dependency test\n");

actual = aes32_raw_rs2_test();

puts("Expected: ");
puthex(expected);

puts("Actual: ");
puthex(actual);

if (actual == expected) {
puts("\nAES32 RAW rs2 TEST PASSED\n");
} else {
puts("\nAES32 RAW rs2 TEST FAILED\n");
}

sim_halt();
return 0;
}