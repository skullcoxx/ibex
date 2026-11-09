#include <stdint.h>
#include "simple_system_common.h"

extern uint32_t aes32_raw_test(void);

int main(void)
{
uint32_t actual;
uint32_t expected = 0xA58323BE;

puts("\nAES32 RAW dependency test\n");

actual = aes32_raw_test();

puts("Expected: ");
puthex(expected);

puts("Actual: ");
puthex(actual);

if (actual == expected) {
puts("\nAES32 RAW TEST PASSED\n");
} else {
puts("\nAES32 RAW TEST FAILED\n");
}

sim_halt();
return 0;
}