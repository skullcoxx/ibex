// End-to-end test of the Boolean-masking ISE (mask / unmask / remask / not / xor)
// running on the Ibex simple system with the LFSR random source.
#include <stdint.h>
#include "simple_system_common.h"

extern uint32_t mask_unmask_test(uint32_t x);
extern uint32_t mask_xor_test(uint32_t x, uint32_t y);
extern uint32_t mask_not_test(uint32_t x);
extern void     mask_shares_test(uint32_t x, uint32_t *s);
extern void     mask_remask_shares_test(uint32_t x, uint32_t *s);
extern uint32_t plain_xor_test(uint32_t x, uint32_t y);

static uint32_t rng_state = 0x1234ABCDu;
static uint32_t xorshift32(void) {
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 17;
  rng_state ^= rng_state << 5;
  return rng_state;
}

static uint32_t failures = 0;
static uint32_t checks = 0;

static void check(int ok, const char *what, uint32_t a, uint32_t b) {
  checks++;
  if (!ok) {
    failures++;
    if (failures <= 10) {
      puts("FAIL: "); puts(what);
      puts("  a="); puthex(a); puts(" b="); puthex(b); puts("\n");
    }
  }
}

static uint32_t read_mcycle(void) {
  uint32_t v;
  asm volatile("csrr %0, 0xb00" : "=r"(v));  // mcycle
  return v;
}

static void test_value(uint32_t x, uint32_t y) {
  uint32_t s[4], t[2];

  check(mask_unmask_test(x) == x, "unmask(mask(x)) != x", x, 0);
  check(mask_xor_test(x, y) == (x ^ y), "xor", x, y);
  check(mask_not_test(x) == ~x, "not", x, 0);

  mask_shares_test(x, s);
  check((s[0] ^ s[1]) == x, "share0^share1 != x", s[0], s[1]);
  check(s[0] != x, "share0 equals plaintext", s[0], x);

  mask_shares_test(x, t);                    // fresh mask of the same value
  check(t[1] != s[1], "mask not fresh between calls", t[1], s[1]);

  mask_remask_shares_test(x, s);
  check((s[2] ^ s[3]) == x, "remask changed the value", s[2], s[3]);
  check(s[2] != s[0], "remask did not change share0", s[2], s[0]);
}

int main(void) {
  static const uint32_t corner[] = {0x00000000u, 0xFFFFFFFFu, 0x80000000u,
                                    0x00000001u, 0xAAAAAAAAu, 0x55555555u};
  unsigned i;

  puts("\nBoolean masking ISE end-to-end test\n");

  for (i = 0; i < sizeof(corner) / sizeof(corner[0]); i++)
    test_value(corner[i], corner[(i + 1) % (sizeof(corner) / sizeof(corner[0]))]);
  for (i = 0; i < 64; i++)
    test_value(xorshift32(), xorshift32());

  // Cycle counts (include call overhead): masked 2-input xor vs plain xor.
  {
    uint32_t t0, t1, t2, acc = 0;
    pcount_reset();
    pcount_enable(1);
    t0 = read_mcycle();
    for (i = 0; i < 32; i++) acc ^= mask_xor_test(i, i + 7);
    t1 = read_mcycle();
    for (i = 0; i < 32; i++) acc ^= plain_xor_test(i, i + 7);
    t2 = read_mcycle();
    pcount_enable(0);
    puts("cycles per masked-xor sequence (mask,mask,xor,unmask + call): ");
    puthex((t1 - t0) / 32);
    puts("\ncycles per plain xor call: ");
    puthex((t2 - t1) / 32);
    puts("\n");
    check(acc == acc, "keep acc", acc, 0);
  }

  puts("checks: "); puthex(checks);
  puts(" failures: "); puthex(failures); puts("\n");
  puts(failures == 0 ? "TEST PASSED\n" : "TEST FAILED\n");
  sim_halt();
  return failures != 0;
}
