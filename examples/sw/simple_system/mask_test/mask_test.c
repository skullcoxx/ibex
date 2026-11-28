// End-to-end test of the Boolean-masking ISE (mask / unmask / remask / not / xor / and / ior / shifts / rotate / rbgsamp)
// running on the Ibex simple system with the LFSR random source.
#include <stdint.h>
#include "simple_system_common.h"

extern uint32_t mask_unmask_test(uint32_t x);
extern uint32_t mask_xor_test(uint32_t x, uint32_t y);
extern uint32_t mask_not_test(uint32_t x);
extern void     mask_shares_test(uint32_t x, uint32_t *s);
extern void     mask_remask_shares_test(uint32_t x, uint32_t *s);
extern uint32_t plain_xor_test(uint32_t x, uint32_t y);
extern uint32_t mask_and_test(uint32_t x, uint32_t y);
extern uint32_t mask_ior_test(uint32_t x, uint32_t y);
extern uint32_t mask_rbg_test(void);
extern uint32_t mask_fsqr_test(uint32_t x);
extern uint32_t mask_fmul_test(uint32_t x, uint32_t y);
extern uint32_t mask_faff_test(uint32_t x, uint32_t m0, uint32_t m1);
extern uint32_t mask_sbox_test(uint32_t x);

// ---- software references (AES field, polynomial 0x11B) ----
static uint8_t gf_mul_ref(uint8_t a, uint8_t b) {
  uint8_t p = 0;
  for (int i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    uint8_t hi = a & 0x80;
    a <<= 1;
    if (hi) a ^= 0x1B;
    b >>= 1;
  }
  return p;
}
static uint8_t gf_inv_ref(uint8_t x) {            // x^254 (0 maps to 0)
  uint8_t r = 1, base = x;
  for (int e = 254; e; e >>= 1) { if (e & 1) r = gf_mul_ref(r, base); base = gf_mul_ref(base, base); }
  return r;
}
static uint8_t aes_affine_lin(uint8_t b) {        // linear part of the AES affine map
  uint8_t r = 0;
  for (int k = 0; k < 5; k++) r ^= (uint8_t)((b << k) | (b >> (8 - k)));
  return r;
}
static uint8_t sbox_ref(uint8_t x) { return aes_affine_lin(gf_inv_ref(x)) ^ 0x63; }
static uint32_t lanes_map1(uint32_t x, uint8_t (*f)(uint8_t)) {
  uint32_t r = 0;
  for (int l = 0; l < 4; l++) r |= (uint32_t)f((x >> (8 * l)) & 0xFF) << (8 * l);
  return r;
}
static uint8_t sq_ref(uint8_t a) { return gf_mul_ref(a, a); }

#define DECL_SHIFT(n) \
  extern uint32_t mask_sll_##n(uint32_t); \
  extern uint32_t mask_srl_##n(uint32_t); \
  extern uint32_t mask_ror_##n(uint32_t);
DECL_SHIFT(0) DECL_SHIFT(1) DECL_SHIFT(7) DECL_SHIFT(13) DECL_SHIFT(31)

typedef uint32_t (*unary_fn)(uint32_t);
static const unsigned shift_amounts[] = {0, 1, 7, 13, 31};
static const unary_fn sll_fns[] = {mask_sll_0, mask_sll_1, mask_sll_7, mask_sll_13, mask_sll_31};
static const unary_fn srl_fns[] = {mask_srl_0, mask_srl_1, mask_srl_7, mask_srl_13, mask_srl_31};
static const unary_fn ror_fns[] = {mask_ror_0, mask_ror_1, mask_ror_7, mask_ror_13, mask_ror_31};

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

  check(mask_and_test(x, y) == (x & y), "and", x, y);
  check(mask_ior_test(x, y) == (x | y), "ior", x, y);

  for (unsigned k = 0; k < sizeof(shift_amounts) / sizeof(shift_amounts[0]); k++) {
    unsigned n = shift_amounts[k];
    check(sll_fns[k](x) == (x << n), "sll", x, n);
    check(srl_fns[k](x) == (x >> n), "srl", x, n);
    check(ror_fns[k](x) == ((x >> n) | (x << ((32u - n) & 31u))), "ror", x, n);
  }
}

static void test_fclass(void) {
  // Reference sanity: well-known AES S-box values.
  check(sbox_ref(0x00) == 0x63 && sbox_ref(0x01) == 0x7C && sbox_ref(0x53) == 0xED,
        "reference s-box self-check", sbox_ref(0x00), sbox_ref(0x53));

  for (unsigned i = 0; i < 48; i++) {
    uint32_t x = xorshift32(), y = xorshift32(), want = 0, aff = 0;
    for (int l = 0; l < 4; l++) {
      want |= (uint32_t)gf_mul_ref((x >> (8 * l)) & 0xFF, (y >> (8 * l)) & 0xFF) << (8 * l);
      aff  |= (uint32_t)aes_affine_lin((x >> (8 * l)) & 0xFF) << (8 * l);
    }
    check(mask_fsqr_test(x) == lanes_map1(x, sq_ref), "fsqr", x, 0);
    check(mask_fmul_test(x, y) == want, "fmul", x, y);
    check(mask_faff_test(x, 0xF87C3E1Fu, 0x8FC7E3F1u) == aff, "faff (AES matrix)", x, 0);
  }

  // Masked AES S-box, all 256 byte values, four different byte-lane patterns.
  for (unsigned v = 0; v < 256; v++) {
    uint32_t x = v | (((v * 7 + 3) & 0xFF) << 8) | ((v ^ 0xA5) << 16) | ((255 - v) << 24);
    check(mask_sbox_test(x) == lanes_map1(x, sbox_ref), "masked sbox", x, mask_sbox_test(x));
  }

  // Cost of one 4-byte masked S-box call (includes call overhead).
  {
    uint32_t t0, t1, acc = 0;
    t0 = read_mcycle();
    for (unsigned i = 0; i < 8; i++) acc ^= mask_sbox_test(0x01020304u + i);
    t1 = read_mcycle();
    puts("cycles per masked 4-byte S-box call: ");
    puthex((t1 - t0) / 8);
    puts("\n");
    if (acc == 0xFFFFFFFFu) puts(" ");
  }
}

int main(void) {
  static const uint32_t corner[] = {0x00000000u, 0xFFFFFFFFu, 0x80000000u,
                                    0x00000001u, 0xAAAAAAAAu, 0x55555555u};
  unsigned i;

  puts("\nBoolean masking ISE end-to-end test\n");

  {
    uint32_t r0 = mask_rbg_test(), r1 = mask_rbg_test(), r2 = mask_rbg_test();
    check(r0 != r1 && r1 != r2 && r0 != 0, "rbgsamp returns fresh words", r0, r1);
  }

  for (i = 0; i < sizeof(corner) / sizeof(corner[0]); i++)
    test_value(corner[i], corner[(i + 1) % (sizeof(corner) / sizeof(corner[0]))]);
  for (i = 0; i < 64; i++)
    test_value(xorshift32(), xorshift32());

  test_fclass();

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
    if (acc == 0xFFFFFFFFu) puts(" ");  // keep acc live
  }

  puts("checks: "); puthex(checks);
  puts(" failures: "); puthex(failures); puts("\n");
  puts(failures == 0 ? "TEST PASSED\n" : "TEST FAILED\n");
  sim_halt();
  return failures != 0;
}
