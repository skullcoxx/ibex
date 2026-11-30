// ISA-masked AES-128 baseline: the same two-share Boolean masking as mask_aes.h, but using ONLY base
// RISC-V instructions (plus rbgsamp for random words). SubBytes is the Rivain-Prouff x^254 chain with
// table-based GF(2^8) arithmetic (log / extended exp / square / power-16 tables); the affine map is
// done with ALU instructions. Linear layers are the same code as the ISE kernel, except that xtime
// uses SWAR shifts instead of faff. Functional prototype: no first-order security claim is made.
#ifndef MASK_AES_ISA_H
#define MASK_AES_ISA_H
#include <stdint.h>
#include "mask_aes.h"

extern uint32_t mask_rbg_test(void);

#pragma GCC push_options
#pragma GCC optimize ("O3,unroll-loops,no-tree-loop-distribute-patterns")

static uint8_t T_LOG[256], T_EXP[512], T_SQ[256], T_P16[256];

static uint8_t isa_gf_mul_slow(uint8_t a, uint8_t b) {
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

// Table construction (done once at start-up, not counted in the cycle figures).
static void isa_tables_init(void) {
  uint8_t x = 1;
  for (int i = 0; i < 255; i++) { T_EXP[i] = x; T_LOG[x] = (uint8_t)i; x = isa_gf_mul_slow(x, 3); }
  for (int i = 255; i < 512; i++) T_EXP[i] = T_EXP[i - 255];
  T_LOG[0] = 0;
  for (int i = 0; i < 256; i++) {
    uint8_t s = isa_gf_mul_slow((uint8_t)i, (uint8_t)i);
    T_SQ[i] = s;
    uint8_t q = s;
    for (int k = 0; k < 3; k++) q = isa_gf_mul_slow(q, q);   // (i^2)^(2^3) = i^16
    T_P16[i] = q;
  }
}

// Branch-free table multiplication: 0 if either operand is 0.
static inline uint8_t tmul(uint8_t a, uint8_t b) {
  uint32_t nz = (uint32_t)(a != 0) & (uint32_t)(b != 0);
  return (uint8_t)(T_EXP[(uint32_t)T_LOG[a] + (uint32_t)T_LOG[b]] & (0u - nz));
}

// Two-share secure multiplication (Rivain-Prouff / ISW), t = one fresh random byte.
static inline void secmult(uint8_t a0, uint8_t a1, uint8_t b0, uint8_t b1, uint8_t t,
                           uint8_t *c0, uint8_t *c1) {
  *c0 = (uint8_t)(tmul(a0, b0) ^ t);
  *c1 = (uint8_t)(((t ^ tmul(a0, b1)) ^ tmul(a1, b0)) ^ tmul(a1, b1));
}

static inline uint8_t aes_affine_byte(uint8_t x) {
  uint32_t a2 = (uint32_t)x | ((uint32_t)x << 8);          // x rotated by k = (a2 >> (8 - k)) & 0xFF
  return (uint8_t)(x ^ (a2 >> 7) ^ (a2 >> 6) ^ (a2 >> 5) ^ (a2 >> 4));
}

static void isa_sbox_byte(uint8_t x0, uint8_t x1, uint8_t *y0, uint8_t *y1) {
  uint32_t ra = mask_rbg_test(), rb = mask_rbg_test();      // 6 fresh random bytes per S-box
  uint8_t rnd[6] = {(uint8_t)ra, (uint8_t)(ra >> 8), (uint8_t)(ra >> 16), (uint8_t)(ra >> 24),
                    (uint8_t)rb, (uint8_t)(rb >> 8)};
  uint8_t z0 = T_SQ[x0] ^ rnd[0], z1 = T_SQ[x1] ^ rnd[0];   // x^2, refreshed
  uint8_t w0, w1, a0, a1, v0, v1, r0, r1;
  secmult(z0, z1, x0, x1, rnd[1], &w0, &w1);                 // x^3
  uint8_t t0 = T_SQ[T_SQ[w0]] ^ rnd[2], t1 = T_SQ[T_SQ[w1]] ^ rnd[2];   // x^12, refreshed
  secmult(t0, t1, w0, w1, rnd[3], &a0, &a1);                 // x^15
  uint8_t u0 = T_P16[a0], u1 = T_P16[a1];                    // x^240
  secmult(u0, u1, t0, t1, rnd[4], &v0, &v1);                 // x^252
  secmult(v0, v1, z0, z1, rnd[5], &r0, &r1);                 // x^254
  *y0 = (uint8_t)(aes_affine_byte(r0) ^ 0x63);               // constant into share 0 only
  *y1 = aes_affine_byte(r1);
}

// S-box on the 4 bytes held as shares p[0], p[1] (same interface as masked_sbox_pair).
static void isa_sbox_pair(uint32_t *p) {
  uint32_t o0 = 0, o1 = 0;
  for (int l = 0; l < 4; l++) {
    uint8_t y0, y1;
    isa_sbox_byte((uint8_t)(p[0] >> (8 * l)), (uint8_t)(p[1] >> (8 * l)), &y0, &y1);
    o0 |= (uint32_t)y0 << (8 * l);
    o1 |= (uint32_t)y1 << (8 * l);
  }
  p[0] = o0; p[1] = o1;
}

static inline void isa_mask_word(uint32_t x, uint32_t *s) {
  uint32_t r = mask_rbg_test();
  s[0] = x ^ r; s[1] = r;
}

static inline uint32_t xtime_swar(uint32_t x) {
  return ((x & 0x7F7F7F7Fu) << 1) ^ (((x >> 7) & 0x01010101u) * 0x1Bu);
}

static void aes128_isa_key_expand(const uint8_t key[16], uint32_t rk[11][4][2]) {
  for (int c = 0; c < 4; c++) isa_mask_word(load_le32(key + 4 * c), rk[0][c]);
  for (int r = 1; r <= 10; r++) {
    uint32_t g[2];
    g[0] = ror32w(rk[r - 1][3][0], 8);
    g[1] = ror32w(rk[r - 1][3][1], 8);
    isa_sbox_pair(g);
    g[0] ^= AES_RCON[r - 1];
    for (int c = 0; c < 4; c++)
      for (int sh = 0; sh < 2; sh++)
        rk[r][c][sh] = rk[r - 1][c][sh] ^ (c == 0 ? g[sh] : rk[r][c - 1][sh]);
  }
}

static void aes_sub_bytes_isa(uint32_t st[4][2]) {
  for (int c = 0; c < 4; c++) isa_sbox_pair(st[c]);
}

static void aes_mix_columns_isa(uint32_t st[4][2]) {
  for (int c = 0; c < 4; c++) {
    for (int sh = 0; sh < 2; sh++) {
      uint32_t a = st[c][sh], b = ror32w(a, 8), cc = ror32w(a, 16), d = ror32w(a, 24);
      st[c][sh] = xtime_swar(a ^ b) ^ b ^ cc ^ d;
    }
  }
}

static void aes128_isa_encrypt_block(const uint32_t rk[11][4][2], const uint8_t pt[16], uint8_t ct[16]) {
  uint32_t st[4][2];
  for (int c = 0; c < 4; c++) isa_mask_word(load_le32(pt + 4 * c), st[c]);
  aes_add_rk(st, rk[0]);
  for (int r = 1; r <= 9; r++) {
    aes_sub_bytes_isa(st);
    aes_shift_rows(st);
    aes_mix_columns_isa(st);
    aes_add_rk(st, rk[r]);
  }
  aes_sub_bytes_isa(st);
  aes_shift_rows(st);
  aes_add_rk(st, rk[10]);
  for (int c = 0; c < 4; c++) store_le32(ct + 4 * c, st[c][0] ^ st[c][1]);
}
#pragma GCC pop_options
#endif
