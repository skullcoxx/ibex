// Masked AES-128 encryption on the Boolean-masking ISE (mask / unmask / fsqr / fmul / faff).
// State and round keys are kept as two Boolean shares in column-packed 32-bit words
// (byte lane r of word c = state row r, column c). Linear layers (AddRoundKey, ShiftRows,
// MixColumns rotations and XORs, key-schedule XORs) are applied to each share separately
// with the base ISA; SubBytes uses the masked S-box and xtime uses faff.
// Functional prototype: no first-order security claim is made.
#ifndef MASK_AES_H
#define MASK_AES_H
#include <stdint.h>

// The linear layers are small loops over 4 columns x 2 shares; unrolling them removes most of the
// loop and index overhead that -Os leaves in.
#pragma GCC push_options
#pragma GCC optimize ("O3,unroll-loops,no-tree-loop-distribute-patterns")

extern void     mask_shares_test(uint32_t x, uint32_t *s);
extern void     masked_sbox_pair(uint32_t *p);
extern void     masked_xtime_pair(uint32_t *p);
extern uint32_t masked_unmask2(uint32_t s0, uint32_t s1);

static const uint8_t AES_RCON[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36};

static inline uint32_t ror32w(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }  // n = 8, 16, 24

static inline uint32_t load_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void store_le32(uint8_t *p, uint32_t w) {
  p[0] = (uint8_t)w; p[1] = (uint8_t)(w >> 8); p[2] = (uint8_t)(w >> 16); p[3] = (uint8_t)(w >> 24);
}

// rk[round][column][share]
static void aes128_masked_key_expand(const uint8_t key[16], uint32_t rk[11][4][2]) {
  for (int c = 0; c < 4; c++) mask_shares_test(load_le32(key + 4 * c), rk[0][c]);
  for (int r = 1; r <= 10; r++) {
    uint32_t g[2];
    g[0] = ror32w(rk[r - 1][3][0], 8);            // RotWord, per share
    g[1] = ror32w(rk[r - 1][3][1], 8);
    masked_sbox_pair(g);                          // SubWord
    g[0] ^= AES_RCON[r - 1];                      // round constant into share 0 only
    for (int c = 0; c < 4; c++)
      for (int sh = 0; sh < 2; sh++)
        rk[r][c][sh] = rk[r - 1][c][sh] ^ (c == 0 ? g[sh] : rk[r][c - 1][sh]);
  }
}

static void aes_add_rk(uint32_t st[4][2], const uint32_t rk[4][2]) {
  for (int c = 0; c < 4; c++) { st[c][0] ^= rk[c][0]; st[c][1] ^= rk[c][1]; }
}

static void aes_sub_bytes(uint32_t st[4][2]) {
  for (int c = 0; c < 4; c++) masked_sbox_pair(st[c]);
}

static void aes_shift_rows(uint32_t st[4][2]) {
  uint32_t t[4][2];
  for (int sh = 0; sh < 2; sh++) {
    for (int c = 0; c < 4; c++)
      t[c][sh] = (st[c][sh] & 0x000000FFu) | (st[(c + 1) & 3][sh] & 0x0000FF00u) |
                 (st[(c + 2) & 3][sh] & 0x00FF0000u) | (st[(c + 3) & 3][sh] & 0xFF000000u);
  }
  for (int c = 0; c < 4; c++) { st[c][0] = t[c][0]; st[c][1] = t[c][1]; }
}

// out = xtime(a ^ b) ^ b ^ c ^ d with b, c, d the byte rotations of a column word a.
static void aes_mix_columns(uint32_t st[4][2]) {
  for (int c = 0; c < 4; c++) {
    uint32_t t[2], rest[2];
    for (int sh = 0; sh < 2; sh++) {
      uint32_t a = st[c][sh], b = ror32w(a, 8), cc = ror32w(a, 16), d = ror32w(a, 24);
      t[sh]    = a ^ b;
      rest[sh] = b ^ cc ^ d;
    }
    masked_xtime_pair(t);                         // faff with the x2 matrix, per share
    st[c][0] = t[0] ^ rest[0];
    st[c][1] = t[1] ^ rest[1];
  }
}

static void aes128_masked_encrypt_block(const uint32_t rk[11][4][2], const uint8_t pt[16], uint8_t ct[16]) {
  uint32_t st[4][2];
  for (int c = 0; c < 4; c++) mask_shares_test(load_le32(pt + 4 * c), st[c]);
  aes_add_rk(st, rk[0]);
  for (int r = 1; r <= 9; r++) {
    aes_sub_bytes(st);
    aes_shift_rows(st);
    aes_mix_columns(st);
    aes_add_rk(st, rk[r]);
  }
  aes_sub_bytes(st);
  aes_shift_rows(st);
  aes_add_rk(st, rk[10]);
  for (int c = 0; c < 4; c++) store_le32(ct + 4 * c, masked_unmask2(st[c][0], st[c][1]));
}
#pragma GCC pop_options
#endif
