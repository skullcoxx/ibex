#include <stdint.h>
#include "simple_system_common.h"
#include "sw_aes128.h"
#include "ttable_aes128.h"

#define AES32ESI(rd, rs1, rs2, bs) \
  asm volatile(".insn r 0x33, 0x0, %c3, %0, %1, %2" \
               : "=r"(rd) : "r"(rs1), "r"(rs2), "i"(((bs) << 5) | 0x11))

#define AES32ESMI(rd, rs1, rs2, bs) \
  asm volatile(".insn r 0x33, 0x0, %c3, %0, %1, %2" \
               : "=r"(rd) : "r"(rs1), "r"(rs2), "i"(((bs) << 5) | 0x13))

#define AES32DSI(rd, rs1, rs2, bs) \
  asm volatile(".insn r 0x33, 0x0, %c3, %0, %1, %2" \
               : "=r"(rd) : "r"(rs1), "r"(rs2), "i"(((bs) << 5) | 0x15))

#define AES32DSMI(rd, rs1, rs2, bs) \
  asm volatile(".insn r 0x33, 0x0, %c3, %0, %1, %2" \
               : "=r"(rd) : "r"(rs1), "r"(rs2), "i"(((bs) << 5) | 0x17))

static inline uint32_t read_mcycle(void) {
  uint32_t c;
  asm volatile("csrr %0, mcycle" : "=r"(c));
  return c;
}

// Compute InvMixColumns(w) using SBox followed by InvSubBytes+InvMixColumns
static uint32_t inv_mix_col(uint32_t w) {
  uint32_t s = 0, inv = 0;
  AES32ESI(s, s, w, 0);
  AES32ESI(s, s, w, 1);
  AES32ESI(s, s, w, 2);
  AES32ESI(s, s, w, 3);
  AES32DSMI(inv, inv, s, 0);
  AES32DSMI(inv, inv, s, 1);
  AES32DSMI(inv, inv, s, 2);
  AES32DSMI(inv, inv, s, 3);
  return inv;
}

static void aes128_key_expand(const uint32_t key[4],
                              uint32_t enc_rk[11][4],
                              uint32_t dec_rk[11][4]) {
  static const uint8_t rcon[10] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
  };

  for (int i = 0; i < 4; i++) {
    enc_rk[0][i] = key[i];
  }

  for (int r = 1; r <= 10; r++) {
    uint32_t prev = enc_rk[r - 1][3];
    uint32_t sub = 0;
    AES32ESI(sub, sub, prev, 0);
    AES32ESI(sub, sub, prev, 1);
    AES32ESI(sub, sub, prev, 2);
    AES32ESI(sub, sub, prev, 3);
    uint32_t rot = (sub >> 8) | (sub << 24);
    enc_rk[r][0] = enc_rk[r - 1][0] ^ rot ^ (uint32_t)rcon[r - 1];
    enc_rk[r][1] = enc_rk[r - 1][1] ^ enc_rk[r][0];
    enc_rk[r][2] = enc_rk[r - 1][2] ^ enc_rk[r][1];
    enc_rk[r][3] = enc_rk[r - 1][3] ^ enc_rk[r][2];
  }

  // Equivalent Inverse Cipher round keys (FIPS-197 Sec. 5.3.5)
  for (int i = 0; i < 4; i++) {
    dec_rk[0][i]  = enc_rk[10][i];
    dec_rk[10][i] = enc_rk[0][i];
  }
  for (int r = 1; r < 10; r++) {
    for (int i = 0; i < 4; i++) {
      dec_rk[r][i] = inv_mix_col(enc_rk[10 - r][i]);
    }
  }
}

static void aes128_encrypt_block(const uint32_t rk[11][4],
                                 const uint32_t pt[4],
                                 uint32_t ct[4]) {
  uint32_t s0 = pt[0] ^ rk[0][0];
  uint32_t s1 = pt[1] ^ rk[0][1];
  uint32_t s2 = pt[2] ^ rk[0][2];
  uint32_t s3 = pt[3] ^ rk[0][3];

  for (int r = 1; r <= 9; r++) {
    uint32_t n0 = rk[r][0], n1 = rk[r][1], n2 = rk[r][2], n3 = rk[r][3];
    AES32ESMI(n0, n0, s0, 0); AES32ESMI(n0, n0, s1, 1);
    AES32ESMI(n0, n0, s2, 2); AES32ESMI(n0, n0, s3, 3);

    AES32ESMI(n1, n1, s1, 0); AES32ESMI(n1, n1, s2, 1);
    AES32ESMI(n1, n1, s3, 2); AES32ESMI(n1, n1, s0, 3);

    AES32ESMI(n2, n2, s2, 0); AES32ESMI(n2, n2, s3, 1);
    AES32ESMI(n2, n2, s0, 2); AES32ESMI(n2, n2, s1, 3);

    AES32ESMI(n3, n3, s3, 0); AES32ESMI(n3, n3, s0, 1);
    AES32ESMI(n3, n3, s1, 2); AES32ESMI(n3, n3, s2, 3);

    s0 = n0; s1 = n1; s2 = n2; s3 = n3;
  }

  uint32_t n0 = rk[10][0], n1 = rk[10][1], n2 = rk[10][2], n3 = rk[10][3];
  AES32ESI(n0, n0, s0, 0); AES32ESI(n0, n0, s1, 1);
  AES32ESI(n0, n0, s2, 2); AES32ESI(n0, n0, s3, 3);

  AES32ESI(n1, n1, s1, 0); AES32ESI(n1, n1, s2, 1);
  AES32ESI(n1, n1, s3, 2); AES32ESI(n1, n1, s0, 3);

  AES32ESI(n2, n2, s2, 0); AES32ESI(n2, n2, s3, 1);
  AES32ESI(n2, n2, s0, 2); AES32ESI(n2, n2, s1, 3);

  AES32ESI(n3, n3, s3, 0); AES32ESI(n3, n3, s0, 1);
  AES32ESI(n3, n3, s1, 2); AES32ESI(n3, n3, s2, 3);

  ct[0] = n0; ct[1] = n1; ct[2] = n2; ct[3] = n3;
}

static void aes128_decrypt_block(const uint32_t dec_rk[11][4],
                                 const uint32_t ct[4],
                                 uint32_t pt[4]) {
  uint32_t s0 = ct[0] ^ dec_rk[0][0];
  uint32_t s1 = ct[1] ^ dec_rk[0][1];
  uint32_t s2 = ct[2] ^ dec_rk[0][2];
  uint32_t s3 = ct[3] ^ dec_rk[0][3];

  for (int r = 1; r <= 9; r++) {
    uint32_t n0 = dec_rk[r][0], n1 = dec_rk[r][1], n2 = dec_rk[r][2], n3 = dec_rk[r][3];
    AES32DSMI(n0, n0, s0, 0); AES32DSMI(n0, n0, s3, 1);
    AES32DSMI(n0, n0, s2, 2); AES32DSMI(n0, n0, s1, 3);

    AES32DSMI(n1, n1, s1, 0); AES32DSMI(n1, n1, s0, 1);
    AES32DSMI(n1, n1, s3, 2); AES32DSMI(n1, n1, s2, 3);

    AES32DSMI(n2, n2, s2, 0); AES32DSMI(n2, n2, s1, 1);
    AES32DSMI(n2, n2, s0, 2); AES32DSMI(n2, n2, s3, 3);

    AES32DSMI(n3, n3, s3, 0); AES32DSMI(n3, n3, s2, 1);
    AES32DSMI(n3, n3, s1, 2); AES32DSMI(n3, n3, s0, 3);

    s0 = n0; s1 = n1; s2 = n2; s3 = n3;
  }

  uint32_t n0 = dec_rk[10][0], n1 = dec_rk[10][1], n2 = dec_rk[10][2], n3 = dec_rk[10][3];
  AES32DSI(n0, n0, s0, 0); AES32DSI(n0, n0, s3, 1);
  AES32DSI(n0, n0, s2, 2); AES32DSI(n0, n0, s1, 3);

  AES32DSI(n1, n1, s1, 0); AES32DSI(n1, n1, s0, 1);
  AES32DSI(n1, n1, s3, 2); AES32DSI(n1, n1, s2, 3);

  AES32DSI(n2, n2, s2, 0); AES32DSI(n2, n2, s1, 1);
  AES32DSI(n2, n2, s0, 2); AES32DSI(n2, n2, s3, 3);

  AES32DSI(n3, n3, s3, 0); AES32DSI(n3, n3, s2, 1);
  AES32DSI(n3, n3, s1, 2); AES32DSI(n3, n3, s0, 3);

  pt[0] = n0; pt[1] = n1; pt[2] = n2; pt[3] = n3;
}

static int check_block(const char *label, const uint32_t got[4], const uint32_t exp[4]) {
  int ok = 1;
  puts(label);
  puts(": ");
  for (int i = 0; i < 4; i++) {
    puthex(got[i]);
    putchar(' ');
    if (got[i] != exp[i]) ok = 0;
  }
  puts(ok ? "[PASS]\n" : "[FAIL]\n");
  return ok ? 0 : 1;
}


static void run_sw_aes128_baseline(void) {
  static const uint8_t key[16] = {
    0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
  };
  static const uint8_t pt[16] = {
    0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
  };
  static const uint8_t exp_ct[16] = {
    0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
  };

  uint8_t rk[176], ct[16], rec[16];
  uint32_t t0, t1, key_cyc, enc_cyc, dec_cyc;

  t0 = read_mcycle();
  sw_aes128_key_expansion(key, rk);
  t1 = read_mcycle();
  key_cyc = t1 - t0;

  t0 = read_mcycle();
  sw_aes128_encrypt_block(pt, ct, rk);
  t1 = read_mcycle();
  enc_cyc = t1 - t0;

  t0 = read_mcycle();
  sw_aes128_decrypt_block(ct, rec, rk);
  t1 = read_mcycle();
  dec_cyc = t1 - t0;

  int ok = 1;
  for (int i = 0; i < 16; i++) {
    if (ct[i] != exp_ct[i] || rec[i] != pt[i]) ok = 0;
  }

  puts(ok ? "[SW AES-128] FIPS-197 PASS\n" : "[SW AES-128] FIPS-197 FAIL\n");
  puts("  SW KeyExp cycles: 0x"); puthex(key_cyc); puts("\n");
  puts("  SW Enc    cycles: 0x"); puthex(enc_cyc); puts("\n");
  puts("  SW Dec    cycles: 0x"); puthex(dec_cyc); puts("\n");
}

static void run_ttable_aes128_baseline(void) {
  static const uint8_t key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
  static const uint8_t pt[16]  = {0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34};
  static const uint8_t exp[16] = {0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32};
  uint32_t rke[44], rkd[44], t0, ek, dk, ec, dc;
  uint8_t ct[16], rec[16];

  t0 = read_mcycle(); tt_ekey(key, rke); ek = read_mcycle() - t0;
  t0 = read_mcycle(); tt_dkey(key, rkd); dk = read_mcycle() - t0;
  t0 = read_mcycle(); tt_enc(pt, ct, rke); ec = read_mcycle() - t0;
  t0 = read_mcycle(); tt_dec(ct, rec, rkd); dc = read_mcycle() - t0;

  int ok = 1;
  for (int i = 0; i < 16; i++) {
    if (ct[i] != exp[i] || rec[i] != pt[i]) ok = 0;
  }

  puts(ok ? "[TTABLE AES-128] FIPS-197 PASS\n" : "[TTABLE AES-128] FIPS-197 FAIL\n");
  puts("  TT EncKey cycles: 0x"); puthex(ek); puts("\n");
  puts("  TT DecKey cycles: 0x"); puthex(dk); puts("\n");
  puts("  TT Enc    cycles: 0x"); puthex(ec); puts("\n");
  puts("  TT Dec    cycles: 0x"); puthex(dc); puts("\n");
}


static void run_sw_aes128_baseline(void);

int main(void) {
  // FIPS-197 Appendix B Test Vector (little-endian 32-bit words)
  static const uint32_t key[4]    = {0x16157e2bu, 0xa6d2ae28u, 0x8815f7abu, 0x3c4fcf09u};
  static const uint32_t pt[4]     = {0xa8f64332u, 0x8d305a88u, 0xa2983131u, 0x340737e0u};
  static const uint32_t exp_ct[4] = {0x1d842539u, 0xfb09dc02u, 0x978511dcu, 0x320b6a19u};

  uint32_t enc_rk[11][4], dec_rk[11][4];
  uint32_t ct[4], dec_pt[4];

  aes128_key_expand(key, enc_rk, dec_rk);

  uint32_t t0 = read_mcycle();
  aes128_encrypt_block(enc_rk, pt, ct);
  uint32_t t1 = read_mcycle();
  aes128_decrypt_block(dec_rk, ct, dec_pt);
  uint32_t t2 = read_mcycle();

  int fails = 0;
  fails += check_block("AES-128 ENC", ct, exp_ct);
  fails += check_block("AES-128 DEC", dec_pt, pt);

  puts("Encrypt cycles: "); puthex(t1 - t0); putchar('\n');
  puts("Decrypt cycles: "); puthex(t2 - t1); putchar('\n');
  run_sw_aes128_baseline();
  run_ttable_aes128_baseline();
return fails;
}
