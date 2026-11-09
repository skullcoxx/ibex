#ifndef RV32_REGRESSION_RISCV_TEST_H
#define RV32_REGRESSION_RISCV_TEST_H

#define RVTEST_RV32U \
  .macro init; \
  .endm

#define TESTNUM gp

#define RVTEST_CODE_BEGIN \
  .section .text.init; \
  .globl _start; \
_start: \
  li gp, 0; \
  init;

#define RVTEST_PASS \
  j test_pass;

#define RVTEST_FAIL \
  j test_fail;

#define RVTEST_CODE_END \
test_pass: \
  li t0, 0; \
  j test_report; \
test_fail: \
  mv t0, gp; \
test_report: \
  la t1, test_result; \
  sw t0, 0(t1); \
  li t1, 0x20004; \
  la t0, begin_signature; \
  sw t0, 0(t1); \
  li t1, 0x20008; \
  la t0, end_signature; \
  sw t0, 0(t1); \
  li t1, 0x20000; \
  sw zero, 0(t1); \
1: \
  j 1b;

#define RVTEST_DATA_BEGIN \
  .section .signature, "aw", @progbits; \
  .align 2; \
  .globl test_result; \
test_result: \
  .word 0;

#define RVTEST_DATA_END

#endif
