#include "riscv_test_rvc.h"

#undef RVTEST_CODE_BEGIN
#define RVTEST_CODE_BEGIN \
  .section .text.init; \
  .globl _start; \
_start: \
  li gp, 0; \
  init; \
  j rvc_test_body; \
  .section .text; \
rvc_test_body:

#undef RVTEST_RV64U
#define RVTEST_RV64U RVTEST_RV32U

#include "../../../vendor/riscv-tests/isa/rv64uc/rvc.S"
