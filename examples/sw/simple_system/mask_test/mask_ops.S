# Wrappers around the Boolean-masking ISE (custom-0, opcode 0x0b).
#
# Pair operands are encoded by a 4-bit pair index p; the pair occupies the
# physical registers x(2p) (share 0) and x(2p+1) (share 1). Scalar operands
# use normal register numbers. All macro arguments are NUMBERS, not names.
#
# Pairs used here (all caller-saved, so no stack handling is needed):
#   p3 = (x6,x7)   = (t1,t2)    p6 = (x12,x13) = (a2,a3)    p7 = (x14,x15) = (a4,a5)
# Scalars: x10 = a0, x11 = a1.

.macro MASK_MASK pd, rs1          # pair[pd]  = mask(x[rs1])
  .word 0x0B | ((\pd) << 8) | ((\rs1) << 15) | (0x02 << 20)
.endm

.macro MASK_UNMASK rd, ps         # x[rd]     = unmask(pair[ps])
  .word 0x0B | ((\rd) << 7) | ((\ps) << 16) | (0x03 << 20)
.endm

.macro MASK_REMASK pd, ps         # pair[pd]  = remask(pair[ps])
  .word 0x0B | ((\pd) << 8) | ((\ps) << 16) | (1 << 15) | (0x03 << 20)
.endm

.macro MASK_NOT pd, ps            # pair[pd]  = ~pair[ps]
  .word 0x0B | ((\pd) << 8) | ((\ps) << 16) | (2 << 12) | (0x40 << 25)
.endm

.macro MASK_XOR pd, px, py        # pair[pd]  = pair[px] ^ pair[py]
  .word 0x0B | ((\pd) << 8) | ((\px) << 16) | ((\py) << 21) | (4 << 12) | (0x40 << 25)
.endm

.section .text
.align 2

.global mask_unmask_test           # uint32_t (uint32_t x)
mask_unmask_test:
  MASK_MASK   3, 10
  MASK_UNMASK 10, 3
  ret

.global mask_xor_test              # uint32_t (uint32_t x, uint32_t y)
mask_xor_test:
  MASK_MASK   3, 10
  MASK_MASK   7, 11
  MASK_XOR    6, 3, 7
  MASK_UNMASK 10, 6
  ret

.global mask_not_test              # uint32_t (uint32_t x)
mask_not_test:
  MASK_MASK   3, 10
  MASK_NOT    6, 3
  MASK_UNMASK 10, 6
  ret

.global mask_shares_test           # void (uint32_t x, uint32_t *s): s[0..1] = shares of x
mask_shares_test:
  MASK_MASK   3, 10
  sw t1, 0(a1)
  sw t2, 4(a1)
  ret

.global mask_remask_shares_test    # void (uint32_t x, uint32_t *s): s[0..1] before, s[2..3] after remask
mask_remask_shares_test:
  MASK_MASK   3, 10
  sw t1, 0(a1)
  sw t2, 4(a1)
  MASK_REMASK 6, 3
  sw a2, 8(a1)
  sw a3, 12(a1)
  ret

.global plain_xor_test             # uint32_t (uint32_t x, uint32_t y): unmasked reference for cycle counts
plain_xor_test:
  xor a0, a0, a1
  ret
