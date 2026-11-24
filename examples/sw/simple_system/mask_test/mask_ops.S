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

.macro MASK_AND pd, px, py        # pair[pd]  = pair[px] & pair[py]
  .word 0x0B | ((\pd) << 8) | ((\px) << 16) | ((\py) << 21) | (7 << 12) | (0x40 << 25)
.endm

.macro MASK_IOR pd, px, py        # pair[pd]  = pair[px] | pair[py]
  .word 0x0B | ((\pd) << 8) | ((\px) << 16) | ((\py) << 21) | (6 << 12) | (0x40 << 25)
.endm

.macro MASK_SLLI pd, ps, sh       # pair[pd]  = pair[ps] << sh
  .word 0x0B | ((\pd) << 8) | ((\ps) << 16) | ((\sh) << 20) | (0 << 12) | (0x60 << 25)
.endm

.macro MASK_SRLI pd, ps, sh       # pair[pd]  = pair[ps] >> sh (logical)
  .word 0x0B | ((\pd) << 8) | ((\ps) << 16) | ((\sh) << 20) | (1 << 12) | (0x60 << 25)
.endm

.macro MASK_RORI pd, ps, sh       # pair[pd]  = pair[ps] rotated right by sh
  .word 0x0B | ((\pd) << 8) | ((\ps) << 16) | ((\sh) << 20) | (2 << 12) | (0x60 << 25)
.endm

.macro MASK_RBGSAMP rd            # x[rd] = one random word (custom encoding in this work)
  .word 0x0B | ((\rd) << 7) | (0x08 << 20)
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

.global mask_and_test              # uint32_t (uint32_t x, uint32_t y)
mask_and_test:
  MASK_MASK   3, 10
  MASK_MASK   7, 11
  MASK_AND    6, 3, 7
  MASK_UNMASK 10, 6
  ret

.global mask_ior_test              # uint32_t (uint32_t x, uint32_t y)
mask_ior_test:
  MASK_MASK   3, 10
  MASK_MASK   7, 11
  MASK_IOR    6, 3, 7
  MASK_UNMASK 10, 6
  ret

# Shift/rotate amounts are immediates, so one wrapper per tested amount:
# mask_sll_<n>, mask_srl_<n>, mask_ror_<n>   uint32_t (uint32_t x)
.irp SH, 0, 1, 7, 13, 31
.global mask_sll_\SH
mask_sll_\SH:
  MASK_MASK   3, 10
  MASK_SLLI   6, 3, \SH
  MASK_UNMASK 10, 6
  ret
.global mask_srl_\SH
mask_srl_\SH:
  MASK_MASK   3, 10
  MASK_SRLI   6, 3, \SH
  MASK_UNMASK 10, 6
  ret
.global mask_ror_\SH
mask_ror_\SH:
  MASK_MASK   3, 10
  MASK_RORI   6, 3, \SH
  MASK_UNMASK 10, 6
  ret
.endr

.global mask_rbg_test              # uint32_t (void): one random word
mask_rbg_test:
  MASK_RBGSAMP 10
  ret
