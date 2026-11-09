.section .text
.align 2

.macro AES_WRAPPER name, insn0, insn1, insn2, insn3
.global \name
\name:
    mv t0, a0
    mv t1, a1

    andi a2, a2, 3
    beqz a2, 1f
    li t3, 1
    beq a2, t3, 2f
    li t3, 2
    beq a2, t3, 3f

    .word \insn3
    j 4f
1:
    .word \insn0
    j 4f
2:
    .word \insn1
    j 4f
3:
    .word \insn2
4:
    mv a0, t2
    ret
.endm

AES_WRAPPER aes32esi_test,  0x226283B3, 0x626283B3, 0xA26283B3, 0xE26283B3
AES_WRAPPER aes32esmi_test, 0x266283B3, 0x666283B3, 0xA66283B3, 0xE66283B3
AES_WRAPPER aes32dsi_test,  0x2A6283B3, 0x6A6283B3, 0xAA6283B3, 0xEA6283B3
AES_WRAPPER aes32dsmi_test, 0x2E6283B3, 0x6E6283B3, 0xAE6283B3, 0xEE6283B3
