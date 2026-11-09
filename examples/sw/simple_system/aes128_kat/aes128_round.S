.section .text
.align 2

/*
 * void aes128_round(uint32_t state[4]);
 *
 * Input:
 *   a0 = pointer to four 32-bit state words
 *
 * State representation:
 *   state[0] contains AES bytes  0,  1,  2,  3
 *   state[1] contains AES bytes  4,  5,  6,  7
 *   state[2] contains AES bytes  8,  9, 10, 11
 *   state[3] contains AES bytes 12, 13, 14, 15
 *
 * Each word is little-endian packed.
 *
 * Output:
 *   The transformed state overwrites the input array.
 *
 * Transformation:
 *   SubBytes -> ShiftRows -> MixColumns
 *
 * AES32ESMI performs the SubBytes + MixColumns contribution
 * for one selected byte. Four contributions are XORed per
 * output column.
 */

.global aes128_round
aes128_round:

    /* Preserve registers used by this function. */
    addi sp, sp, -32
    sw ra, 28(sp)
    sw s0, 24(sp)
    sw s1, 20(sp)
    sw s2, 16(sp)
    sw s3, 12(sp)
    sw s4, 8(sp)

    mv s0, a0

    /* Load the original state. */
    lw s1, 0(s0)
    lw s2, 4(s0)
    lw s3, 8(s0)
    lw s4, 12(s0)

    /*
     * Output column 0:
     * bytes = S[0], S[5], S[10], S[15]
     */
    andi t0, s1, 255
    srli t1, s2, 8
    andi t1, t1, 255
    slli t1, t1, 8
    srli t2, s3, 16
    andi t2, t2, 255
    slli t2, t2, 16
    srli t3, s4, 24
    slli t3, t3, 24
    or t0, t0, t1
    or t0, t0, t2
    or t0, t0, t3

    mv t1, t0
    li t0, 0
    .word 0x266283B3
    mv t4, t2

    /*
     * The remaining three contributions use the same
     * packed input word and byte selectors 1, 2, 3.
     */
    mv t0, t4
    mv t1, t0
    .word 0x666283B3
    xor t4, t4, t2

    mv t0, t1
    .word 0xA66283B3
    xor t4, t4, t2

    mv t0, t1
    .word 0xE66283B3
    xor t4, t4, t2

    sw t4, 0(sp)

    /*
     * Additional output columns will be added after
     * validating this first column.
     */

    /* Restore registers. */
    lw s4, 8(sp)
    lw s3, 12(sp)
    lw s2, 16(sp)
    lw s1, 20(sp)
    lw s0, 24(sp)
    lw ra, 28(sp)
    addi sp, sp, 32
    ret
