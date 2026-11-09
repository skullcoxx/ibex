.section .text
.align 2

.global aes32_accum_test
aes32_accum_test:
/*
* a0 = initial accumulator (rs1)
* a1 = packed input word (rs2)
* a0 = final accumulated result
*/

mv t2, a0
mv t1, a1

.word 0x266383B3
.word 0x666383B3
.word 0xA66383B3
.word 0xE66383B3

mv a0, t2
ret

.align 2
.global aes32esi_accum_test
aes32esi_accum_test:
    mv t2, a0
    mv t1, a1

    .word 0x226383B3
    .word 0x626383B3
    .word 0xA26383B3
    .word 0xE26383B3

    mv a0, t2
    ret
