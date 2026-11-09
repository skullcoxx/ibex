.section .text
.align 2

.global aes32_raw_test
aes32_raw_test:
li t0, 0x12345678
li t1, 0x00102030

# First instruction: AES32ESI, bs=0
# rd=x7, rs1=x5, rs2=x6
.word 0x226283B3

# Second instruction: AES32ESMI, bs=1
# rd=x28, rs1=x7, rs2=x6
# RAW dependency: reads the previous result from x7
.word 0x66638E33

mv a0, t3
ret