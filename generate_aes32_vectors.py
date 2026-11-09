import random
from aes32_reference import aes32

random.seed(20261108)

with open("aes32_vectors.txt", "w") as f:
    for op in range(4):
        for bs in range(4):
            for _ in range(100):
                rs1 = random.getrandbits(32)
                rs2 = random.getrandbits(32)

                expected = aes32(rs1, rs2, bs, op)

                f.write(
                    f"{op} {bs} "
                    f"{rs1:08X} {rs2:08X} "
                    f"{expected:08X}\n"
                )

print("Generated 1600 AES32 test vectors.")
