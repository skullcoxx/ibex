from aes32_reference import aes32

patterns = [
    ("zero",             0x00000000, 0x00000000),
    ("all_ones",         0xFFFFFFFF, 0xFFFFFFFF),
    ("alternating_A",    0xAAAAAAAA, 0x55555555),
    ("alternating_5",    0x55555555, 0xAAAAAAAA),
    ("msb_only",         0x80000000, 0x80000000),
    ("lsb_only",         0x00000001, 0x00000001),
    ("byte_boundaries",  0xFF0000FF, 0x00FF00FF),
    ("distinct_bytes",   0x12345678, 0x89ABCDEF),
    ("rs1_ones_rs2_zero", 0xFFFFFFFF, 0x00000000),
    ("rs1_zero_rs2_ones", 0x00000000, 0xFFFFFFFF),
]

vectors = []

for op in range(4):
    for bs in range(4):
        for name, rs1, rs2 in patterns:
            expected = aes32(rs1, rs2, bs, op)
            vectors.append((op, bs, rs1, rs2, expected, name))

with open("aes32_directed_vectors.txt", "w") as f:
    for op, bs, rs1, rs2, expected, name in vectors:
        f.write(
            f"{op} {bs} {rs1:08X} "
            f"{rs2:08X} {expected:08X} {name}\n"
        )

with open("examples/sw/simple_system/aes32_test/"
          "aes32_directed_vectors.h", "w") as f:

    f.write("#ifndef AES32_DIRECTED_VECTORS_H\n")
    f.write("#define AES32_DIRECTED_VECTORS_H\n\n")
    f.write("#include <stdint.h>\n\n")

    f.write("typedef struct {\n")
    f.write("    uint32_t op, bs, rs1, rs2, expected;\n")
    f.write("} aes32_directed_vector_t;\n\n")

    f.write("static const aes32_directed_vector_t "
            "aes32_directed_vectors[] = {\n")

    for op, bs, rs1, rs2, expected, name in vectors:
        f.write(
            f"    {{{op}, {bs}, 0x{rs1:08X}U, "
            f"0x{rs2:08X}U, 0x{expected:08X}U}}, "
            f"/* {name} */\n"
        )

    f.write("};\n\n")
    f.write(f"#define AES32_DIRECTED_VECTOR_COUNT {len(vectors)}\n\n")
    f.write("#endif\n")

print(f"Generated {len(vectors)} directed AES32 vectors.")
print("Operations: 4")
print("Byte selectors: 4")
print(f"Operand patterns: {len(patterns)}")
