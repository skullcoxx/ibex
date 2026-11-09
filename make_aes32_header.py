with open("aes32_vectors.txt") as src:
    vectors = [line.split() for line in src if line.strip()]

with open("aes32_vectors.h", "w") as out:
    out.write("#ifndef AES32_VECTORS_H\n")
    out.write("#define AES32_VECTORS_H\n\n")
    out.write("#include <stdint.h>\n\n")

    out.write("typedef struct {\n")
    out.write("    uint32_t op, bs, rs1, rs2, expected;\n")
    out.write("} aes32_vector_t;\n\n")

    out.write("static const aes32_vector_t aes32_vectors[] = {\n")

    for row in vectors:
        op, bs, rs1, rs2, expected = row
        out.write(
            f"    {{{op}, {bs}, 0x{rs1}U, "
            f"0x{rs2}U, 0x{expected}U}},\n"
        )

    out.write("};\n\n")
    out.write(
        "#define AES32_VECTOR_COUNT "
        "(sizeof(aes32_vectors) / sizeof(aes32_vectors[0]))\n"
    )
    out.write("\n#endif\n")

print(f"Created aes32_vectors.h with {len(vectors)} vectors.")
