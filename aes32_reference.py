def gf_mul(a, b):
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xff
        if carry:
            a ^= 0x1b
        b >>= 1
    return result


def gf_pow(a, n):
    result = 1
    while n:
        if n & 1:
            result = gf_mul(result, a)
        a = gf_mul(a, a)
        n >>= 1
    return result


def rotl8(a, n):
    return ((a << n) | (a >> (8 - n))) & 0xff


def sbox(a):
    inv = gf_pow(a, 254) if a else 0
    return (inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^
            rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63)


def inv_sbox(a):
    value = (rotl8(a, 1) ^ rotl8(a, 3) ^
             rotl8(a, 6) ^ 0x05)
    return gf_pow(value, 254) if value else 0


def aes_mix_fwd(s):
    return ((gf_mul(s, 3) << 24) |
            (s << 16) | (s << 8) |
            gf_mul(s, 2))


def aes_mix_inv(s):
    return ((gf_mul(s, 0x0b) << 24) |
            (gf_mul(s, 0x0d) << 16) |
            (gf_mul(s, 0x09) << 8) |
            gf_mul(s, 0x0e))


def aes32(rs1, rs2, bs, op):
    byte = (rs2 >> (8 * bs)) & 0xff
    s = sbox(byte) if op in (0, 1) else inv_sbox(byte)

    if op == 1:
        mixed = aes_mix_fwd(s)
    elif op == 3:
        mixed = aes_mix_inv(s)
    else:
        mixed = s

    contribution = ((mixed << (8 * bs)) |
                    (mixed >> (32 - 8 * bs))) & 0xffffffff

    return rs1 ^ contribution


operations = ("ESI", "ESMI", "DSI", "DSMI")

for op, name in enumerate(operations):
    print("\nAES32" + name)
    for bs in range(4):
        result = aes32(0x12345678, 0x00102030, bs, op)
        print(f"bs={bs}: 0x{result:08X}")
