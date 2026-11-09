import re

TRACE = "trace_core_00000000.log"
VECTORS = "../../../../aes32_vectors.txt"

expected = []

with open(VECTORS) as f:
    for line in f:
        fields = line.split()
        if fields:
            expected.append(int(fields[4], 16))

actual = []

pattern = re.compile(
    r'c\.mv\s+x10,x7.*?x10=0x([0-9a-fA-F]+)'
)

with open(TRACE) as f:
    for line in f:
        match = pattern.search(line)
        if match:
            actual.append(int(match.group(1), 16))

print("Expected results:", len(expected))
print("Hardware results:", len(actual))

if len(expected) != len(actual):
    print("ERROR: Result counts do not match.")
    raise SystemExit(1)

passed = 0

for i, (exp, got) in enumerate(zip(expected, actual)):
    if exp == got:
        passed += 1
    else:
        print(
            f"MISMATCH vector {i}: "
            f"expected=0x{exp:08X}, actual=0x{got:08X}"
        )

print(f"\nResults: {passed}/{len(expected)} passed")
print(f"Failures: {len(expected) - passed}")

if passed == len(expected):
    print("ALL RANDOMIZED AES32 TESTS PASSED")
else:
    print("RANDOMIZED AES32 VERIFICATION FAILED")
