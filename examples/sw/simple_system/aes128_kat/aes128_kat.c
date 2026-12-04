#include <stdint.h>
#include "simple_system_common.h"

static inline uint32_t read_cycle(void)
{
    uint32_t value;
    asm volatile ("rdcycle %0" : "=r"(value) :: "memory");
    return value;
}

static inline uint32_t read_instret(void)
{
    uint32_t value;
    asm volatile ("rdinstret %0" : "=r"(value) :: "memory");
    return value;
}

extern uint32_t aes32_accum_test(uint32_t, uint32_t);
extern uint32_t aes32esi_accum_test(uint32_t, uint32_t);

static void aes128_round(uint32_t state[4],
                         const uint32_t round_key[4])
{
    uint32_t input[4];
    uint32_t output[4];

    /* Preserve the original state for all four columns. */
    input[0] = state[0];
    input[1] = state[1];
    input[2] = state[2];
    input[3] = state[3];

    for (unsigned col = 0; col < 4; col++) {
        uint32_t packed = 0;

        /* Apply the ShiftRows byte permutation. */
        for (unsigned row = 0; row < 4; row++) {
            unsigned src_col = (col + row) & 3;
            uint32_t byte =
                (input[src_col] >> (8 * row)) & 0xff;

            packed |= byte << (8 * row);
        }

        /* AES32ESMI: SubBytes + MixColumns. */
        output[col] = aes32_accum_test(0, packed)
                      ^ round_key[col];
    }

	state[0] = output[0];
	state[1] = output[1];
	state[2] = output[2];
	state[3] = output[3];

}

static void aes128_final_round(uint32_t state[4],
                               const uint32_t round_key[4])
{
    uint32_t input[4];
    uint32_t output[4];

    input[0] = state[0];
    input[1] = state[1];
    input[2] = state[2];
    input[3] = state[3];

    for (unsigned col = 0; col < 4; col++) {
        uint32_t packed = 0;

        /* ShiftRows */
        for (unsigned row = 0; row < 4; row++) {
            unsigned src_col = (col + row) & 3;
            uint32_t byte =
                (input[src_col] >> (8 * row)) & 0xff;

            packed |= byte << (8 * row);
        }

        /* AES32ESI: SubBytes without MixColumns. */
        output[col] =
            aes32esi_accum_test(0, packed) ^ round_key[col];
    }

    state[0] = output[0];
    state[1] = output[1];
    state[2] = output[2];
    state[3] = output[3];
}

static const uint32_t round_key[4] = {
    0xFD74AAD6,
    0xFA72AFD2,
    0xF178A6DA,
    0xFE76ABD6
};

static const uint32_t expected[4] = {
    0xE810D889,
    0x68CE5A85,
    0xD843182D,
    0xE48F12CB
};

static void aes128_key_expansion(uint32_t round_keys[44])
{
    static const uint32_t rcon[10] = {
        0x01, 0x02, 0x04, 0x08, 0x10,
        0x20, 0x40, 0x80, 0x1B, 0x36
    };

    /* Initial AES-128 key, stored in little-endian words. */
    round_keys[0] = 0x03020100;
    round_keys[1] = 0x07060504;
    round_keys[2] = 0x0B0A0908;
    round_keys[3] = 0x0F0E0D0C;

    for (unsigned i = 4; i < 44; i++) {
        uint32_t temp = round_keys[i - 1];

        if ((i % 4) == 0) {
            /* RotWord: rotate right by one byte. */
            temp = (temp >> 8) | (temp << 24);

            /* SubWord using the AES32ESI hardware instruction. */
            temp = aes32esi_accum_test(0, temp);

            /* Apply round constant. */
            temp ^= rcon[(i / 4) - 1];
        }

        round_keys[i] = round_keys[i - 4] ^ temp;
    }
}


static void aes128_encrypt(uint32_t state[4],
                           const uint32_t round_keys[44])
{
    /* Initial AddRoundKey: round key 0. */
    for (unsigned col = 0; col < 4; col++) {
        state[col] ^= round_keys[col];
    }

    /* Main rounds 1 through 9. */
    for (unsigned round = 1; round < 10; round++) {
        aes128_round(state, &round_keys[4 * round]);
    }

    /* Final round 10: no MixColumns. */
    aes128_final_round(state, &round_keys[40]);
}


int main(void)
{
    uint32_t state[4];

    state[0] = 0x30201000;
    state[1] = 0x70605040;
    state[2] = 0xB0A09080;
    state[3] = 0xF0E0D0C0;

	uint32_t round_keys[44];

	uint32_t key_start_cycle, key_end_cycle;
	uint32_t key_start_instret, key_end_instret;

	/* Enable and reset performance counters. */
	pcount_enable(1);
	pcount_reset();

	/* Measure key expansion. */
	key_start_cycle = read_cycle();
	key_start_instret = read_instret();

	aes128_key_expansion(round_keys);

	key_end_instret = read_instret();
	key_end_cycle = read_cycle();

	uint32_t key_cycles = key_end_cycle - key_start_cycle;
	uint32_t key_instructions = key_end_instret - key_start_instret;

    static const uint32_t expected_round1_key[4] = {
        0xFD74AAD6,
        0xFA72AFD2,
        0xF178A6DA,
        0xFE76ABD6
    };

    unsigned key_passed = 0;

    puts("\nAES-128 Key Expansion Test\n");

    for (unsigned i = 0; i < 4; i++) {
        puts("Round key word ");
        puthex(i);
        puts(": ");
        puthex(round_keys[4 + i]);

        if (round_keys[4 + i] == expected_round1_key[i])
            key_passed++;
    }

    puts("\nKey expansion passed: ");
    puthex(key_passed);
    puts(" / 4\n");

    if (key_passed == 4)
        puts("KEY EXPANSION PASS\n");
    else
        puts("KEY EXPANSION FAIL\n");

    /* AES32ESI test */
    uint32_t sbox_result =
        aes32esi_accum_test(0, 0x30201000);

    puts("\nAES32ESI S-box test: ");
    puthex(sbox_result);

    if (sbox_result == 0x04B7CA63)
        puts("\nAES32ESI PASS\n");
    else
        puts("\nAES32ESI FAIL\n");

    /* Existing AES round 1 test */
    puts("\nAES-128 Round 1 hardware test\n");

    aes128_round(state, round_key);

    unsigned passed = 0;

    for (unsigned i = 0; i < 4; i++) {
        puts("Column ");
        puthex(i);
        puts(": ");
        puthex(state[i]);

        if (state[i] == expected[i])
            passed++;
    }

    puts("\nRound 1 passed: ");
    puthex(passed);
    puts(" / 4\n");

    if (passed == 4)
        puts("AES ROUND 1 PASS\n");
    else
        puts("AES ROUND 1 FAIL\n");

    /* Full AES-128 known-answer test. */
	uint32_t kat_state[4];

	kat_state[0] = 0x33221100;
	kat_state[1] = 0x77665544;
	kat_state[2] = 0xBBAA9988;
	kat_state[3] = 0xFFEEDDCC;

    static const uint32_t expected_ciphertext[4] = {
        0xD8E0C469,
        0x30047B6A,
        0x80B7CDD8,
        0x5AC5B470
    };

    puts("\nFull AES-128 KAT\n");

    uint32_t enc_start_cycle, enc_end_cycle;
	uint32_t enc_start_instret, enc_end_instret;

	/* Measure complete AES-128 encryption. */
	pcount_reset();

	enc_start_cycle = read_cycle();
	enc_start_instret = read_instret();

	aes128_encrypt(kat_state, round_keys);

	enc_end_instret = read_instret();
	enc_end_cycle = read_cycle();

	uint32_t enc_cycles = enc_end_cycle - enc_start_cycle;
	uint32_t enc_instructions = enc_end_instret - enc_start_instret;

    unsigned kat_passed = 0;

    for (unsigned i = 0; i < 4; i++) {
        puts("Ciphertext word ");
        puthex(i);
        puts(": ");
        puthex(kat_state[i]);

        if (kat_state[i] == expected_ciphertext[i])
            kat_passed++;
    }

    puts("\nKAT passed: ");
    puthex(kat_passed);
    puts(" / 4\n");

	if (kat_passed == 4) {
		puts("AES-128 KAT PASS\n");
	} else {
		puts("AES-128 KAT FAIL\n");
	}

	puts("\n========== AES PERFORMANCE ==========\n");

	puts("Key expansion cycles: ");
	puthex(key_cycles);

	puts("\nKey expansion instructions: ");
	puthex(key_instructions);

	puts("\nEncryption cycles: ");
	puthex(enc_cycles);

	puts("\nEncryption instructions: ");
	puthex(enc_instructions);

	puts("\n=====================================\n");

    sim_halt();
    return 0;
}
