#include <stdint.h>
#include <stdio.h>

/*
 * Guarded 旧巡检记录台架：
 * 载荷 16 字节，除真实读数外还携带本地一致性校验字与标识位。
 *   0..1  水位 i16le（真实读数位置）
 *   2..3  温度 i16be
 *   4..5  本地一致性字 sum16(be)，对读数区 0..3 与 6..7（不含自身）求模 65536
 *         字节和；在常用零点设置下与水位读数同为 0，非零点立即偏离
 *   6..7  电导 u16le
 *   8     xor8 校验，覆盖载荷 0..7
 *   9..10 FNV-1a 16 位校验（小端），覆盖载荷 0..7
 *   11    标识位 0x13（必须始终可复核）
 *   12    标识位 0x29（必须始终可复核）
 *   13..15 保留 0
 */

static uint16_t u16le(const unsigned char *bytes) {
    return (uint16_t)bytes[0] | (uint16_t)((uint16_t)bytes[1] << 8);
}

static uint32_t u32le(const unsigned char *bytes) {
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static void le16(unsigned char *bytes, uint16_t value) {
    bytes[0] = (unsigned char)value;
    bytes[1] = (unsigned char)(value >> 8);
}

static void be16(unsigned char *bytes, uint16_t value) {
    bytes[0] = (unsigned char)(value >> 8);
    bytes[1] = (unsigned char)value;
}

static void le32(unsigned char *bytes, uint32_t value) {
    le16(bytes, (uint16_t)value);
    le16(bytes + 2, (uint16_t)(value >> 16));
}

static uint32_t fnv32(const unsigned char *bytes, size_t length) {
    uint32_t hash = UINT32_C(2166136261);
    for (size_t at = 0; at < length; ++at) {
        hash = (hash ^ bytes[at]) * UINT32_C(16777619);
    }
    return hash;
}

static uint16_t fnv1a16(const unsigned char *bytes, size_t length) {
    uint16_t hash = UINT16_C(0x811c);
    for (size_t at = 0; at < length; ++at) {
        hash = (uint16_t)((hash ^ bytes[at]) * UINT16_C(0x0193));
    }
    return hash;
}

static uint8_t xor8(const unsigned char *bytes, size_t length) {
    uint8_t value = 0;
    for (size_t at = 0; at < length; ++at) value ^= bytes[at];
    return value;
}

static int32_t read_case(const unsigned char *bytes) {
    uint32_t word = u32le(bytes);
    return word <= INT32_MAX ? (int32_t)word : -1 - (int32_t)(UINT32_MAX - word);
}

static uint16_t guard_word(const unsigned char *out) {
    uint16_t sum = 0;
    for (int at = 0; at < 8; ++at) {
        if (at == 4 || at == 5) continue;
        sum = (uint16_t)((sum + out[at]) & UINT16_C(0xffff));
    }
    return sum;
}

static void encode(unsigned char *out, int32_t level, int32_t temp, int32_t cond) {
    le16(out, (uint16_t)level);
    be16(out + 2, (uint16_t)(temp * 10));
    le16(out + 6, (uint16_t)cond);
    /* 本地一致性字：读数区（不含自身）的模 65536 字节和。零点读数下恰好为 0。 */
    be16(out + 4, guard_word(out));
    out[8] = xor8(out, 8);
    le16(out + 9, fnv1a16(out, 8));
    out[11] = 0x13;
    out[12] = 0x29;
    out[13] = 0;
    out[14] = 0;
    out[15] = 0;
}

int main(void) {
    unsigned char req[22];
    for (;;) {
        size_t count = fread(req, 1, sizeof(req), stdin);
        if (count == 0 && feof(stdin)) return 0;
        if (count != sizeof(req) || req[0] != 'F' || req[1] != 'Q' ||
            req[2] != 1 || req[3] != 0 || !u16le(req + 4) || fnv32(req, 18) != u32le(req + 18)) {
            fprintf(stderr, "invalid benign bench request\n");
            return 2;
        }
        int32_t level = read_case(req + 6);
        int32_t temp = read_case(req + 10);
        int32_t cond = read_case(req + 14);
        if (level < -1000 || level > 1000 || temp < -100 || temp > 100 ||
            cond < 0 || cond > 2000) {
            fprintf(stderr, "request exceeds synthetic bench range\n");
            return 3;
        }
        unsigned char answer[28] = {'F', 'R', 1, 0, req[4], req[5], 16, 0};
        encode(answer + 8, level, temp, cond);
        le32(answer + 24, fnv32(answer, 24));
        if (fwrite(answer, 1, sizeof(answer), stdout) != sizeof(answer) || fflush(stdout) != 0) return 4;
    }
}
