/* The instructions this CPU may not have, in plain C (as in Intel's & ARM's manuals) - so that the code
 * around them can be tested anywhere (GCC or Clang, on x86-64):
 *
 *     -DPK_SHIM=1     SHA-NI
 *     -DPK_SHIM=2     ARM's: NEON, AES, PMULL & SHA-2
 *
 * It says nothing about the real ones, of course: those are tested where they exist
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <immintrin.h>

static uint32_t shim_ror(uint32_t x, int n) { return x >> n | x << (32 - n); }
static uint32_t shim_S0(uint32_t x) { return shim_ror(x, 2) ^ shim_ror(x, 13) ^ shim_ror(x, 22); }
static uint32_t shim_S1(uint32_t x) { return shim_ror(x, 6) ^ shim_ror(x, 11) ^ shim_ror(x, 25); }
static uint32_t shim_s0(uint32_t x) { return shim_ror(x, 7) ^ shim_ror(x, 18) ^ x >> 3; }
static uint32_t shim_s1(uint32_t x) { return shim_ror(x, 17) ^ shim_ror(x, 19) ^ x >> 10; }
static uint32_t shim_ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
static uint32_t shim_maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
/* (n rounds of SHA-256, on a b c d e f g h) */
static void shim_rounds(uint32_t *v, const uint32_t *k, int n) {
    int i, j;
    for (i = 0; i < n; i++) {
        uint32_t t = v[7] + shim_S1(v[4]) + shim_ch(v[4], v[5], v[6]) + k[i], u = shim_S0(v[0]) + shim_maj(v[0], v[1], v[2]);
        for (j = 7; j > 0; j--) v[j] = v[j - 1];
        v[4] += t;
        v[0] = t + u;
    }
}

#if PK_SHIM == 1
static __m128i shim_rnds2(__m128i a, __m128i b, __m128i k) {
    uint32_t x[4], y[4], w[4], v[8], r[4];
    memcpy(x, &a, 16); memcpy(y, &b, 16); memcpy(w, &k, 16);
    v[0] = y[3]; v[1] = y[2]; v[2] = x[3]; v[3] = x[2]; v[4] = y[1]; v[5] = y[0]; v[6] = x[1]; v[7] = x[0];
    shim_rounds(v, w, 2);
    r[3] = v[0]; r[2] = v[1]; r[1] = v[4]; r[0] = v[5];
    memcpy(&a, r, 16);
    return a;
}
static __m128i shim_msg1(__m128i a, __m128i b) {
    uint32_t x[4], y[4];
    memcpy(x, &a, 16); memcpy(y, &b, 16);
    x[0] += shim_s0(x[1]); x[1] += shim_s0(x[2]); x[2] += shim_s0(x[3]); x[3] += shim_s0(y[0]);
    memcpy(&a, x, 16);
    return a;
}
static __m128i shim_msg2(__m128i a, __m128i b) {
    uint32_t x[4], y[4];
    memcpy(x, &a, 16); memcpy(y, &b, 16);
    x[0] += shim_s1(y[2]); x[1] += shim_s1(y[3]); x[2] += shim_s1(x[0]); x[3] += shim_s1(x[1]);
    memcpy(&a, x, 16);
    return a;
}
#define _mm_sha256rnds2_epu32 shim_rnds2
#define _mm_sha256msg1_epu32  shim_msg1
#define _mm_sha256msg2_epu32  shim_msg2
#define PK_SHIM_HAS PK_HAS_SHA
#endif

#if PK_SHIM == 2
typedef uint8_t  uint8x16_t __attribute__((vector_size(16)));
typedef uint32_t uint32x4_t __attribute__((vector_size(16)));
typedef uint64_t uint64x2_t __attribute__((vector_size(16)));
typedef uint64_t poly64_t;
typedef struct { uint64_t v[2]; } poly128_t;
#define SHIM_IO(type, name, one) \
    static inline type vld1q_##name(const one *p) { type r; memcpy(&r, p, 16); return r; } \
    static inline void vst1q_##name(one *p, type x) { memcpy(p, &x, 16); }
SHIM_IO(uint8x16_t, u8, uint8_t)
SHIM_IO(uint32x4_t, u32, uint32_t)
SHIM_IO(uint64x2_t, u64, uint64_t)
#define vreinterpretq_u8_u32(x) ((uint8x16_t)(x))
#define vreinterpretq_u32_u8(x) ((uint32x4_t)(x))
#define vreinterpretq_u64_u8(x) ((uint64x2_t)(x))
#define vdupq_n_u32(x) ((uint32x4_t){x, x, x, x})
#define vdupq_n_u8(x)  ((uint8x16_t){x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x})
#define vaddq_u32(a, b) ((a) + (b))
#define veorq_u32(a, b) ((a) ^ (b))
#define veorq_u8(a, b)  ((a) ^ (b))
#define vorrq_u32(a, b) ((a) | (b))
#define vshlq_n_u32(a, n) ((a) << (n))
#define vshrq_n_u32(a, n) ((a) >> (n))
static inline uint8x16_t vsetq_lane_u8(uint8_t x, uint8x16_t v, int i) { v[i] = x; return v; }
static inline uint32x4_t vsetq_lane_u32(uint32_t x, uint32x4_t v, int i) { v[i] = x; return v; }
static inline uint8x16_t vextq_u8(uint8x16_t a, uint8x16_t b, int n) { uint8x16_t r; int i; for (i = 0; i < 16; i++) r[i] = i + n < 16 ? a[i + n] : b[i + n - 16]; return r; }
static inline uint8x16_t vrev32q_u8(uint8x16_t a) { uint8x16_t r; int i; for (i = 0; i < 16; i++) r[i] = a[i ^ 3]; return r; }
static inline uint8x16_t vrbitq_u8(uint8x16_t a) { uint8x16_t r; int i, k; for (i = 0; i < 16; i++) { uint8_t x = 0; for (k = 0; k < 8; k++) x |= (uint8_t)((a[i] >> k & 1) << (7 - k)); r[i] = x; } return r; }
static inline poly128_t vmull_p64(poly64_t a, poly64_t b) {
    poly128_t r = {{0, 0}};
    int i;
    for (i = 0; i < 64; i++) if (b >> i & 1) { r.v[0] ^= a << i; if (i) r.v[1] ^= a >> (64 - i); }
    return r;
}
static inline uint8x16_t vreinterpretq_u8_p128(poly128_t p) { uint8x16_t r; memcpy(&r, &p, 16); return r; }
static uint8_t shim_times(uint8_t a, uint8_t b) { uint8_t r = 0; while (b) { if (b & 1) r ^= a; a = (uint8_t)(a << 1 ^ (a >> 7) * 0x1B); b >>= 1; } return r; }
static uint8_t shim_sbox(uint8_t x) {
    static uint8_t table[256];
    static int ready;
    if (!ready) {
        int i, j;
        for (i = 0; i < 256; i++) {
            uint8_t v = 0;
            for (j = 1; j < 256; j++) if (shim_times((uint8_t)i, (uint8_t)j) == 1) v = (uint8_t)j;
            table[i] = (uint8_t)(v ^ (v << 1 | v >> 7) ^ (v << 2 | v >> 6) ^ (v << 3 | v >> 5) ^ (v << 4 | v >> 4) ^ 0x63);
        }
        ready = 1;
    }
    return table[x];
}
/* AESE: the key first, then ShiftRows & SubBytes; AESMC: MixColumns */
static inline uint8x16_t vaeseq_u8(uint8x16_t a, uint8x16_t k) { uint8x16_t r; int i; a ^= k; for (i = 0; i < 16; i++) r[i] = shim_sbox(a[(i + 4 * (i & 3)) & 15]); return r; }
static inline uint8x16_t vaesmcq_u8(uint8x16_t a) {
    uint8x16_t r;
    int i;
    for (i = 0; i < 16; i++) { int c = i & 12; r[i] = (uint8_t)(shim_times(a[i], 2) ^ shim_times(a[c | ((i + 1) & 3)], 3) ^ a[c | ((i + 2) & 3)] ^ a[c | ((i + 3) & 3)]); }
    return r;
}
static inline void shim_four(uint32_t *v, uint32x4_t abcd, uint32x4_t efgh, uint32x4_t k) {
    uint32_t w[4];
    memcpy(v, &abcd, 16); memcpy(v + 4, &efgh, 16); memcpy(w, &k, 16);
    shim_rounds(v, w, 4);
}
static inline uint32x4_t vsha256hq_u32(uint32x4_t abcd, uint32x4_t efgh, uint32x4_t k) { uint32_t v[8]; shim_four(v, abcd, efgh, k); return vld1q_u32(v); }
static inline uint32x4_t vsha256h2q_u32(uint32x4_t efgh, uint32x4_t abcd, uint32x4_t k) { uint32_t v[8]; shim_four(v, abcd, efgh, k); return vld1q_u32(v + 4); }
static inline uint32x4_t vsha256su0q_u32(uint32x4_t a, uint32x4_t b) { uint32x4_t r = {a[0] + shim_s0(a[1]), a[1] + shim_s0(a[2]), a[2] + shim_s0(a[3]), a[3] + shim_s0(b[0])}; return r; }
static inline uint32x4_t vsha256su1q_u32(uint32x4_t t, uint32x4_t b, uint32x4_t c) {
    uint32x4_t r;
    r[0] = t[0] + b[1] + shim_s1(c[2]); r[1] = t[1] + b[2] + shim_s1(c[3]);
    r[2] = t[2] + b[3] + shim_s1(r[0]); r[3] = t[3] + c[0] + shim_s1(r[1]);
    return r;
}
#define PK_ARM_SHIM 1
#endif
