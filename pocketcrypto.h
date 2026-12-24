/*
 * PocketCrypto - small, fast, portable cryptography in C.
 * Single header, stb-style.
 *
 *     hashes      SHA-256 (& 224), SHA-512 (& 384, 512/256), SHA-3, BLAKE2b - & MD5, SHA-1, CRC-32
 *     keys        HMAC, HKDF, PBKDF2, Argon2id
 *     encryption  AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305 (authenticated, all of them)
 *     public key  X25519, Ed25519 - & post-quantum: X-Wing, ML-KEM-768, ML-DSA (with Ed25519, or without)
 *     & also      random bytes, constant-time comparison, hex, base64
 *
 * Usage:
 *     #define PK_IMPLEMENTATION       // in exactly ONE .c file
 *     #include "pocketcrypto.h"
 *
 *     uint8_t hash[PK_MAX_HASH];
 *     pk_hash(PK_SHA256, "abc", 3, hash);
 *
 *     uint8_t key[32];
 *     pk_random(key, 32);                                       // once - & keep it secret
 *     uint8_t *box = malloc(len + PK_SEAL_EXTRA);
 *     size_t n = pk_seal(key, text, len, box);                  // encrypted
 *     uint8_t *back = malloc(n);
 *     ptrdiff_t m = pk_open(key, box, n, back);                 // -1: not that key, or tampered with
 *
 * Options (define before including):
 *     PK_STATIC               make every function static (single-TU use)
 *     PK_PORTABLE             plain C only: no AES-NI & co.
 *     PK_NO_ARGON2            leave out Argon2id (then, nothing in here ever allocates memory)
 *     PK_MALLOC, PK_FREE      the allocator, for Argon2id (default: stdlib's)
 *
 * What depends on a secret never decides where to jump, or which address to read:
 * AES (without the CPU's own instructions) is bitsliced, X25519 & Ed25519 take the
 * same steps for every key. (ML-DSA tries again until a signature fits: how many times
 * says nothing about the key.) Not reviewed by anyone else, though: if lives (or a
 * lot of money) depend on it, use something that has been.
 *
 * MIT License
 * Copyright (c) 2026 Yanis Zafirópulos
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */

#ifndef POCKETCRYPTO_H
#define POCKETCRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define PK_VERSION "0.2.0"

#ifdef PK_STATIC
#  define PK_API static
#  define PK_DEF static
#else
#  define PK_API extern
#  define PK_DEF
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ---- hashes ---- */

typedef enum pk_algorithm {
    PK_SHA256, PK_SHA224, PK_SHA512, PK_SHA384, PK_SHA512_256,
    PK_SHA3_224, PK_SHA3_256, PK_SHA3_384, PK_SHA3_512,
    PK_BLAKE2B, PK_BLAKE2B_256,
    PK_MD5, PK_SHA1             /* (broken: only for what already uses them) */
} pk_algorithm;

#define PK_MAX_HASH  64         /* bytes: the longest one                    */
#define PK_MAX_BLOCK 144

/* all at once: out gets pk_hash_size(algorithm) bytes */
PK_API void pk_hash(pk_algorithm a, const void *data, size_t len, uint8_t *out);

/* ...or piece by piece */
typedef struct pk_hasher {
    union { uint32_t w[8]; uint64_t q[25]; } state;
    uint8_t block[PK_MAX_BLOCK];
    uint64_t total;             /* bytes, so far                             */
    size_t used;                /* ...of them, in block                      */
    pk_algorithm algorithm;
} pk_hasher;
PK_API void pk_hash_init(pk_hasher *h, pk_algorithm a);
PK_API void pk_hash_update(pk_hasher *h, const void *data, size_t len);
PK_API void pk_hash_final(pk_hasher *h, uint8_t *out);

PK_API size_t pk_hash_size(pk_algorithm a);         /* 32, for SHA-256       */
PK_API const char *pk_hash_name(pk_algorithm a);    /* "sha256"              */
PK_API int pk_hash_named(const char *name);         /* (-1: there's no such) */

/* BLAKE2b, as long as you want it (1-64 bytes) - & with a key (0-64 bytes), a MAC */
PK_API void pk_blake2b(const void *data, size_t len, const void *key, size_t klen, uint8_t *out, size_t outlen);

/* a checksum, not a hash. To go on: crc is the one so far (0: at first) */
PK_API uint32_t pk_crc32(uint32_t crc, const void *data, size_t len);

/* ---- keys ---- */

PK_API void pk_hmac(pk_algorithm a, const void *key, size_t klen, const void *data, size_t len, uint8_t *out);
typedef struct pk_hmacer { pk_hasher inner, outer; } pk_hmacer;
PK_API void pk_hmac_init(pk_hmacer *h, pk_algorithm a, const void *key, size_t klen);
PK_API void pk_hmac_update(pk_hmacer *h, const void *data, size_t len);
PK_API void pk_hmac_final(pk_hmacer *h, uint8_t *out);

/* these: 1, or 0 if there's something wrong with what they're given */

/* from a key (or any other secret, as long as nobody could guess it) to as many as needed */
PK_API int pk_hkdf(pk_algorithm a, const void *secret, size_t slen, const void *salt, size_t saltlen,
                   const void *info, size_t infolen, uint8_t *out, size_t outlen);
/* from a password to a key: slowly - that's the point. salt: 16 random bytes, say (not a secret) */
PK_API int pk_pbkdf2(pk_algorithm a, const void *password, size_t plen, const void *salt, size_t saltlen,
                     uint32_t iterations, uint8_t *out, size_t outlen);
#ifndef PK_NO_ARGON2
/* the one to use for passwords. E.g. memory: 65536 (KB), passes: 3, lanes: 4 (0, also: no memory) */
PK_API int pk_argon2id(const void *password, size_t plen, const void *salt, size_t saltlen,
                       uint32_t memory, uint32_t passes, uint32_t lanes, uint8_t *out, size_t outlen);
#endif

/* ---- encryption ---- */

/* a message, sealed: nobody without the key can read it, or change it without pk_open knowing.
 * out: len + PK_SEAL_EXTRA bytes (a random nonce, the message, a tag) - XChaCha20-Poly1305.
 * How many bytes that was - 0: no random bytes to be had. (in & out: they may be the same place, here & below) */
#define PK_SEAL_EXTRA 40
PK_API size_t pk_seal(const uint8_t key[32], const void *in, size_t len, uint8_t *out);
/* (out: len - PK_SEAL_EXTRA bytes) how long the message is - or -1: it's not for that key, or not what it was */
PK_API ptrdiff_t pk_open(const uint8_t key[32], const void *in, size_t len, uint8_t *out);

/* the same, by hand */
typedef enum pk_cipher {
    PK_AES_GCM,                 /* key: 16, 24 or 32 bytes; nonce: 12 (or any other length) */
    PK_CHACHA20_POLY1305,       /* 32; 12                                    */
    PK_XCHACHA20_POLY1305       /* 32; 24 (long enough to be random)         */
} pk_cipher;
#define PK_TAG 16
/* Never the same nonce twice, with the same key! out: len bytes (it may be `in` itself). ad: something
 * that's not encrypted, but can't be changed either (or NULL, 0) */
PK_API int pk_encrypt(pk_cipher c, const void *key, size_t klen, const void *nonce, size_t nlen, const void *ad, size_t alen,
                      const void *in, size_t len, uint8_t *out, uint8_t tag[PK_TAG]);
/* 0: the tag isn't right - out: all zeros */
PK_API int pk_decrypt(pk_cipher c, const void *key, size_t klen, const void *nonce, size_t nlen, const void *ad, size_t alen,
                      const void *in, size_t len, const uint8_t tag[PK_TAG], uint8_t *out);

/* ---- public keys ---- */

/* X25519: each one has a secret (32 random bytes) & sends its public key to the other: both get the
 * same secret (then: pk_hkdf, or pk_hash). 0: that's no public key to trust */
PK_API void pk_x25519_public(uint8_t pub[32], const uint8_t secret[32]);
PK_API int pk_x25519(uint8_t shared[32], const uint8_t secret[32], const uint8_t pub[32]);

/* Ed25519: signatures. (pub, when signing: that very secret's - never one from anybody else, or the signature
 * could give the secret away) */
PK_API void pk_ed25519_public(uint8_t pub[32], const uint8_t secret[32]);
PK_API void pk_ed25519_sign(uint8_t sig[64], const void *msg, size_t len, const uint8_t secret[32], const uint8_t pub[32]);
PK_API int pk_ed25519_verify(const uint8_t sig[64], const void *msg, size_t len, const uint8_t pub[32]);

/* ---- public keys, for when there are quantum computers ---- */

/* X25519 & Ed25519 won't stand up to a large enough one - & what's sent today may be kept until then.
 * So: something newer AND something older, together. It takes breaking both. */

/* a message, sealed for somebody: anyone can, with their public key - only their secret (32 random bytes)
 * opens it. Who it's from, it doesn't say. out: len + PK_SEAL_FOR_EXTRA bytes. How many that was -
 * 0: that's no public key, or no random bytes to be had */
#define PK_XWING_PUBLIC 1216
#define PK_XWING_BOX    1120
#define PK_SEAL_FOR_EXTRA (PK_XWING_BOX + PK_SEAL_EXTRA)
PK_API size_t pk_seal_for(const uint8_t pub[PK_XWING_PUBLIC], const void *in, size_t len, uint8_t *out);
/* (out: len - PK_SEAL_FOR_EXTRA bytes) how long the message is - or -1: it's not for them, or not what it was */
PK_API ptrdiff_t pk_open_with(const uint8_t secret[32], const void *in, size_t len, uint8_t *out);

/* X-Wing (ML-KEM-768 & X25519): the same secret for both, by hand. They send pub; we send them the box - 0: that's
 * no public key, or no random bytes. Opening it never fails: if it's not what was sent, it's another secret */
PK_API void pk_xwing_public(uint8_t pub[PK_XWING_PUBLIC], const uint8_t secret[32]);
PK_API int pk_xwing_encapsulate(uint8_t box[PK_XWING_BOX], uint8_t shared[32], const uint8_t pub[PK_XWING_PUBLIC]);
PK_API void pk_xwing_decapsulate(uint8_t shared[32], const uint8_t box[PK_XWING_BOX], const uint8_t secret[32]);

/* ...& ML-KEM-768 on its own, for what's made out of it (secret: 64 random bytes - FIPS 203's d, then z) */
#define PK_MLKEM_PUBLIC 1184
#define PK_MLKEM_BOX    1088
PK_API void pk_mlkem_public(uint8_t pub[PK_MLKEM_PUBLIC], const uint8_t secret[64]);
PK_API int pk_mlkem_encapsulate(uint8_t box[PK_MLKEM_BOX], uint8_t shared[32], const uint8_t pub[PK_MLKEM_PUBLIC]);
PK_API void pk_mlkem_decapsulate(uint8_t shared[32], const uint8_t box[PK_MLKEM_BOX], const uint8_t secret[64]);

/* signatures: ML-DSA & Ed25519, together (RFC 10073's: id-MLDSA44-Ed25519-SHA512, id-MLDSA65-Ed25519-SHA512).
 * secret: 64 random bytes. context: what it's for, up to 255 bytes (or NULL, 0) - the same to verify it.
 * (Signing takes some 80 KB of stack) */
typedef enum pk_mldsa { PK_MLDSA44, PK_MLDSA65 /* (stronger, & larger) */ } pk_mldsa;
#define PK_MLDSA44_PUBLIC 1312
#define PK_MLDSA44_SIGNATURE 2420
#define PK_MLDSA65_PUBLIC 1952
#define PK_MLDSA65_SIGNATURE 3309
#define PK_HYBRID44_PUBLIC (PK_MLDSA44_PUBLIC + 32)
#define PK_HYBRID44_SIGNATURE (PK_MLDSA44_SIGNATURE + 64)
#define PK_HYBRID65_PUBLIC (PK_MLDSA65_PUBLIC + 32)
#define PK_HYBRID65_SIGNATURE (PK_MLDSA65_SIGNATURE + 64)
PK_API void pk_hybrid_public(pk_mldsa v, uint8_t *pub, const uint8_t secret[64]);
PK_API int pk_hybrid_sign(pk_mldsa v, uint8_t *sig, const void *msg, size_t len, const void *context, size_t clen, const uint8_t secret[64]);
PK_API int pk_hybrid_verify(pk_mldsa v, const uint8_t *sig, const void *msg, size_t len, const void *context, size_t clen, const uint8_t *pub);

/* ...& ML-DSA on its own (secret: 32 random bytes) */
PK_API void pk_mldsa_public(pk_mldsa v, uint8_t *pub, const uint8_t secret[32]);
PK_API int pk_mldsa_sign(pk_mldsa v, uint8_t *sig, const void *msg, size_t len, const void *context, size_t clen, const uint8_t secret[32]);
PK_API int pk_mldsa_verify(pk_mldsa v, const uint8_t *sig, const void *msg, size_t len, const void *context, size_t clen, const uint8_t *pub);

/* ---- & also ---- */

PK_API int pk_random(void *out, size_t len);                    /* from the system - 0: it couldn't */
PK_API int pk_equal(const void *a, const void *b, size_t len);  /* in the same time, wherever they differ */
PK_API void pk_wipe(void *p, size_t len);                       /* zeros - that no compiler leaves out */

/* text: NUL-terminated, in out */
PK_API size_t pk_hex(const void *data, size_t len, char *out);          /* 2 len + 1 */
PK_API ptrdiff_t pk_unhex(const char *s, size_t len, uint8_t *out);     /* how many bytes (-1: that's not hex) */
#define PK_BASE64_SIZE(len) (((len) + 2) / 3 * 4 + 1)
enum { PK_URL = 1 /* - & _, not + & / */, PK_NO_PADDING = 2 };
PK_API size_t pk_base64(const void *data, size_t len, char *out, int flags);
/* (either kind; line breaks & spaces: skipped) out: 3 bytes for every 4 */
PK_API ptrdiff_t pk_unbase64(const char *s, size_t len, uint8_t *out);

/* what's used: "aes-ni pclmul avx2 sha-ni" */
PK_API const char *pk_cpu(void);

#ifdef __cplusplus
}
#endif

#endif /* POCKETCRYPTO_H */

/* ========================================================================== */
#if defined(PK_IMPLEMENTATION) && !defined(POCKETCRYPTO_IMPLEMENTED)
#define POCKETCRYPTO_IMPLEMENTED

#include <string.h>
#if !defined(PK_NO_ARGON2) && !defined(PK_MALLOC)
#  include <stdlib.h>
#  define PK_MALLOC malloc
#  define PK_FREE   free
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define PK_INLINE static inline __attribute__((always_inline, unused))
#  define PK_TARGET(t) __attribute__((target(t)))
#elif defined(_MSC_VER)
#  define PK_INLINE static __forceinline
#  define PK_TARGET(t)
#else
#  define PK_INLINE static
#  define PK_TARGET(t)
#endif

/* which of the CPU's own instructions could be there */
#ifndef PK_PORTABLE
#  ifdef PK_ARM_SHIM            /* (tests/shim.h) */
#    define PK_ARM 1
#    define PK_ARM_ALWAYS 1
#    define PK_ARM_TARGET
#  elif (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
#    define PK_X86 1
#    include <immintrin.h>
#    ifdef _MSC_VER
#      include <intrin.h>
#    else
#      include <cpuid.h>
#    endif
#  elif defined(__aarch64__) && defined(__ARM_NEON) && !defined(__ARM_BIG_ENDIAN) && \
        (defined(__ARM_FEATURE_CRYPTO) || (defined(__ARM_FEATURE_AES) && defined(__ARM_FEATURE_SHA2)) || \
         (defined(__clang__) && __clang_major__ >= 17) || (defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 9))
#    define PK_ARM 1
#    include <arm_neon.h>
#    ifdef __linux__
#      include <sys/auxv.h>
#    endif
#    if defined(__ARM_FEATURE_CRYPTO) || (defined(__ARM_FEATURE_AES) && defined(__ARM_FEATURE_SHA2))
#      define PK_ARM_ALWAYS 1
#      define PK_ARM_TARGET
#    elif defined(__clang__)
#      define PK_ARM_TARGET PK_TARGET("aes,sha2")
#    else
#      define PK_ARM_TARGET PK_TARGET("+crypto")
#    endif
#  endif
#endif

/* >>> generated (tools/gen_tables.py) */
static const uint32_t pk_md5_k[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391,
};
static const uint64_t pk_sha512_k[80] = {
    0x428a2f98d728ae22ull,0x7137449123ef65cdull,0xb5c0fbcfec4d3b2full,0xe9b5dba58189dbbcull,
    0x3956c25bf348b538ull,0x59f111f1b605d019ull,0x923f82a4af194f9bull,0xab1c5ed5da6d8118ull,
    0xd807aa98a3030242ull,0x12835b0145706fbeull,0x243185be4ee4b28cull,0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full,0x80deb1fe3b1696b1ull,0x9bdc06a725c71235ull,0xc19bf174cf692694ull,
    0xe49b69c19ef14ad2ull,0xefbe4786384f25e3ull,0x0fc19dc68b8cd5b5ull,0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull,0x4a7484aa6ea6e483ull,0x5cb0a9dcbd41fbd4ull,0x76f988da831153b5ull,
    0x983e5152ee66dfabull,0xa831c66d2db43210ull,0xb00327c898fb213full,0xbf597fc7beef0ee4ull,
    0xc6e00bf33da88fc2ull,0xd5a79147930aa725ull,0x06ca6351e003826full,0x142929670a0e6e70ull,
    0x27b70a8546d22ffcull,0x2e1b21385c26c926ull,0x4d2c6dfc5ac42aedull,0x53380d139d95b3dfull,
    0x650a73548baf63deull,0x766a0abb3c77b2a8ull,0x81c2c92e47edaee6ull,0x92722c851482353bull,
    0xa2bfe8a14cf10364ull,0xa81a664bbc423001ull,0xc24b8b70d0f89791ull,0xc76c51a30654be30ull,
    0xd192e819d6ef5218ull,0xd69906245565a910ull,0xf40e35855771202aull,0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull,0x1e376c085141ab53ull,0x2748774cdf8eeb99ull,0x34b0bcb5e19b48a8ull,
    0x391c0cb3c5c95a63ull,0x4ed8aa4ae3418acbull,0x5b9cca4f7763e373ull,0x682e6ff3d6b2b8a3ull,
    0x748f82ee5defb2fcull,0x78a5636f43172f60ull,0x84c87814a1f0ab72ull,0x8cc702081a6439ecull,
    0x90befffa23631e28ull,0xa4506cebde82bde9ull,0xbef9a3f7b2c67915ull,0xc67178f2e372532bull,
    0xca273eceea26619cull,0xd186b8c721c0c207ull,0xeada7dd6cde0eb1eull,0xf57d4f7fee6ed178ull,
    0x06f067aa72176fbaull,0x0a637dc5a2c898a6ull,0x113f9804bef90daeull,0x1b710b35131c471bull,
    0x28db77f523047d84ull,0x32caab7b40c72493ull,0x3c9ebe0a15c9bebcull,0x431d67c49c100d4cull,
    0x4cc5d4becb3e42b6ull,0x597f299cfc657e2aull,0x5fcb6fab3ad6faecull,0x6c44198c4a475817ull,
};
static const uint32_t pk_sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};
static const uint64_t pk_sha512_start[8] = {
    0x6a09e667f3bcc908ull,0xbb67ae8584caa73bull,0x3c6ef372fe94f82bull,0xa54ff53a5f1d36f1ull,
    0x510e527fade682d1ull,0x9b05688c2b3e6c1full,0x1f83d9abfb41bd6bull,0x5be0cd19137e2179ull,
};
static const uint64_t pk_sha384_start[8] = {
    0xcbbb9d5dc1059ed8ull,0x629a292a367cd507ull,0x9159015a3070dd17ull,0x152fecd8f70e5939ull,
    0x67332667ffc00b31ull,0x8eb44a8768581511ull,0xdb0c2e0d64f98fa7ull,0x47b5481dbefa4fa4ull,
};
static const uint64_t pk_sha512_256_start[8] = {
    0x22312194fc2bf72cull,0x9f555fa3c84c64c2ull,0x2393b86b6f53b151ull,0x963877195940eabdull,
    0x96283ee2a88effe3ull,0xbe5e1e2553863992ull,0x2b0199fc2c85b8aaull,0x0eb72ddc81c52ca2ull,
};
static const uint64_t pk_keccak_k[24] = {
    0x0000000000000001ull,0x0000000000008082ull,0x800000000000808aull,0x8000000080008000ull,
    0x000000000000808bull,0x0000000080000001ull,0x8000000080008081ull,0x8000000000008009ull,
    0x000000000000008aull,0x0000000000000088ull,0x0000000080008009ull,0x000000008000000aull,
    0x000000008000808bull,0x800000000000008bull,0x8000000000008089ull,0x8000000000008003ull,
    0x8000000000008002ull,0x8000000000000080ull,0x000000000000800aull,0x800000008000000aull,
    0x8000000080008081ull,0x8000000000008080ull,0x0000000080000001ull,0x8000000080008008ull,
};
static const uint32_t pk_crc_table[8][256] = {
  {
    0x0,0x77073096,0xee0e612c,0x990951ba,0x76dc419,0x706af48f,0xe963a535,0x9e6495a3,0xedb8832,0x79dcb8a4,0xe0d5e91e,0x97d2d988,
    0x9b64c2b,0x7eb17cbd,0xe7b82d07,0x90bf1d91,0x1db71064,0x6ab020f2,0xf3b97148,0x84be41de,0x1adad47d,0x6ddde4eb,0xf4d4b551,0x83d385c7,
    0x136c9856,0x646ba8c0,0xfd62f97a,0x8a65c9ec,0x14015c4f,0x63066cd9,0xfa0f3d63,0x8d080df5,0x3b6e20c8,0x4c69105e,0xd56041e4,0xa2677172,
    0x3c03e4d1,0x4b04d447,0xd20d85fd,0xa50ab56b,0x35b5a8fa,0x42b2986c,0xdbbbc9d6,0xacbcf940,0x32d86ce3,0x45df5c75,0xdcd60dcf,0xabd13d59,
    0x26d930ac,0x51de003a,0xc8d75180,0xbfd06116,0x21b4f4b5,0x56b3c423,0xcfba9599,0xb8bda50f,0x2802b89e,0x5f058808,0xc60cd9b2,0xb10be924,
    0x2f6f7c87,0x58684c11,0xc1611dab,0xb6662d3d,0x76dc4190,0x1db7106,0x98d220bc,0xefd5102a,0x71b18589,0x6b6b51f,0x9fbfe4a5,0xe8b8d433,
    0x7807c9a2,0xf00f934,0x9609a88e,0xe10e9818,0x7f6a0dbb,0x86d3d2d,0x91646c97,0xe6635c01,0x6b6b51f4,0x1c6c6162,0x856530d8,0xf262004e,
    0x6c0695ed,0x1b01a57b,0x8208f4c1,0xf50fc457,0x65b0d9c6,0x12b7e950,0x8bbeb8ea,0xfcb9887c,0x62dd1ddf,0x15da2d49,0x8cd37cf3,0xfbd44c65,
    0x4db26158,0x3ab551ce,0xa3bc0074,0xd4bb30e2,0x4adfa541,0x3dd895d7,0xa4d1c46d,0xd3d6f4fb,0x4369e96a,0x346ed9fc,0xad678846,0xda60b8d0,
    0x44042d73,0x33031de5,0xaa0a4c5f,0xdd0d7cc9,0x5005713c,0x270241aa,0xbe0b1010,0xc90c2086,0x5768b525,0x206f85b3,0xb966d409,0xce61e49f,
    0x5edef90e,0x29d9c998,0xb0d09822,0xc7d7a8b4,0x59b33d17,0x2eb40d81,0xb7bd5c3b,0xc0ba6cad,0xedb88320,0x9abfb3b6,0x3b6e20c,0x74b1d29a,
    0xead54739,0x9dd277af,0x4db2615,0x73dc1683,0xe3630b12,0x94643b84,0xd6d6a3e,0x7a6a5aa8,0xe40ecf0b,0x9309ff9d,0xa00ae27,0x7d079eb1,
    0xf00f9344,0x8708a3d2,0x1e01f268,0x6906c2fe,0xf762575d,0x806567cb,0x196c3671,0x6e6b06e7,0xfed41b76,0x89d32be0,0x10da7a5a,0x67dd4acc,
    0xf9b9df6f,0x8ebeeff9,0x17b7be43,0x60b08ed5,0xd6d6a3e8,0xa1d1937e,0x38d8c2c4,0x4fdff252,0xd1bb67f1,0xa6bc5767,0x3fb506dd,0x48b2364b,
    0xd80d2bda,0xaf0a1b4c,0x36034af6,0x41047a60,0xdf60efc3,0xa867df55,0x316e8eef,0x4669be79,0xcb61b38c,0xbc66831a,0x256fd2a0,0x5268e236,
    0xcc0c7795,0xbb0b4703,0x220216b9,0x5505262f,0xc5ba3bbe,0xb2bd0b28,0x2bb45a92,0x5cb36a04,0xc2d7ffa7,0xb5d0cf31,0x2cd99e8b,0x5bdeae1d,
    0x9b64c2b0,0xec63f226,0x756aa39c,0x26d930a,0x9c0906a9,0xeb0e363f,0x72076785,0x5005713,0x95bf4a82,0xe2b87a14,0x7bb12bae,0xcb61b38,
    0x92d28e9b,0xe5d5be0d,0x7cdcefb7,0xbdbdf21,0x86d3d2d4,0xf1d4e242,0x68ddb3f8,0x1fda836e,0x81be16cd,0xf6b9265b,0x6fb077e1,0x18b74777,
    0x88085ae6,0xff0f6a70,0x66063bca,0x11010b5c,0x8f659eff,0xf862ae69,0x616bffd3,0x166ccf45,0xa00ae278,0xd70dd2ee,0x4e048354,0x3903b3c2,
    0xa7672661,0xd06016f7,0x4969474d,0x3e6e77db,0xaed16a4a,0xd9d65adc,0x40df0b66,0x37d83bf0,0xa9bcae53,0xdebb9ec5,0x47b2cf7f,0x30b5ffe9,
    0xbdbdf21c,0xcabac28a,0x53b39330,0x24b4a3a6,0xbad03605,0xcdd70693,0x54de5729,0x23d967bf,0xb3667a2e,0xc4614ab8,0x5d681b02,0x2a6f2b94,
    0xb40bbe37,0xc30c8ea1,0x5a05df1b,0x2d02ef8d,
  },
  {
    0x0,0x191b3141,0x32366282,0x2b2d53c3,0x646cc504,0x7d77f445,0x565aa786,0x4f4196c7,0xc8d98a08,0xd1c2bb49,0xfaefe88a,0xe3f4d9cb,
    0xacb54f0c,0xb5ae7e4d,0x9e832d8e,0x87981ccf,0x4ac21251,0x53d92310,0x78f470d3,0x61ef4192,0x2eaed755,0x37b5e614,0x1c98b5d7,0x5838496,
    0x821b9859,0x9b00a918,0xb02dfadb,0xa936cb9a,0xe6775d5d,0xff6c6c1c,0xd4413fdf,0xcd5a0e9e,0x958424a2,0x8c9f15e3,0xa7b24620,0xbea97761,
    0xf1e8e1a6,0xe8f3d0e7,0xc3de8324,0xdac5b265,0x5d5daeaa,0x44469feb,0x6f6bcc28,0x7670fd69,0x39316bae,0x202a5aef,0xb07092c,0x121c386d,
    0xdf4636f3,0xc65d07b2,0xed705471,0xf46b6530,0xbb2af3f7,0xa231c2b6,0x891c9175,0x9007a034,0x179fbcfb,0xe848dba,0x25a9de79,0x3cb2ef38,
    0x73f379ff,0x6ae848be,0x41c51b7d,0x58de2a3c,0xf0794f05,0xe9627e44,0xc24f2d87,0xdb541cc6,0x94158a01,0x8d0ebb40,0xa623e883,0xbf38d9c2,
    0x38a0c50d,0x21bbf44c,0xa96a78f,0x138d96ce,0x5ccc0009,0x45d73148,0x6efa628b,0x77e153ca,0xbabb5d54,0xa3a06c15,0x888d3fd6,0x91960e97,
    0xded79850,0xc7cca911,0xece1fad2,0xf5facb93,0x7262d75c,0x6b79e61d,0x4054b5de,0x594f849f,0x160e1258,0xf152319,0x243870da,0x3d23419b,
    0x65fd6ba7,0x7ce65ae6,0x57cb0925,0x4ed03864,0x191aea3,0x188a9fe2,0x33a7cc21,0x2abcfd60,0xad24e1af,0xb43fd0ee,0x9f12832d,0x8609b26c,
    0xc94824ab,0xd05315ea,0xfb7e4629,0xe2657768,0x2f3f79f6,0x362448b7,0x1d091b74,0x4122a35,0x4b53bcf2,0x52488db3,0x7965de70,0x607eef31,
    0xe7e6f3fe,0xfefdc2bf,0xd5d0917c,0xcccba03d,0x838a36fa,0x9a9107bb,0xb1bc5478,0xa8a76539,0x3b83984b,0x2298a90a,0x9b5fac9,0x10aecb88,
    0x5fef5d4f,0x46f46c0e,0x6dd93fcd,0x74c20e8c,0xf35a1243,0xea412302,0xc16c70c1,0xd8774180,0x9736d747,0x8e2de606,0xa500b5c5,0xbc1b8484,
    0x71418a1a,0x685abb5b,0x4377e898,0x5a6cd9d9,0x152d4f1e,0xc367e5f,0x271b2d9c,0x3e001cdd,0xb9980012,0xa0833153,0x8bae6290,0x92b553d1,
    0xddf4c516,0xc4eff457,0xefc2a794,0xf6d996d5,0xae07bce9,0xb71c8da8,0x9c31de6b,0x852aef2a,0xca6b79ed,0xd37048ac,0xf85d1b6f,0xe1462a2e,
    0x66de36e1,0x7fc507a0,0x54e85463,0x4df36522,0x2b2f3e5,0x1ba9c2a4,0x30849167,0x299fa026,0xe4c5aeb8,0xfdde9ff9,0xd6f3cc3a,0xcfe8fd7b,
    0x80a96bbc,0x99b25afd,0xb29f093e,0xab84387f,0x2c1c24b0,0x350715f1,0x1e2a4632,0x7317773,0x4870e1b4,0x516bd0f5,0x7a468336,0x635db277,
    0xcbfad74e,0xd2e1e60f,0xf9ccb5cc,0xe0d7848d,0xaf96124a,0xb68d230b,0x9da070c8,0x84bb4189,0x3235d46,0x1a386c07,0x31153fc4,0x280e0e85,
    0x674f9842,0x7e54a903,0x5579fac0,0x4c62cb81,0x8138c51f,0x9823f45e,0xb30ea79d,0xaa1596dc,0xe554001b,0xfc4f315a,0xd7626299,0xce7953d8,
    0x49e14f17,0x50fa7e56,0x7bd72d95,0x62cc1cd4,0x2d8d8a13,0x3496bb52,0x1fbbe891,0x6a0d9d0,0x5e7ef3ec,0x4765c2ad,0x6c48916e,0x7553a02f,
    0x3a1236e8,0x230907a9,0x824546a,0x113f652b,0x96a779e4,0x8fbc48a5,0xa4911b66,0xbd8a2a27,0xf2cbbce0,0xebd08da1,0xc0fdde62,0xd9e6ef23,
    0x14bce1bd,0xda7d0fc,0x268a833f,0x3f91b27e,0x70d024b9,0x69cb15f8,0x42e6463b,0x5bfd777a,0xdc656bb5,0xc57e5af4,0xee530937,0xf7483876,
    0xb809aeb1,0xa1129ff0,0x8a3fcc33,0x9324fd72,
  },
  {
    0x0,0x1c26a37,0x384d46e,0x246be59,0x709a8dc,0x6cbc2eb,0x48d7cb2,0x54f1685,0xe1351b8,0xfd13b8f,0xd9785d6,0xc55efe1,
    0x91af964,0x8d89353,0xa9e2d0a,0xb5c473d,0x1c26a370,0x1de4c947,0x1fa2771e,0x1e601d29,0x1b2f0bac,0x1aed619b,0x18abdfc2,0x1969b5f5,
    0x1235f2c8,0x13f798ff,0x11b126a6,0x10734c91,0x153c5a14,0x14fe3023,0x16b88e7a,0x177ae44d,0x384d46e0,0x398f2cd7,0x3bc9928e,0x3a0bf8b9,
    0x3f44ee3c,0x3e86840b,0x3cc03a52,0x3d025065,0x365e1758,0x379c7d6f,0x35dac336,0x3418a901,0x3157bf84,0x3095d5b3,0x32d36bea,0x331101dd,
    0x246be590,0x25a98fa7,0x27ef31fe,0x262d5bc9,0x23624d4c,0x22a0277b,0x20e69922,0x2124f315,0x2a78b428,0x2bbade1f,0x29fc6046,0x283e0a71,
    0x2d711cf4,0x2cb376c3,0x2ef5c89a,0x2f37a2ad,0x709a8dc0,0x7158e7f7,0x731e59ae,0x72dc3399,0x7793251c,0x76514f2b,0x7417f172,0x75d59b45,
    0x7e89dc78,0x7f4bb64f,0x7d0d0816,0x7ccf6221,0x798074a4,0x78421e93,0x7a04a0ca,0x7bc6cafd,0x6cbc2eb0,0x6d7e4487,0x6f38fade,0x6efa90e9,
    0x6bb5866c,0x6a77ec5b,0x68315202,0x69f33835,0x62af7f08,0x636d153f,0x612bab66,0x60e9c151,0x65a6d7d4,0x6464bde3,0x662203ba,0x67e0698d,
    0x48d7cb20,0x4915a117,0x4b531f4e,0x4a917579,0x4fde63fc,0x4e1c09cb,0x4c5ab792,0x4d98dda5,0x46c49a98,0x4706f0af,0x45404ef6,0x448224c1,
    0x41cd3244,0x400f5873,0x4249e62a,0x438b8c1d,0x54f16850,0x55330267,0x5775bc3e,0x56b7d609,0x53f8c08c,0x523aaabb,0x507c14e2,0x51be7ed5,
    0x5ae239e8,0x5b2053df,0x5966ed86,0x58a487b1,0x5deb9134,0x5c29fb03,0x5e6f455a,0x5fad2f6d,0xe1351b80,0xe0f771b7,0xe2b1cfee,0xe373a5d9,
    0xe63cb35c,0xe7fed96b,0xe5b86732,0xe47a0d05,0xef264a38,0xeee4200f,0xeca29e56,0xed60f461,0xe82fe2e4,0xe9ed88d3,0xebab368a,0xea695cbd,
    0xfd13b8f0,0xfcd1d2c7,0xfe976c9e,0xff5506a9,0xfa1a102c,0xfbd87a1b,0xf99ec442,0xf85cae75,0xf300e948,0xf2c2837f,0xf0843d26,0xf1465711,
    0xf4094194,0xf5cb2ba3,0xf78d95fa,0xf64fffcd,0xd9785d60,0xd8ba3757,0xdafc890e,0xdb3ee339,0xde71f5bc,0xdfb39f8b,0xddf521d2,0xdc374be5,
    0xd76b0cd8,0xd6a966ef,0xd4efd8b6,0xd52db281,0xd062a404,0xd1a0ce33,0xd3e6706a,0xd2241a5d,0xc55efe10,0xc49c9427,0xc6da2a7e,0xc7184049,
    0xc25756cc,0xc3953cfb,0xc1d382a2,0xc011e895,0xcb4dafa8,0xca8fc59f,0xc8c97bc6,0xc90b11f1,0xcc440774,0xcd866d43,0xcfc0d31a,0xce02b92d,
    0x91af9640,0x906dfc77,0x922b422e,0x93e92819,0x96a63e9c,0x976454ab,0x9522eaf2,0x94e080c5,0x9fbcc7f8,0x9e7eadcf,0x9c381396,0x9dfa79a1,
    0x98b56f24,0x99770513,0x9b31bb4a,0x9af3d17d,0x8d893530,0x8c4b5f07,0x8e0de15e,0x8fcf8b69,0x8a809dec,0x8b42f7db,0x89044982,0x88c623b5,
    0x839a6488,0x82580ebf,0x801eb0e6,0x81dcdad1,0x8493cc54,0x8551a663,0x8717183a,0x86d5720d,0xa9e2d0a0,0xa820ba97,0xaa6604ce,0xaba46ef9,
    0xaeeb787c,0xaf29124b,0xad6fac12,0xacadc625,0xa7f18118,0xa633eb2f,0xa4755576,0xa5b73f41,0xa0f829c4,0xa13a43f3,0xa37cfdaa,0xa2be979d,
    0xb5c473d0,0xb40619e7,0xb640a7be,0xb782cd89,0xb2cddb0c,0xb30fb13b,0xb1490f62,0xb08b6555,0xbbd72268,0xba15485f,0xb853f606,0xb9919c31,
    0xbcde8ab4,0xbd1ce083,0xbf5a5eda,0xbe9834ed,
  },
  {
    0x0,0xb8bc6765,0xaa09c88b,0x12b5afee,0x8f629757,0x37def032,0x256b5fdc,0x9dd738b9,0xc5b428ef,0x7d084f8a,0x6fbde064,0xd7018701,
    0x4ad6bfb8,0xf26ad8dd,0xe0df7733,0x58631056,0x5019579f,0xe8a530fa,0xfa109f14,0x42acf871,0xdf7bc0c8,0x67c7a7ad,0x75720843,0xcdce6f26,
    0x95ad7f70,0x2d111815,0x3fa4b7fb,0x8718d09e,0x1acfe827,0xa2738f42,0xb0c620ac,0x87a47c9,0xa032af3e,0x188ec85b,0xa3b67b5,0xb28700d0,
    0x2f503869,0x97ec5f0c,0x8559f0e2,0x3de59787,0x658687d1,0xdd3ae0b4,0xcf8f4f5a,0x7733283f,0xeae41086,0x525877e3,0x40edd80d,0xf851bf68,
    0xf02bf8a1,0x48979fc4,0x5a22302a,0xe29e574f,0x7f496ff6,0xc7f50893,0xd540a77d,0x6dfcc018,0x359fd04e,0x8d23b72b,0x9f9618c5,0x272a7fa0,
    0xbafd4719,0x241207c,0x10f48f92,0xa848e8f7,0x9b14583d,0x23a83f58,0x311d90b6,0x89a1f7d3,0x1476cf6a,0xaccaa80f,0xbe7f07e1,0x6c36084,
    0x5ea070d2,0xe61c17b7,0xf4a9b859,0x4c15df3c,0xd1c2e785,0x697e80e0,0x7bcb2f0e,0xc377486b,0xcb0d0fa2,0x73b168c7,0x6104c729,0xd9b8a04c,
    0x446f98f5,0xfcd3ff90,0xee66507e,0x56da371b,0xeb9274d,0xb6054028,0xa4b0efc6,0x1c0c88a3,0x81dbb01a,0x3967d77f,0x2bd27891,0x936e1ff4,
    0x3b26f703,0x839a9066,0x912f3f88,0x299358ed,0xb4446054,0xcf80731,0x1e4da8df,0xa6f1cfba,0xfe92dfec,0x462eb889,0x549b1767,0xec277002,
    0x71f048bb,0xc94c2fde,0xdbf98030,0x6345e755,0x6b3fa09c,0xd383c7f9,0xc1366817,0x798a0f72,0xe45d37cb,0x5ce150ae,0x4e54ff40,0xf6e89825,
    0xae8b8873,0x1637ef16,0x48240f8,0xbc3e279d,0x21e91f24,0x99557841,0x8be0d7af,0x335cb0ca,0xed59b63b,0x55e5d15e,0x47507eb0,0xffec19d5,
    0x623b216c,0xda874609,0xc832e9e7,0x708e8e82,0x28ed9ed4,0x9051f9b1,0x82e4565f,0x3a58313a,0xa78f0983,0x1f336ee6,0xd86c108,0xb53aa66d,
    0xbd40e1a4,0x5fc86c1,0x1749292f,0xaff54e4a,0x322276f3,0x8a9e1196,0x982bbe78,0x2097d91d,0x78f4c94b,0xc048ae2e,0xd2fd01c0,0x6a4166a5,
    0xf7965e1c,0x4f2a3979,0x5d9f9697,0xe523f1f2,0x4d6b1905,0xf5d77e60,0xe762d18e,0x5fdeb6eb,0xc2098e52,0x7ab5e937,0x680046d9,0xd0bc21bc,
    0x88df31ea,0x3063568f,0x22d6f961,0x9a6a9e04,0x7bda6bd,0xbf01c1d8,0xadb46e36,0x15080953,0x1d724e9a,0xa5ce29ff,0xb77b8611,0xfc7e174,
    0x9210d9cd,0x2aacbea8,0x38191146,0x80a57623,0xd8c66675,0x607a0110,0x72cfaefe,0xca73c99b,0x57a4f122,0xef189647,0xfdad39a9,0x45115ecc,
    0x764dee06,0xcef18963,0xdc44268d,0x64f841e8,0xf92f7951,0x41931e34,0x5326b1da,0xeb9ad6bf,0xb3f9c6e9,0xb45a18c,0x19f00e62,0xa14c6907,
    0x3c9b51be,0x842736db,0x96929935,0x2e2efe50,0x2654b999,0x9ee8defc,0x8c5d7112,0x34e11677,0xa9362ece,0x118a49ab,0x33fe645,0xbb838120,
    0xe3e09176,0x5b5cf613,0x49e959fd,0xf1553e98,0x6c820621,0xd43e6144,0xc68bceaa,0x7e37a9cf,0xd67f4138,0x6ec3265d,0x7c7689b3,0xc4caeed6,
    0x591dd66f,0xe1a1b10a,0xf3141ee4,0x4ba87981,0x13cb69d7,0xab770eb2,0xb9c2a15c,0x17ec639,0x9ca9fe80,0x241599e5,0x36a0360b,0x8e1c516e,
    0x866616a7,0x3eda71c2,0x2c6fde2c,0x94d3b949,0x90481f0,0xb1b8e695,0xa30d497b,0x1bb12e1e,0x43d23e48,0xfb6e592d,0xe9dbf6c3,0x516791a6,
    0xccb0a91f,0x740cce7a,0x66b96194,0xde0506f1,
  },
  {
    0x0,0x3d6029b0,0x7ac05360,0x47a07ad0,0xf580a6c0,0xc8e08f70,0x8f40f5a0,0xb220dc10,0x30704bc1,0xd106271,0x4ab018a1,0x77d03111,
    0xc5f0ed01,0xf890c4b1,0xbf30be61,0x825097d1,0x60e09782,0x5d80be32,0x1a20c4e2,0x2740ed52,0x95603142,0xa80018f2,0xefa06222,0xd2c04b92,
    0x5090dc43,0x6df0f5f3,0x2a508f23,0x1730a693,0xa5107a83,0x98705333,0xdfd029e3,0xe2b00053,0xc1c12f04,0xfca106b4,0xbb017c64,0x866155d4,
    0x344189c4,0x921a074,0x4e81daa4,0x73e1f314,0xf1b164c5,0xccd14d75,0x8b7137a5,0xb6111e15,0x431c205,0x3951ebb5,0x7ef19165,0x4391b8d5,
    0xa121b886,0x9c419136,0xdbe1ebe6,0xe681c256,0x54a11e46,0x69c137f6,0x2e614d26,0x13016496,0x9151f347,0xac31daf7,0xeb91a027,0xd6f18997,
    0x64d15587,0x59b17c37,0x1e1106e7,0x23712f57,0x58f35849,0x659371f9,0x22330b29,0x1f532299,0xad73fe89,0x9013d739,0xd7b3ade9,0xead38459,
    0x68831388,0x55e33a38,0x124340e8,0x2f236958,0x9d03b548,0xa0639cf8,0xe7c3e628,0xdaa3cf98,0x3813cfcb,0x573e67b,0x42d39cab,0x7fb3b51b,
    0xcd93690b,0xf0f340bb,0xb7533a6b,0x8a3313db,0x863840a,0x3503adba,0x72a3d76a,0x4fc3feda,0xfde322ca,0xc0830b7a,0x872371aa,0xba43581a,
    0x9932774d,0xa4525efd,0xe3f2242d,0xde920d9d,0x6cb2d18d,0x51d2f83d,0x167282ed,0x2b12ab5d,0xa9423c8c,0x9422153c,0xd3826fec,0xeee2465c,
    0x5cc29a4c,0x61a2b3fc,0x2602c92c,0x1b62e09c,0xf9d2e0cf,0xc4b2c97f,0x8312b3af,0xbe729a1f,0xc52460f,0x31326fbf,0x7692156f,0x4bf23cdf,
    0xc9a2ab0e,0xf4c282be,0xb362f86e,0x8e02d1de,0x3c220dce,0x142247e,0x46e25eae,0x7b82771e,0xb1e6b092,0x8c869922,0xcb26e3f2,0xf646ca42,
    0x44661652,0x79063fe2,0x3ea64532,0x3c66c82,0x8196fb53,0xbcf6d2e3,0xfb56a833,0xc6368183,0x74165d93,0x49767423,0xed60ef3,0x33b62743,
    0xd1062710,0xec660ea0,0xabc67470,0x96a65dc0,0x248681d0,0x19e6a860,0x5e46d2b0,0x6326fb00,0xe1766cd1,0xdc164561,0x9bb63fb1,0xa6d61601,
    0x14f6ca11,0x2996e3a1,0x6e369971,0x5356b0c1,0x70279f96,0x4d47b626,0xae7ccf6,0x3787e546,0x85a73956,0xb8c710e6,0xff676a36,0xc2074386,
    0x4057d457,0x7d37fde7,0x3a978737,0x7f7ae87,0xb5d77297,0x88b75b27,0xcf1721f7,0xf2770847,0x10c70814,0x2da721a4,0x6a075b74,0x576772c4,
    0xe547aed4,0xd8278764,0x9f87fdb4,0xa2e7d404,0x20b743d5,0x1dd76a65,0x5a7710b5,0x67173905,0xd537e515,0xe857cca5,0xaff7b675,0x92979fc5,
    0xe915e8db,0xd475c16b,0x93d5bbbb,0xaeb5920b,0x1c954e1b,0x21f567ab,0x66551d7b,0x5b3534cb,0xd965a31a,0xe4058aaa,0xa3a5f07a,0x9ec5d9ca,
    0x2ce505da,0x11852c6a,0x562556ba,0x6b457f0a,0x89f57f59,0xb49556e9,0xf3352c39,0xce550589,0x7c75d999,0x4115f029,0x6b58af9,0x3bd5a349,
    0xb9853498,0x84e51d28,0xc34567f8,0xfe254e48,0x4c059258,0x7165bbe8,0x36c5c138,0xba5e888,0x28d4c7df,0x15b4ee6f,0x521494bf,0x6f74bd0f,
    0xdd54611f,0xe03448af,0xa794327f,0x9af41bcf,0x18a48c1e,0x25c4a5ae,0x6264df7e,0x5f04f6ce,0xed242ade,0xd044036e,0x97e479be,0xaa84500e,
    0x4834505d,0x755479ed,0x32f4033d,0xf942a8d,0xbdb4f69d,0x80d4df2d,0xc774a5fd,0xfa148c4d,0x78441b9c,0x4524322c,0x28448fc,0x3fe4614c,
    0x8dc4bd5c,0xb0a494ec,0xf704ee3c,0xca64c78c,
  },
  {
    0x0,0xcb5cd3a5,0x4dc8a10b,0x869472ae,0x9b914216,0x50cd91b3,0xd659e31d,0x1d0530b8,0xec53826d,0x270f51c8,0xa19b2366,0x6ac7f0c3,
    0x77c2c07b,0xbc9e13de,0x3a0a6170,0xf156b2d5,0x3d6029b,0xc88ad13e,0x4e1ea390,0x85427035,0x9847408d,0x531b9328,0xd58fe186,0x1ed33223,
    0xef8580f6,0x24d95353,0xa24d21fd,0x6911f258,0x7414c2e0,0xbf481145,0x39dc63eb,0xf280b04e,0x7ac0536,0xccf0d693,0x4a64a43d,0x81387798,
    0x9c3d4720,0x57619485,0xd1f5e62b,0x1aa9358e,0xebff875b,0x20a354fe,0xa6372650,0x6d6bf5f5,0x706ec54d,0xbb3216e8,0x3da66446,0xf6fab7e3,
    0x47a07ad,0xcf26d408,0x49b2a6a6,0x82ee7503,0x9feb45bb,0x54b7961e,0xd223e4b0,0x197f3715,0xe82985c0,0x23755665,0xa5e124cb,0x6ebdf76e,
    0x73b8c7d6,0xb8e41473,0x3e7066dd,0xf52cb578,0xf580a6c,0xc404d9c9,0x4290ab67,0x89cc78c2,0x94c9487a,0x5f959bdf,0xd901e971,0x125d3ad4,
    0xe30b8801,0x28575ba4,0xaec3290a,0x659ffaaf,0x789aca17,0xb3c619b2,0x35526b1c,0xfe0eb8b9,0xc8e08f7,0xc7d2db52,0x4146a9fc,0x8a1a7a59,
    0x971f4ae1,0x5c439944,0xdad7ebea,0x118b384f,0xe0dd8a9a,0x2b81593f,0xad152b91,0x6649f834,0x7b4cc88c,0xb0101b29,0x36846987,0xfdd8ba22,
    0x8f40f5a,0xc3a8dcff,0x453cae51,0x8e607df4,0x93654d4c,0x58399ee9,0xdeadec47,0x15f13fe2,0xe4a78d37,0x2ffb5e92,0xa96f2c3c,0x6233ff99,
    0x7f36cf21,0xb46a1c84,0x32fe6e2a,0xf9a2bd8f,0xb220dc1,0xc07ede64,0x46eaacca,0x8db67f6f,0x90b34fd7,0x5bef9c72,0xdd7beedc,0x16273d79,
    0xe7718fac,0x2c2d5c09,0xaab92ea7,0x61e5fd02,0x7ce0cdba,0xb7bc1e1f,0x31286cb1,0xfa74bf14,0x1eb014d8,0xd5ecc77d,0x5378b5d3,0x98246676,
    0x852156ce,0x4e7d856b,0xc8e9f7c5,0x3b52460,0xf2e396b5,0x39bf4510,0xbf2b37be,0x7477e41b,0x6972d4a3,0xa22e0706,0x24ba75a8,0xefe6a60d,
    0x1d661643,0xd63ac5e6,0x50aeb748,0x9bf264ed,0x86f75455,0x4dab87f0,0xcb3ff55e,0x6326fb,0xf135942e,0x3a69478b,0xbcfd3525,0x77a1e680,
    0x6aa4d638,0xa1f8059d,0x276c7733,0xec30a496,0x191c11ee,0xd240c24b,0x54d4b0e5,0x9f886340,0x828d53f8,0x49d1805d,0xcf45f2f3,0x4192156,
    0xf54f9383,0x3e134026,0xb8873288,0x73dbe12d,0x6eded195,0xa5820230,0x2316709e,0xe84aa33b,0x1aca1375,0xd196c0d0,0x5702b27e,0x9c5e61db,
    0x815b5163,0x4a0782c6,0xcc93f068,0x7cf23cd,0xf6999118,0x3dc542bd,0xbb513013,0x700de3b6,0x6d08d30e,0xa65400ab,0x20c07205,0xeb9ca1a0,
    0x11e81eb4,0xdab4cd11,0x5c20bfbf,0x977c6c1a,0x8a795ca2,0x41258f07,0xc7b1fda9,0xced2e0c,0xfdbb9cd9,0x36e74f7c,0xb0733dd2,0x7b2fee77,
    0x662adecf,0xad760d6a,0x2be27fc4,0xe0beac61,0x123e1c2f,0xd962cf8a,0x5ff6bd24,0x94aa6e81,0x89af5e39,0x42f38d9c,0xc467ff32,0xf3b2c97,
    0xfe6d9e42,0x35314de7,0xb3a53f49,0x78f9ecec,0x65fcdc54,0xaea00ff1,0x28347d5f,0xe368aefa,0x16441b82,0xdd18c827,0x5b8cba89,0x90d0692c,
    0x8dd55994,0x46898a31,0xc01df89f,0xb412b3a,0xfa1799ef,0x314b4a4a,0xb7df38e4,0x7c83eb41,0x6186dbf9,0xaada085c,0x2c4e7af2,0xe712a957,
    0x15921919,0xdececabc,0x585ab812,0x93066bb7,0x8e035b0f,0x455f88aa,0xc3cbfa04,0x89729a1,0xf9c19b74,0x329d48d1,0xb4093a7f,0x7f55e9da,
    0x6250d962,0xa90c0ac7,0x2f987869,0xe4c4abcc,
  },
  {
    0x0,0xa6770bb4,0x979f1129,0x31e81a9d,0xf44f2413,0x52382fa7,0x63d0353a,0xc5a73e8e,0x33ef4e67,0x959845d3,0xa4705f4e,0x20754fa,
    0xc7a06a74,0x61d761c0,0x503f7b5d,0xf64870e9,0x67de9cce,0xc1a9977a,0xf0418de7,0x56368653,0x9391b8dd,0x35e6b369,0x40ea9f4,0xa279a240,
    0x5431d2a9,0xf246d91d,0xc3aec380,0x65d9c834,0xa07ef6ba,0x609fd0e,0x37e1e793,0x9196ec27,0xcfbd399c,0x69ca3228,0x582228b5,0xfe552301,
    0x3bf21d8f,0x9d85163b,0xac6d0ca6,0xa1a0712,0xfc5277fb,0x5a257c4f,0x6bcd66d2,0xcdba6d66,0x81d53e8,0xae6a585c,0x9f8242c1,0x39f54975,
    0xa863a552,0xe14aee6,0x3ffcb47b,0x998bbfcf,0x5c2c8141,0xfa5b8af5,0xcbb39068,0x6dc49bdc,0x9b8ceb35,0x3dfbe081,0xc13fa1c,0xaa64f1a8,
    0x6fc3cf26,0xc9b4c492,0xf85cde0f,0x5e2bd5bb,0x440b7579,0xe27c7ecd,0xd3946450,0x75e36fe4,0xb044516a,0x16335ade,0x27db4043,0x81ac4bf7,
    0x77e43b1e,0xd19330aa,0xe07b2a37,0x460c2183,0x83ab1f0d,0x25dc14b9,0x14340e24,0xb2430590,0x23d5e9b7,0x85a2e203,0xb44af89e,0x123df32a,
    0xd79acda4,0x71edc610,0x4005dc8d,0xe672d739,0x103aa7d0,0xb64dac64,0x87a5b6f9,0x21d2bd4d,0xe47583c3,0x42028877,0x73ea92ea,0xd59d995e,
    0x8bb64ce5,0x2dc14751,0x1c295dcc,0xba5e5678,0x7ff968f6,0xd98e6342,0xe86679df,0x4e11726b,0xb8590282,0x1e2e0936,0x2fc613ab,0x89b1181f,
    0x4c162691,0xea612d25,0xdb8937b8,0x7dfe3c0c,0xec68d02b,0x4a1fdb9f,0x7bf7c102,0xdd80cab6,0x1827f438,0xbe50ff8c,0x8fb8e511,0x29cfeea5,
    0xdf879e4c,0x79f095f8,0x48188f65,0xee6f84d1,0x2bc8ba5f,0x8dbfb1eb,0xbc57ab76,0x1a20a0c2,0x8816eaf2,0x2e61e146,0x1f89fbdb,0xb9fef06f,
    0x7c59cee1,0xda2ec555,0xebc6dfc8,0x4db1d47c,0xbbf9a495,0x1d8eaf21,0x2c66b5bc,0x8a11be08,0x4fb68086,0xe9c18b32,0xd82991af,0x7e5e9a1b,
    0xefc8763c,0x49bf7d88,0x78576715,0xde206ca1,0x1b87522f,0xbdf0599b,0x8c184306,0x2a6f48b2,0xdc27385b,0x7a5033ef,0x4bb82972,0xedcf22c6,
    0x28681c48,0x8e1f17fc,0xbff70d61,0x198006d5,0x47abd36e,0xe1dcd8da,0xd034c247,0x7643c9f3,0xb3e4f77d,0x1593fcc9,0x247be654,0x820cede0,
    0x74449d09,0xd23396bd,0xe3db8c20,0x45ac8794,0x800bb91a,0x267cb2ae,0x1794a833,0xb1e3a387,0x20754fa0,0x86024414,0xb7ea5e89,0x119d553d,
    0xd43a6bb3,0x724d6007,0x43a57a9a,0xe5d2712e,0x139a01c7,0xb5ed0a73,0x840510ee,0x22721b5a,0xe7d525d4,0x41a22e60,0x704a34fd,0xd63d3f49,
    0xcc1d9f8b,0x6a6a943f,0x5b828ea2,0xfdf58516,0x3852bb98,0x9e25b02c,0xafcdaab1,0x9baa105,0xfff2d1ec,0x5985da58,0x686dc0c5,0xce1acb71,
    0xbbdf5ff,0xadcafe4b,0x9c22e4d6,0x3a55ef62,0xabc30345,0xdb408f1,0x3c5c126c,0x9a2b19d8,0x5f8c2756,0xf9fb2ce2,0xc813367f,0x6e643dcb,
    0x982c4d22,0x3e5b4696,0xfb35c0b,0xa9c457bf,0x6c636931,0xca146285,0xfbfc7818,0x5d8b73ac,0x3a0a617,0xa5d7ada3,0x943fb73e,0x3248bc8a,
    0xf7ef8204,0x519889b0,0x6070932d,0xc6079899,0x304fe870,0x9638e3c4,0xa7d0f959,0x1a7f2ed,0xc400cc63,0x6277c7d7,0x539fdd4a,0xf5e8d6fe,
    0x647e3ad9,0xc209316d,0xf3e12bf0,0x55962044,0x90311eca,0x3646157e,0x7ae0fe3,0xa1d90457,0x579174be,0xf1e67f0a,0xc00e6597,0x66796e23,
    0xa3de50ad,0x5a95b19,0x34414184,0x92364a30,
  },
  {
    0x0,0xccaa009e,0x4225077d,0x8e8f07e3,0x844a0efa,0x48e00e64,0xc66f0987,0xac50919,0xd3e51bb5,0x1f4f1b2b,0x91c01cc8,0x5d6a1c56,
    0x57af154f,0x9b0515d1,0x158a1232,0xd92012ac,0x7cbb312b,0xb01131b5,0x3e9e3656,0xf23436c8,0xf8f13fd1,0x345b3f4f,0xbad438ac,0x767e3832,
    0xaf5e2a9e,0x63f42a00,0xed7b2de3,0x21d12d7d,0x2b142464,0xe7be24fa,0x69312319,0xa59b2387,0xf9766256,0x35dc62c8,0xbb53652b,0x77f965b5,
    0x7d3c6cac,0xb1966c32,0x3f196bd1,0xf3b36b4f,0x2a9379e3,0xe639797d,0x68b67e9e,0xa41c7e00,0xaed97719,0x62737787,0xecfc7064,0x205670fa,
    0x85cd537d,0x496753e3,0xc7e85400,0xb42549e,0x1875d87,0xcd2d5d19,0x43a25afa,0x8f085a64,0x562848c8,0x9a824856,0x140d4fb5,0xd8a74f2b,
    0xd2624632,0x1ec846ac,0x9047414f,0x5ced41d1,0x299dc2ed,0xe537c273,0x6bb8c590,0xa712c50e,0xadd7cc17,0x617dcc89,0xeff2cb6a,0x2358cbf4,
    0xfa78d958,0x36d2d9c6,0xb85dde25,0x74f7debb,0x7e32d7a2,0xb298d73c,0x3c17d0df,0xf0bdd041,0x5526f3c6,0x998cf358,0x1703f4bb,0xdba9f425,
    0xd16cfd3c,0x1dc6fda2,0x9349fa41,0x5fe3fadf,0x86c3e873,0x4a69e8ed,0xc4e6ef0e,0x84cef90,0x289e689,0xce23e617,0x40ace1f4,0x8c06e16a,
    0xd0eba0bb,0x1c41a025,0x92cea7c6,0x5e64a758,0x54a1ae41,0x980baedf,0x1684a93c,0xda2ea9a2,0x30ebb0e,0xcfa4bb90,0x412bbc73,0x8d81bced,
    0x8744b5f4,0x4beeb56a,0xc561b289,0x9cbb217,0xac509190,0x60fa910e,0xee7596ed,0x22df9673,0x281a9f6a,0xe4b09ff4,0x6a3f9817,0xa6959889,
    0x7fb58a25,0xb31f8abb,0x3d908d58,0xf13a8dc6,0xfbff84df,0x37558441,0xb9da83a2,0x7570833c,0x533b85da,0x9f918544,0x111e82a7,0xddb48239,
    0xd7718b20,0x1bdb8bbe,0x95548c5d,0x59fe8cc3,0x80de9e6f,0x4c749ef1,0xc2fb9912,0xe51998c,0x4949095,0xc83e900b,0x46b197e8,0x8a1b9776,
    0x2f80b4f1,0xe32ab46f,0x6da5b38c,0xa10fb312,0xabcaba0b,0x6760ba95,0xe9efbd76,0x2545bde8,0xfc65af44,0x30cfafda,0xbe40a839,0x72eaa8a7,
    0x782fa1be,0xb485a120,0x3a0aa6c3,0xf6a0a65d,0xaa4de78c,0x66e7e712,0xe868e0f1,0x24c2e06f,0x2e07e976,0xe2ade9e8,0x6c22ee0b,0xa088ee95,
    0x79a8fc39,0xb502fca7,0x3b8dfb44,0xf727fbda,0xfde2f2c3,0x3148f25d,0xbfc7f5be,0x736df520,0xd6f6d6a7,0x1a5cd639,0x94d3d1da,0x5879d144,
    0x52bcd85d,0x9e16d8c3,0x1099df20,0xdc33dfbe,0x513cd12,0xc9b9cd8c,0x4736ca6f,0x8b9ccaf1,0x8159c3e8,0x4df3c376,0xc37cc495,0xfd6c40b,
    0x7aa64737,0xb60c47a9,0x3883404a,0xf42940d4,0xfeec49cd,0x32464953,0xbcc94eb0,0x70634e2e,0xa9435c82,0x65e95c1c,0xeb665bff,0x27cc5b61,
    0x2d095278,0xe1a352e6,0x6f2c5505,0xa386559b,0x61d761c,0xcab77682,0x44387161,0x889271ff,0x825778e6,0x4efd7878,0xc0727f9b,0xcd87f05,
    0xd5f86da9,0x19526d37,0x97dd6ad4,0x5b776a4a,0x51b26353,0x9d1863cd,0x1397642e,0xdf3d64b0,0x83d02561,0x4f7a25ff,0xc1f5221c,0xd5f2282,
    0x79a2b9b,0xcb302b05,0x45bf2ce6,0x89152c78,0x50353ed4,0x9c9f3e4a,0x121039a9,0xdeba3937,0xd47f302e,0x18d530b0,0x965a3753,0x5af037cd,
    0xff6b144a,0x33c114d4,0xbd4e1337,0x71e413a9,0x7b211ab0,0xb78b1a2e,0x39041dcd,0xf5ae1d53,0x2c8e0fff,0xe0240f61,0x6eab0882,0xa201081c,
    0xa8c40105,0x646e019b,0xeae10678,0x264b06e6,
  },
};
static const uint64_t pk_fe_d[5] = {0x34dca135978a3ull,0x1a8283b156ebdull,0x5e7a26001c029ull,0x739c663a03cbbull,0x52036cee2b6ffull}, pk_fe_d2[5] = {0x69b9426b2f159ull,0x35050762add7aull,0x3cf44c0038052ull,0x6738cc7407977ull,0x2406d9dc56dffull}, pk_fe_i[5] = {0x61b274a0ea0b0ull,0xd5a5fc8f189dull,0x7ef5e9cbd0c60ull,0x78595a6804c9eull,0x2b8324804fc1dull};
/* 1 to 8 times 16^(16 j) B (y + x, y - x, 2dxy) */
static const uint64_t pk_ge_base[4][8][3][5] = {
  {
    {{0x493c6f58c3b85ull,0xdf7181c325f7ull,0xf50b0b3e4cb7ull,0x5329385a44c32ull,0x7cf9d3a33d4bull},{0x3905d740913eull,0xba2817d673a2ull,0x23e2827f4e67cull,0x133d2e0c21a34ull,0x44fd2f9298f81ull},{0x11205877aaa68ull,0x479955893d579ull,0x50d66309b67a0ull,0x2d42d0dbee5eeull,0x6f117b689f0c6ull}},
    {{0x4e7fc933c71d7ull,0x2cf41feb6b244ull,0x7581c0a7d1a76ull,0x7172d534d32f0ull,0x590c063fa87d2ull},{0x1a56042b4d5a8ull,0x189cc159ed153ull,0x5b8deaa3cae04ull,0x2aaf04f11b5d8ull,0x6bb595a669c92ull},{0x2a8b3a59b7a5full,0x3abb359ef087full,0x4f5a8c4db05afull,0x5b9a807d04205ull,0x701af5b13ea50ull}},
    {{0x5b0a84cee9730ull,0x61d10c97155e4ull,0x4059cc8096a10ull,0x47a608da8014full,0x7a164e1b9a80full},{0x11fe8a4fcd265ull,0x7bcb8374faaccull,0x52f5af4ef4d4full,0x5314098f98d10ull,0x2ab91587555bdull},{0x6933f0dd0d889ull,0x44386bb4c4295ull,0x3cb6d3162508cull,0x26368b872a2c6ull,0x5a2826af12b9bull}},
    {{0x351b98efc099full,0x68fbfa4a7050eull,0x42a49959d971bull,0x393e51a469efdull,0x680e910321e58ull},{0x6050a056818bfull,0x62acc1f5532bfull,0x28141ccc9fa25ull,0x24d61f471e683ull,0x27933f4c7445aull},{0x3fbe9c476ff09ull,0xaf6b982e4b42ull,0xad1251ba78e5ull,0x715aeedee7c88ull,0x7f9d0cbf63553ull}},
    {{0x2bc4408a5bb33ull,0x78ebdda05442ull,0x2ffb112354123ull,0x375ee8df5862dull,0x2945ccf146e20ull},{0x182c3a447d6baull,0x22964e536eff2ull,0x192821f540053ull,0x2f9f19e788e5cull,0x154a7e73eb1b5ull},{0x3dbf1812a8285ull,0xfa17ba3f9797ull,0x6f69cb49c3820ull,0x34d5a0db3858dull,0x43aabe696b3bbull}},
    {{0x4eeeb77157131ull,0x1201915f10741ull,0x1669cda6c9c56ull,0x45ec032db346dull,0x51e57bb6a2cc3ull},{0x6b67b7d8ca4ull,0x84fa44e72933ull,0x1154ee55d6f8aull,0x4425d842e7390ull,0x38b64c41ae417ull},{0x4326702ea4b71ull,0x6834376030b5ull,0xef0512f9c380ull,0xf1a9f2512584ull,0x10b8e91a9f0d6ull}},
    {{0x25cd0944ea3bfull,0x75673b81a4d63ull,0x150b925d1c0d4ull,0x13f38d9294114ull,0x461bea69283c9ull},{0x72c9aaa3221b1ull,0x267774474f74dull,0x64b0e9b28085ull,0x3f04ef53b27c9ull,0x1d6edd5d2e531ull},{0x36dc801b8b3a2ull,0xe0a7d4935e30ull,0x1deb7cecc0d7dull,0x53a94e20dd2cull,0x7a9fbb1c6a0f9ull}},
    {{0x7596604dd3e8full,0x6fc510e058b36ull,0x3670c8db2cc0dull,0x297d899ce332full,0x915e76061bceull},{0x75dedf39234d9ull,0x1c36ab1f3c54ull,0xf08fee58f5daull,0xe19613a0d637ull,0x3a9024a1320e0ull},{0x1f5d9c9a2911aull,0x7117994fafcf8ull,0x2d8a8cae28dc5ull,0x74ab1b2090c87ull,0x26907c5c2ecc4ull}},
  },
  {
    {{0x265e777d1f515ull,0xf1f54c1e39a5ull,0x2f01b95522646ull,0x4fdd8db9dde6dull,0x654878cba97ccull},{0x38ec78df6b0feull,0x13caebea36a22ull,0x5ebc6e54e5f6aull,0x32804903d0eb8ull,0x2102fdba2b20dull},{0x6e405055ce6a1ull,0x5024a35a532d3ull,0x1f69054daf29dull,0x15d1d0d7a8bd5ull,0xad725db29ecbull}},
    {{0x7bc0c9b056f85ull,0x51cfebffaffd8ull,0x44abbe94df549ull,0x7ecbbd7e33121ull,0x4f675f5302399ull},{0x267b1834e2457ull,0x6ae19c378bb88ull,0x7457b5ed9d512ull,0x3280d783d05fbull,0x4aefcffb71a03ull},{0x536360415171eull,0x2313309077865ull,0x251444334afbcull,0x2b0c3853756e8ull,0xbccbb72a2a86ull}},
    {{0x55e4c50fe1296ull,0x5fdd13efc30dull,0x1c0c6c380e5eeull,0x3e11de3fb62a8ull,0x6678fd69108f3ull},{0x6962feab1a9c8ull,0x6aca28fb9a30bull,0x56db7ca1b9f98ull,0x39f58497018ddull,0x4024f0ab59d6bull},{0x6fa31636863c2ull,0x10ae5a67e42b0ull,0x27abbf01fda31ull,0x380a7b9e64fbcull,0x2d42e2108ead4ull}},
    {{0x17b0d0f537593ull,0x16263c0c9842eull,0x4ab827e4539a4ull,0x6370ddb43d73aull,0x420bf3a79b423ull},{0x5131594dfd29bull,0x3a627e98d52feull,0x1154041855661ull,0x19175d09f8384ull,0x676b2608b8d2dull},{0xba651c5b2b47ull,0x5862363701027ull,0xc4d6c219c6dbull,0xf03dff8658deull,0x745d2ffa9c0cfull}},
    {{0x6df5721d34e6aull,0x4f32f767a0c06ull,0x1d5abeac76e20ull,0x41ce9e104e1e4ull,0x6e15be54c1dcull},{0x25a1e2bc9c8bdull,0x104c8f3b037eaull,0x405576fa96c98ull,0x2e86a88e3876full,0x1ae23ceb960cfull},{0x25d871932994aull,0x6b9d63b560b6eull,0x2df2814c8d472ull,0xfbbee20aa4edull,0x58ded861278ecull}},
    {{0x35ba8b6c2c9a8ull,0x1dea58b3185bfull,0x4b455cd23bbbeull,0x5ec19c04883f8ull,0x8ba696b531d5ull},{0x73793f266c55cull,0xb988a9c93b02ull,0x9b0ea32325dbull,0x37cae71c17c5eull,0x2ff39de85485full},{0x53eeec3efc57aull,0x2fa9fe9022efdull,0x699c72c138154ull,0x72a751ebd1ff8ull,0x120633b4947cfull}},
    {{0x531474912100aull,0x5afcdf7c0d057ull,0x7a9e71b788dedull,0x5ef708f3b0c88ull,0x7433be3cb393ull},{0x4987891610042ull,0x79d9d7f5d0172ull,0x3c293013b9ec4ull,0xc2b85f39cacaull,0x35d30a99b4d59ull},{0x144c05ce997f4ull,0x4960b8a347fefull,0x1da11f15d74f7ull,0x54fac19c0feadull,0x2d873ede7af6dull}},
    {{0x202e14e5df981ull,0x2ea02bc3eb54cull,0x38875b2883564ull,0x1298c513ae9ddull,0x543618a01600ull},{0x2316443373409ull,0x5de95503b22afull,0x699201beae2dfull,0x3db5849ff737aull,0x2e773654707faull},{0x2bdf4974c23c1ull,0x4b3b9c8d261bdull,0x26ae8b2a9bc28ull,0x3068210165c51ull,0x4b1443362d079ull}},
  },
  {
    {{0x304bfacad8ea2ull,0x502917d108b07ull,0x43176ca6dd0full,0x5d5158f2c1d84ull,0x2b5449e58eb3bull},{0x27562eb3dbe47ull,0x291d7b4170be7ull,0x5d1ca67dfa8e1ull,0x2a88061f298a2ull,0x1304e9e71627dull},{0x14d26adc9cfeull,0x7f1691ba16f13ull,0x5e71828f06eacull,0x349ed07f0fffcull,0x4468de2d7c2ddull}},
    {{0x2d8c6f86307ceull,0x6286ba1850973ull,0x5e9dcb08444d4ull,0x1a96a543362b2ull,0x5da6427e63247ull},{0x3355e9419469eull,0x1847bb8ea8a37ull,0x1fe6588cf9b71ull,0x6b1c9d2db6b22ull,0x6cce7c6ffb44bull},{0x4c688deac22caull,0x6f775c3ff0352ull,0x565603ee419bbull,0x6544456c61c46ull,0x58f29abfe79f2ull}},
    {{0x264bf710ecdf6ull,0x708c58527896bull,0x42ceae6c53394ull,0x4381b21e82b6aull,0x6af93724185b4ull},{0x6cfab8de73e68ull,0x3e6efced4bd21ull,0x56609500dbeull,0x71b7824ad85dfull,0x577629c4a7f41ull},{0x24509c6a888ull,0x2696ab12e6644ull,0xcca27f4b80d8ull,0xc7c1f11b119eull,0x701f25bb0caecull}},
    {{0xf6d97cbec113ull,0x4ce97fb7c93a3ull,0x139835a11281bull,0x728907ada9156ull,0x720a5bc050955ull},{0xb0f8e4616cedull,0x1d3c4b50fb875ull,0x2f29673dc0198ull,0x5f4b0f1830ffaull,0x2e0c92bfbdc40ull},{0x709439b805a35ull,0x6ec48557f8187ull,0x8a4d1ba13a2cull,0x76348a0bf9aeull,0xe9b9cbb144efull}},
    {{0x69bd55db1beeeull,0x6e14e47f731bdull,0x1a35e47270eacull,0x66f225478df8eull,0x366d44191cfd3ull},{0x2d48ffb5720adull,0x57b7f21a1df77ull,0x5550effba0645ull,0x5ec6a4098a931ull,0x221104eb3f337ull},{0x41743f2bc8c14ull,0x796b0ad8773c7ull,0x29fee5cbb689bull,0x122665c178734ull,0x4167a4e6bc593ull}},
    {{0x62665f8ce8feeull,0x29d101ac59857ull,0x4d93bbba59ffcull,0x17b7897373f17ull,0x34b33370cb7edull},{0x39d2876f62700ull,0x1cecd1d6c87ull,0x7f01a11747675ull,0x2350da5a18190ull,0x7938bb7e22552ull},{0x591ee8681d6ccull,0x39db0b4ea79b8ull,0x202220f380842ull,0x2f276ba42e0acull,0x1176fc6e2dfe6ull}},
    {{0xe28949770eb8ull,0x5559e88147b72ull,0x35e1e6e63ef30ull,0x35b109aa7ff6full,0x1f6a3e54f2690ull},{0x76cd05b9c619bull,0x69654b0901695ull,0x7a53710b77f27ull,0x79a1ea7d28175ull,0x8fc3a4c677d5ull},{0x4c199d30734eaull,0x6c622cb9acc14ull,0x5660a55030216ull,0x68f1199f11fbull,0x4f2fad0116b90ull}},
    {{0x4d91db73bb638ull,0x55f82538112c5ull,0x6d85a279815deull,0x740b7b0cd9cf9ull,0x3451995f2944eull},{0x6b24194ae4e54ull,0x2230afded8897ull,0x23412617d5071ull,0x3d5d30f35969bull,0x445484a4972efull},{0x2fcd09fea7d7cull,0x296126b9ed22aull,0x4a171012a05b2ull,0x1db92c74d5523ull,0x10b89ca604289ull}},
  },
  {
    {{0x5cc9dc80c1ac0ull,0x683671486d4cdull,0x76f5f1a5e8173ull,0x6d5d3f5f9df4aull,0x7da0b8f68d7e7ull},{0x2014385675a6ull,0x6155fb53d1defull,0x37ea32e89927cull,0x59a668f5a82eull,0x46115aba1d4dcull},{0x71953c3b5da76ull,0x6642233d37a81ull,0x2c9658076b1bdull,0x5a581e63010ffull,0x5a5f887e83674ull}},
    {{0x628d3a0a643b9ull,0x1cd8640c93d2ull,0xb7b0cad70f2cull,0x3864da98144beull,0x43e37ae2d5d1cull},{0x301cf70a13d11ull,0x2a6a1ba1891ecull,0x2f291fb3f3ae0ull,0x21a7b814bea52ull,0x3669b656e44d1ull},{0x63f06eda6e133ull,0x233342758070full,0x98e0459cc075ull,0x4df5ead6c7c1bull,0x6a21e6cd4fd5eull}},
    {{0x129126699b2e3ull,0xee11a2603de8ull,0x60ac2f5c74c21ull,0x59b192a196808ull,0x45371b07001e8ull},{0x6170a3046e65full,0x5401a46a49e38ull,0x20add5561c4a8ull,0x7abb4edde9e46ull,0x586bf9f1a195full},{0x3088d5ef8790bull,0x38c2126fcb4dbull,0x685bae149e3c3ull,0xbcd601a4e930ull,0xeafb03790e52ull}},
    {{0x805e0f75ae1dull,0x464cc59860a28ull,0x248e5b7b00befull,0x5d99675ef8f75ull,0x44ae3344c5435ull},{0x555c13748042full,0x4d041754232c0ull,0x521b430866907ull,0x3308e40fb9c39ull,0x309acc675a02cull},{0x289b9bba543eeull,0x3ab592e28539eull,0x64d82abcdd83aull,0x3c78ec172e327ull,0x62d5221b7f946ull}},
    {{0x5d4263af77a3cull,0x23fdd2289aeb0ull,0x7dc64f77eb9ecull,0x1bd28338402cull,0x14f29a5383922ull},{0x4299c18d0936dull,0x5914183418a49ull,0x52a18c721aed5ull,0x2b151ba82976dull,0x5c0efde4bc754ull},{0x17edc25b2d7f5ull,0x37336a6081beeull,0x7b5318887e5c3ull,0x49f6d491a5be1ull,0x5e72365c7bee0ull}},
    {{0x339062f08b33eull,0x4bbf3e657cfb2ull,0x67af7f56e5967ull,0x4dbd67f9ed68full,0x70b20555cb734ull},{0x3fc074571217full,0x3a0d29b2b6aebull,0x6478ccdde59dull,0x55e4d051bddfaull,0x77f1104c47b4eull},{0x113c555112c4cull,0x7535103f9b7caull,0x140ed1d9a2108ull,0x2522333bc2afull,0xe34398f4a064ull}},
    {{0x30b093e4b1928ull,0x1ce7e7ec80312ull,0x4e575bdf78f84ull,0x61f7a190bed39ull,0x6f8aded6ca379ull},{0x522d93ecebde8ull,0x24f045e0f6cfull,0x16db63426cfa1ull,0x1b93a1fd30fd8ull,0x5e5405368a362ull},{0x123dfdb7b29aull,0x4344356523c68ull,0x79a527921ee5full,0x74bfccb3e817eull,0x780de72ec8d3dull}},
    {{0x7eaf300f42772ull,0x5455188354ce3ull,0x4dcca4a3dcbacull,0x3d314d0bfebcbull,0x1defc6ad32b58ull},{0x28545089ae7bcull,0x1e38fe9a0c15cull,0x12046e0e2377bull,0x6721c560aa885ull,0xeb28bf671928ull},{0x3be1aef5195a7ull,0x6f22f62bdb5ebull,0x39768b8523049ull,0x43394c8fbfdbdull,0x467d201bf8dd2ull}},
  },
};
/* 1, 3, 5... 15 times B */
static const uint64_t pk_ge_odd[8][3][5] = {
    {{0x493c6f58c3b85ull,0xdf7181c325f7ull,0xf50b0b3e4cb7ull,0x5329385a44c32ull,0x7cf9d3a33d4bull},{0x3905d740913eull,0xba2817d673a2ull,0x23e2827f4e67cull,0x133d2e0c21a34ull,0x44fd2f9298f81ull},{0x11205877aaa68ull,0x479955893d579ull,0x50d66309b67a0ull,0x2d42d0dbee5eeull,0x6f117b689f0c6ull}},
    {{0x5b0a84cee9730ull,0x61d10c97155e4ull,0x4059cc8096a10ull,0x47a608da8014full,0x7a164e1b9a80full},{0x11fe8a4fcd265ull,0x7bcb8374faaccull,0x52f5af4ef4d4full,0x5314098f98d10ull,0x2ab91587555bdull},{0x6933f0dd0d889ull,0x44386bb4c4295ull,0x3cb6d3162508cull,0x26368b872a2c6ull,0x5a2826af12b9bull}},
    {{0x2bc4408a5bb33ull,0x78ebdda05442ull,0x2ffb112354123ull,0x375ee8df5862dull,0x2945ccf146e20ull},{0x182c3a447d6baull,0x22964e536eff2ull,0x192821f540053ull,0x2f9f19e788e5cull,0x154a7e73eb1b5ull},{0x3dbf1812a8285ull,0xfa17ba3f9797ull,0x6f69cb49c3820ull,0x34d5a0db3858dull,0x43aabe696b3bbull}},
    {{0x25cd0944ea3bfull,0x75673b81a4d63ull,0x150b925d1c0d4ull,0x13f38d9294114ull,0x461bea69283c9ull},{0x72c9aaa3221b1ull,0x267774474f74dull,0x64b0e9b28085ull,0x3f04ef53b27c9ull,0x1d6edd5d2e531ull},{0x36dc801b8b3a2ull,0xe0a7d4935e30ull,0x1deb7cecc0d7dull,0x53a94e20dd2cull,0x7a9fbb1c6a0f9ull}},
    {{0x6678aa6a8632full,0x5ea3788d8b365ull,0x21bd6d6994279ull,0x7ace75919e4e3ull,0x34b9ed338add7ull},{0x6217e039d8064ull,0x6dea408337e6dull,0x57ac112628206ull,0x647cb65e30473ull,0x49c05a51fadc9ull},{0x4e8bf9045af1bull,0x514e33a45e0d6ull,0x7533c5b8bfe0full,0x583557b7e14c9ull,0x73c172021b008ull}},
    {{0x700848a802adeull,0x1e04605c4e5f7ull,0x5c0d01b9767fbull,0x7d7889f42388bull,0x4275aae2546d8ull},{0x75b0249864348ull,0x52ee11070262bull,0x237ae54fb5acdull,0x3bfd1d03aaab5ull,0x18ab598029d5cull},{0x32cc5fd6089e9ull,0x426505c949b05ull,0x46a18880c7ad2ull,0x4a4221888ccdaull,0x3dc65522b53dfull}},
    {{0xc222a2007f6dull,0x356b79bdb77eeull,0x41ee81efe12ceull,0x120a9bd07097dull,0x234fd7eec346full},{0x7013b327fbf93ull,0x1336eeded6a0dull,0x2b565a2bbf3afull,0x253ce89591955ull,0x267882d17602ull},{0xa119732ea378ull,0x63bf1ba8e2a6cull,0x69f94cc90df9aull,0x431d1779bfc48ull,0x497ba6fdaa097ull}},
    {{0x6cc0313cfeaa0ull,0x1a313848da499ull,0x7cb534219230aull,0x39596dedefd60ull,0x61e22917f12deull},{0x3cd86468ccf0bull,0x48553221ac081ull,0x6c9464b4e0a6eull,0x75fba84180403ull,0x43b5cd4218d05ull},{0x2762f9bd0b516ull,0x1c6e7fbddcbb3ull,0x75909c3ace2bdull,0x42101972d3ec9ull,0x511d61210ae4dull}},
};
static const int16_t pk_kem_zetas[128] = {
    -1044,-758,-359,-1517,1493,1422,287,202,-171,622,1577,182,962,-1202,-1474,1468,
    573,-1325,264,383,-829,1458,-1602,-130,-681,1017,732,608,-1542,411,-205,-1571,
    1223,652,-552,1015,-1293,1491,-282,-1544,516,-8,-320,-666,-1618,-1162,126,1469,
    -853,-90,-271,830,107,-1421,-247,-951,-398,961,-1508,-725,448,-1065,677,-1275,
    -1103,430,555,843,-1251,871,1550,105,422,587,177,-235,-291,-460,1574,1653,
    -246,778,1159,-147,-777,1483,-602,1119,-1590,644,-872,349,418,329,-156,-75,
    817,1097,603,610,1322,-1285,-1465,384,-1215,-136,1218,-1335,-874,220,-1187,-1659,
    -1185,-1530,-1278,794,-1510,-854,-870,478,-108,-308,996,991,958,-1460,1522,1628,
};
static const int32_t pk_dsa_zetas[256] = {
    -4186625,25847,-2608894,-518909,237124,-777960,-876248,466468,1826347,2353451,-359251,-2091905,
    3119733,-2884855,3111497,2680103,2725464,1024112,-1079900,3585928,-549488,-1119584,2619752,-2108549,
    -2118186,-3859737,-1399561,-3277672,1757237,-19422,4010497,280005,2706023,95776,3077325,3530437,
    -1661693,-3592148,-2537516,3915439,-3861115,-3043716,3574422,-2867647,3539968,-300467,2348700,-539299,
    -1699267,-1643818,3505694,-3821735,3507263,-2140649,-1600420,3699596,811944,531354,954230,3881043,
    3900724,-2556880,2071892,-2797779,-3930395,-1528703,-3677745,-3041255,-1452451,3475950,2176455,-1585221,
    -1257611,1939314,-4083598,-1000202,-3190144,-3157330,-3632928,126922,3412210,-983419,2147896,2715295,
    -2967645,-3693493,-411027,-2477047,-671102,-1228525,-22981,-1308169,-381987,1349076,1852771,-1430430,
    -3343383,264944,508951,3097992,44288,-1100098,904516,3958618,-3724342,-8578,1653064,-3249728,
    2389356,-210977,759969,-1316856,189548,-3553272,3159746,-1851402,-2409325,-177440,1315589,1341330,
    1285669,-1584928,-812732,-1439742,-3019102,-3881060,-3628969,3839961,2091667,3407706,2316500,3817976,
    -3342478,2244091,-2446433,-3562462,266997,2434439,-1235728,3513181,-3520352,-3759364,-1197226,-3193378,
    900702,1859098,909542,819034,495491,-1613174,-43260,-522500,-655327,-3122442,2031748,3207046,
    -3556995,-525098,-768622,-3595838,342297,286988,-2437823,4108315,3437287,-3342277,1735879,203044,
    2842341,2691481,-2590150,1265009,4055324,1247620,2486353,1595974,-3767016,1250494,2635921,-3548272,
    -2994039,1869119,1903435,-1050970,-1333058,1237275,-3318210,-1430225,-451100,1312455,3306115,-1962642,
    -1279661,1917081,-2546312,-1374803,1500165,777191,2235880,3406031,-542412,-2831860,-1671176,-1846953,
    -2584293,-3724270,594136,-3776993,-2013608,2432395,2454455,-164721,1957272,3369112,185531,-1207385,
    -3183426,162844,1616392,3014001,810149,1652634,-3694233,-1799107,-3038916,3523897,3866901,269760,
    2213111,-975884,1717735,472078,-426683,1723600,-1803090,1910376,-1667432,-1104333,-260646,-3833893,
    -2939036,-2235985,-420899,-2286327,183443,-976891,1612842,-3545687,-554416,3919660,-48306,-1362209,
    3937738,1400424,-846154,1976782,
};
/* <<< generated */

PK_INLINE uint32_t pk_rol32(uint32_t x, int n) { return x << n | x >> (32 - n); }
PK_INLINE uint32_t pk_ror32(uint32_t x, int n) { return x >> n | x << (32 - n); }
PK_INLINE uint64_t pk_rol64(uint64_t x, int n) { return x << n | x >> (64 - n); }
PK_INLINE uint64_t pk_ror64(uint64_t x, int n) { return x >> n | x << (64 - n); }
PK_INLINE uint32_t pk_le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
PK_INLINE uint32_t pk_be32(const uint8_t *p) { return (uint32_t)p[3] | (uint32_t)p[2] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[0] << 24; }
PK_INLINE uint32_t pk_swap32(uint32_t x) { return x << 24 | (x & 0xFF00) << 8 | (x >> 8 & 0xFF00) | x >> 24; }
PK_INLINE uint64_t pk_le64(const uint8_t *p) {
    return (uint64_t)p[0] | (uint64_t)p[1] << 8 | (uint64_t)p[2] << 16 | (uint64_t)p[3] << 24 |
           (uint64_t)p[4] << 32 | (uint64_t)p[5] << 40 | (uint64_t)p[6] << 48 | (uint64_t)p[7] << 56;
}
PK_INLINE uint64_t pk_be64(const uint8_t *p) {
    return (uint64_t)p[7] | (uint64_t)p[6] << 8 | (uint64_t)p[5] << 16 | (uint64_t)p[4] << 24 |
           (uint64_t)p[3] << 32 | (uint64_t)p[2] << 40 | (uint64_t)p[1] << 48 | (uint64_t)p[0] << 56;
}
PK_INLINE void pk_put_le32(uint8_t *p, uint32_t x) { p[0] = (uint8_t)x; p[1] = (uint8_t)(x >> 8); p[2] = (uint8_t)(x >> 16); p[3] = (uint8_t)(x >> 24); }
PK_INLINE void pk_put_be32(uint8_t *p, uint32_t x) { p[3] = (uint8_t)x; p[2] = (uint8_t)(x >> 8); p[1] = (uint8_t)(x >> 16); p[0] = (uint8_t)(x >> 24); }
PK_INLINE void pk_put_le64(uint8_t *p, uint64_t x) { pk_put_le32(p, (uint32_t)x); pk_put_le32(p + 4, (uint32_t)(x >> 32)); }
PK_INLINE void pk_put_be64(uint8_t *p, uint64_t x) { pk_put_be32(p, (uint32_t)(x >> 32)); pk_put_be32(p + 4, (uint32_t)x); }
/* (memcpy, but a NULL is fine if there's nothing to copy) */
static void pk_copy(void *to, const void *from, size_t n) { if (n) memcpy(to, from, n); }

/* ---- what does this CPU have? ---- */

enum { PK_HAS_AES = 1, PK_HAS_AVX2 = 2, PK_HAS_SHA = 4, PK_KNOWN = 256 };
#if defined(PK_X86) || defined(PK_ARM)
/* (asked once - or a few times, if more than one thread is at it: always the same answer) */
static int pk_has(void) {
    static volatile int known;
    int has = known;
    if (has) return has;
#ifdef PK_X86
    {
        unsigned a = 0, b = 0, c = 0, d = 0, b7 = 0;
        int os = 0;
#ifdef _MSC_VER
        int r[4];
        __cpuid(r, 0);
        a = (unsigned)r[0];
        __cpuid(r, 1);
        c = (unsigned)r[2];
        if (a >= 7) { __cpuidex(r, 7, 0); b7 = (unsigned)r[1]; }
        if (c >> 27 & 1) os = (_xgetbv(0) & 6) == 6;
        (void)b; (void)d;
#else
        if (__get_cpuid(1, &a, &b, &c, &d)) {
            unsigned c1 = c;
            if (__get_cpuid_count(7, 0, &a, &b, &c, &d)) b7 = b;
            c = c1;
            if (c >> 27 & 1) { unsigned lo, hi; __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0)); os = (lo & 6) == 6; }
        } else c = 0;
#endif
        /* (all of them, with SSSE3 & SSE4.1) */
        if (c >> 9 & 1 && c >> 19 & 1) {
            if (c >> 25 & 1 && c >> 1 & 1) has |= PK_HAS_AES;
            if (b7 >> 29 & 1) has |= PK_HAS_SHA;
        }
        if (os && c >> 28 & 1 && b7 >> 5 & 1) has |= PK_HAS_AVX2;
#ifdef PK_SHIM_HAS
        has |= PK_SHIM_HAS;
#endif
    }
#elif defined(PK_ARM_ALWAYS)
    has = PK_HAS_AES | PK_HAS_SHA;
#elif defined(__linux__)
    {
        unsigned long caps = getauxval(AT_HWCAP);
        if (caps >> 3 & 1 && caps >> 4 & 1) has |= PK_HAS_AES;
        if (caps >> 6 & 1) has |= PK_HAS_SHA;
    }
#endif
    known = has |= PK_KNOWN;
    return has;
}
#endif

PK_DEF const char *pk_cpu(void) {
#ifdef PK_X86
    static const char *const all[] = { "", "aes-ni pclmul", "avx2", "aes-ni pclmul avx2", "sha-ni", "aes-ni pclmul sha-ni", "avx2 sha-ni", "aes-ni pclmul avx2 sha-ni" };
    return all[pk_has() & 7];
#elif defined(PK_ARM)
    static const char *const all[] = { "neon", "neon aes pmull", "neon", "neon aes pmull", "neon sha2", "neon aes pmull sha2", "neon sha2", "neon aes pmull sha2" };
    return all[pk_has() & 7];
#else
    return "";
#endif
}

/* ---- & also: the small things ---- */

PK_DEF void pk_wipe(void *p, size_t len) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (len--) *v++ = 0;
}
PK_DEF int pk_equal(const void *a, const void *b, size_t len) {
    const volatile uint8_t *x = (const volatile uint8_t *)a, *y = (const volatile uint8_t *)b;
    uint32_t d = 0;
    while (len--) d |= (uint32_t)(*x++ ^ *y++);
    return (int)((d - 1) >> 31);
}

#if defined(_WIN32)
#  ifdef __cplusplus
extern "C"
#  endif
__declspec(dllimport) unsigned char __stdcall SystemFunction036(void *out, unsigned long len);    /* (RtlGenRandom) */
#  ifdef _MSC_VER
#    pragma comment(lib, "advapi32")
#  endif
PK_DEF int pk_random(void *out, size_t len) {
    uint8_t *p = (uint8_t *)out;
    while (len) {
        unsigned long n = len > 1000000 ? 1000000 : (unsigned long)len;
        if (!SystemFunction036(p, n)) return 0;
        p += n; len -= n;
    }
    return 1;
}
#else
#  include <stdio.h>
#  if defined(__linux__)
#    include <unistd.h>
#    include <sys/syscall.h>
#    include <errno.h>
#    ifndef __cplusplus
long syscall(long number, ...);
#    endif
#  elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
#    include <stdlib.h>
#    define PK_ARC4RANDOM 1
#    ifndef __cplusplus
void arc4random_buf(void *, size_t);
#    endif
#  endif
PK_DEF int pk_random(void *out, size_t len) {
    uint8_t *p = (uint8_t *)out;
#ifdef PK_ARC4RANDOM
    if (len) arc4random_buf(p, len);
    return 1;
#else
    FILE *f;
    size_t n;
#if defined(__linux__) && defined(SYS_getrandom)
    while (len) {
        long got = syscall(SYS_getrandom, p, len > 1000000 ? 1000000 : len, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        p += got; len -= (size_t)got;
    }
#endif
    if (!len) return 1;
    f = fopen("/dev/urandom", "rb");
    if (!f) return 0;
    setvbuf(f, NULL, _IONBF, 0);
    n = fread(p, 1, len, f);
    fclose(f);
    return n == len;
#endif
}
#endif

/* (no tables here: what's encoded may well be a key) */
PK_DEF size_t pk_hex(const void *data, size_t len, char *out) {
    const uint8_t *p = (const uint8_t *)data;
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned hi = p[i] >> 4, lo = p[i] & 15;
        *out++ = (char)(hi + '0' + (((9 - hi) >> 8) & ('a' - '0' - 10)));
        *out++ = (char)(lo + '0' + (((9 - lo) >> 8) & ('a' - '0' - 10)));
    }
    *out = 0;
    return len * 2;
}
/* (all ones, if a <= c <= b) */
PK_INLINE unsigned pk_between(unsigned c, unsigned a, unsigned b) { return ((a - 1 - c) & (c - b - 1)) >> 16 & 0xFFFF; }
PK_DEF ptrdiff_t pk_unhex(const char *s, size_t len, uint8_t *out) {
    size_t i;
    unsigned bad = len & 1;
    for (i = 0; i + 1 < len; i += 2) {
        unsigned v = 0, k;
        for (k = 0; k < 2; k++) {
            unsigned c = (uint8_t)s[i + k], digit = pk_between(c, '0', '9'), letter = pk_between(c | 32, 'a', 'f');
            v = v << 4 | (((c - '0') & digit) | (((c | 32) - 'a' + 10) & letter));
            bad |= ~(digit | letter) & 1;
        }
        out[i / 2] = (uint8_t)v;
    }
    return bad ? -1 : (ptrdiff_t)(len / 2);
}
PK_DEF size_t pk_base64(const void *data, size_t len, char *out, int flags) {
    const uint8_t *p = (const uint8_t *)data;
    char *start = out;
    unsigned c62 = flags & PK_URL ? '-' : '+', c63 = flags & PK_URL ? '_' : '/';
    size_t i;
    for (i = 0; i < len; i += 3) {
        unsigned v = (unsigned)p[i] << 16 | (i + 1 < len ? (unsigned)p[i + 1] << 8 : 0) | (i + 2 < len ? p[i + 2] : 0);
        int k, n = len - i < 3 ? (int)(len - i) + 1 : 4;
        for (k = 0; k < 4; k++) {
            unsigned x = v >> (18 - 6 * k) & 63;
            if (k >= n) { if (!(flags & PK_NO_PADDING)) *out++ = '='; continue; }
            *out++ = (char)(((x + 'A') & pk_between(x, 0, 25)) | ((x - 26 + 'a') & pk_between(x, 26, 51)) |
                            ((x - 52 + '0') & pk_between(x, 52, 61)) | (c62 & pk_between(x, 62, 62)) | (c63 & pk_between(x, 63, 63)));
        }
    }
    *out = 0;
    return (size_t)(out - start);
}
PK_DEF ptrdiff_t pk_unbase64(const char *s, size_t len, uint8_t *out) {
    uint8_t *start = out;
    uint32_t v = 0;
    unsigned bad = 0;
    int n = 0, pads = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned c = (uint8_t)s[i], u, l, d, p, m;
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        if (c == '=') { pads++; continue; }
        if (pads) return -1;
        u = pk_between(c, 'A', 'Z'); l = pk_between(c, 'a', 'z'); d = pk_between(c, '0', '9');
        p = pk_between(c, '+', '+') | pk_between(c, '-', '-'); m = pk_between(c, '/', '/') | pk_between(c, '_', '_');
        bad |= ~(u | l | d | p | m) & 1;
        v = v << 6 | (((c - 'A') & u) | ((c - 'a' + 26) & l) | ((c - '0' + 52) & d) | (62 & p) | (63 & m));
        if (++n == 4) { *out++ = (uint8_t)(v >> 16); *out++ = (uint8_t)(v >> 8); *out++ = (uint8_t)v; n = 0; v = 0; }
    }
    if (bad || n == 1 || pads > 2 || (pads && (n + pads) != 4)) return -1;
    /* (what's left over has to be zeros: one way to write it, & just that) */
    if (n == 2) { if (v & 15) return -1; *out++ = (uint8_t)(v >> 4); }
    if (n == 3) { if (v & 3) return -1; *out++ = (uint8_t)(v >> 10); *out++ = (uint8_t)(v >> 2); }
    return out - start;
}

PK_DEF uint32_t pk_crc32(uint32_t crc, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    crc = ~crc;
    for (; len >= 8; p += 8, len -= 8) {
        uint32_t a = crc ^ pk_le32(p), b = pk_le32(p + 4);
        crc = pk_crc_table[7][a & 255] ^ pk_crc_table[6][a >> 8 & 255] ^ pk_crc_table[5][a >> 16 & 255] ^ pk_crc_table[4][a >> 24] ^
              pk_crc_table[3][b & 255] ^ pk_crc_table[2][b >> 8 & 255] ^ pk_crc_table[1][b >> 16 & 255] ^ pk_crc_table[0][b >> 24];
    }
    while (len--) crc = crc >> 8 ^ pk_crc_table[0][(crc ^ *p++) & 255];
    return ~crc;
}

/* ---- hashes: a block (or more) at a time ---- */

static void pk_md5_blocks(uint32_t *s, const uint8_t *p, size_t count) {
    for (; count--; p += 64) {
        uint32_t a = s[0], b = s[1], c = s[2], d = s[3], w[16];
        int i;
        for (i = 0; i < 16; i++) w[i] = pk_le32(p + 4 * i);
#define PK_MD5(a, b, c, d, f, i, k, r) a = b + pk_rol32(a + (f) + pk_md5_k[i] + w[(k) & 15], r)
#define PK_MD5_4(f, i, k0, by, r0, r1, r2, r3) \
        PK_MD5(a, b, c, d, f(b, c, d), i, k0, r0); PK_MD5(d, a, b, c, f(a, b, c), i + 1, k0 + by, r1); \
        PK_MD5(c, d, a, b, f(d, a, b), i + 2, k0 + 2 * by, r2); PK_MD5(b, c, d, a, f(c, d, a), i + 3, k0 + 3 * by, r3)
#define PK_MD5_F(x, y, z) (z ^ (x & (y ^ z)))
#define PK_MD5_G(x, y, z) (y ^ (z & (x ^ y)))
#define PK_MD5_H(x, y, z) (x ^ y ^ z)
#define PK_MD5_I(x, y, z) (y ^ (x | ~z))
        for (i = 0; i < 16; i += 4) { PK_MD5_4(PK_MD5_F, i, i, 1, 7, 12, 17, 22); }
        for (; i < 32; i += 4) { PK_MD5_4(PK_MD5_G, i, 5 * i + 1, 5, 5, 9, 14, 20); }
        for (; i < 48; i += 4) { PK_MD5_4(PK_MD5_H, i, 3 * i + 5, 3, 4, 11, 16, 23); }
        for (; i < 64; i += 4) { PK_MD5_4(PK_MD5_I, i, 7 * i, 7, 6, 10, 15, 21); }
        s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    }
}

static void pk_sha1_blocks(uint32_t *s, const uint8_t *p, size_t count) {
    for (; count--; p += 64) {
        uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], w[80];
        int i;
        for (i = 0; i < 16; i++) w[i] = pk_be32(p + 4 * i);
        for (; i < 80; i++) w[i] = pk_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
#define PK_SHA1(a, b, c, d, e, f, k, i) e += pk_rol32(a, 5) + (f) + k + w[i]; b = pk_rol32(b, 30)
#define PK_SHA1_5(F, k) \
        PK_SHA1(a, b, c, d, e, F(b, c, d), k, i); PK_SHA1(e, a, b, c, d, F(a, b, c), k, i + 1); PK_SHA1(d, e, a, b, c, F(e, a, b), k, i + 2); \
        PK_SHA1(c, d, e, a, b, F(d, e, a), k, i + 3); PK_SHA1(b, c, d, e, a, F(c, d, e), k, i + 4)
#define PK_CH(x, y, z)  (z ^ (x & (y ^ z)))
#define PK_MAJ(x, y, z) ((x & y) | (z & (x | y)))
#define PK_XOR(x, y, z) (x ^ y ^ z)
        for (i = 0; i < 20; i += 5) { PK_SHA1_5(PK_CH, 0x5A827999); }
        for (; i < 40; i += 5) { PK_SHA1_5(PK_XOR, 0x6ED9EBA1); }
        for (; i < 60; i += 5) { PK_SHA1_5(PK_MAJ, 0x8F1BBCDC); }
        for (; i < 80; i += 5) { PK_SHA1_5(PK_XOR, 0xCA62C1D6); }
        s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e;
    }
}

/* SHA-2: the same thing, with 32 or 64 bits */
#define PK_SHA2_ROUND(a, b, c, d, e, f, g, h, i, S0, S1, K) \
    t = h + S1(e) + PK_CH(e, f, g) + K[i] + w[(i) & 15]; d += t; h = t + S0(a) + PK_MAJ(a, b, c)
#define PK_SHA2_8(i, S0, S1, K) \
    PK_SHA2_ROUND(a, b, c, d, e, f, g, h, i, S0, S1, K); PK_SHA2_ROUND(h, a, b, c, d, e, f, g, i + 1, S0, S1, K); \
    PK_SHA2_ROUND(g, h, a, b, c, d, e, f, i + 2, S0, S1, K); PK_SHA2_ROUND(f, g, h, a, b, c, d, e, i + 3, S0, S1, K); \
    PK_SHA2_ROUND(e, f, g, h, a, b, c, d, i + 4, S0, S1, K); PK_SHA2_ROUND(d, e, f, g, h, a, b, c, i + 5, S0, S1, K); \
    PK_SHA2_ROUND(c, d, e, f, g, h, a, b, i + 6, S0, S1, K); PK_SHA2_ROUND(b, c, d, e, f, g, h, a, i + 7, S0, S1, K)
#define PK_SHA2_MIX(i, s0, s1) w[i] += s0(w[(i + 1) & 15]) + w[(i + 9) & 15] + s1(w[(i + 14) & 15])
#define PK_SHA2_BLOCKS(name, attributes, word, size, rounds, load, S0, S1, s0, s1, K) \
attributes void name(word *s, const uint8_t *p, size_t count) { \
    for (; count--; p += 16 * size) { \
        word a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7], t, w[16]; \
        int i; \
        for (i = 0; i < 16; i++) w[i] = load(p + size * i); \
        PK_SHA2_8(0, S0, S1, K); PK_SHA2_8(8, S0, S1, K); \
        for (i = 16; i < rounds; i += 16) { \
            PK_SHA2_MIX(0, s0, s1); PK_SHA2_MIX(1, s0, s1); PK_SHA2_MIX(2, s0, s1); PK_SHA2_MIX(3, s0, s1); \
            PK_SHA2_MIX(4, s0, s1); PK_SHA2_MIX(5, s0, s1); PK_SHA2_MIX(6, s0, s1); PK_SHA2_MIX(7, s0, s1); \
            PK_SHA2_8(i, S0, S1, K); \
            PK_SHA2_MIX(8, s0, s1); PK_SHA2_MIX(9, s0, s1); PK_SHA2_MIX(10, s0, s1); PK_SHA2_MIX(11, s0, s1); \
            PK_SHA2_MIX(12, s0, s1); PK_SHA2_MIX(13, s0, s1); PK_SHA2_MIX(14, s0, s1); PK_SHA2_MIX(15, s0, s1); \
            PK_SHA2_8(i + 8, S0, S1, K); \
        } \
        s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h; \
    } \
}
#define PK_S256_0(x) (pk_ror32(x, 2) ^ pk_ror32(x, 13) ^ pk_ror32(x, 22))
#define PK_S256_1(x) (pk_ror32(x, 6) ^ pk_ror32(x, 11) ^ pk_ror32(x, 25))
#define PK_s256_0(x) (pk_ror32(x, 7) ^ pk_ror32(x, 18) ^ (x) >> 3)
#define PK_s256_1(x) (pk_ror32(x, 17) ^ pk_ror32(x, 19) ^ (x) >> 10)
#define PK_S512_0(x) (pk_ror64(x, 28) ^ pk_ror64(x, 34) ^ pk_ror64(x, 39))
#define PK_S512_1(x) (pk_ror64(x, 14) ^ pk_ror64(x, 18) ^ pk_ror64(x, 41))
#define PK_s512_0(x) (pk_ror64(x, 1) ^ pk_ror64(x, 8) ^ (x) >> 7)
#define PK_s512_1(x) (pk_ror64(x, 19) ^ pk_ror64(x, 61) ^ (x) >> 6)
PK_SHA2_BLOCKS(pk_sha256_plain, static, uint32_t, 4, 64, pk_be32, PK_S256_0, PK_S256_1, PK_s256_0, PK_s256_1, pk_sha256_k)
PK_SHA2_BLOCKS(pk_sha512_plain, static, uint64_t, 8, 80, pk_be64, PK_S512_0, PK_S512_1, PK_s512_0, PK_s512_1, pk_sha512_k)
#if defined(PK_X86) && !defined(_MSC_VER)
/* (every CPU with AVX2 has BMI: rotations that don't need a copy) */
PK_SHA2_BLOCKS(pk_sha256_bmi, PK_TARGET("bmi,bmi2") static, uint32_t, 4, 64, pk_be32, PK_S256_0, PK_S256_1, PK_s256_0, PK_s256_1, pk_sha256_k)
PK_SHA2_BLOCKS(pk_sha512_bmi, PK_TARGET("bmi,bmi2") static, uint64_t, 8, 80, pk_be64, PK_S512_0, PK_S512_1, PK_s512_0, PK_s512_1, pk_sha512_k)
#  define PK_BMI 1
#endif

#ifdef PK_X86
PK_TARGET("sha,sse4.1,ssse3") static void pk_sha256_ni(uint32_t *s, const uint8_t *p, size_t count) {
    const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bll, 0x0405060700010203ll);
    __m128i t = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(const void *)s), 0xB1);
    __m128i cdgh = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(const void *)(s + 4)), 0x1B);
    __m128i abef = _mm_alignr_epi8(t, cdgh, 8);
    cdgh = _mm_blend_epi16(cdgh, t, 0xF0);
    for (; count--; p += 64) {
        __m128i a = abef, c = cdgh, m[4], k;
        int i;
        for (i = 0; i < 16; i++) {
            if (i < 4) m[i] = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + 16 * i)), swap);
            else m[i & 3] = _mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32(m[i & 3], m[(i + 1) & 3]),
                                                               _mm_alignr_epi8(m[(i + 3) & 3], m[(i + 2) & 3], 4)), m[(i + 3) & 3]);
            k = _mm_add_epi32(m[i & 3], _mm_loadu_si128((const __m128i *)(const void *)(pk_sha256_k + 4 * i)));
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, k);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32(k, 0x0E));
        }
        abef = _mm_add_epi32(abef, a);
        cdgh = _mm_add_epi32(cdgh, c);
    }
    t = _mm_shuffle_epi32(abef, 0x1B);
    cdgh = _mm_shuffle_epi32(cdgh, 0xB1);
    _mm_storeu_si128((__m128i *)(void *)s, _mm_blend_epi16(t, cdgh, 0xF0));
    _mm_storeu_si128((__m128i *)(void *)(s + 4), _mm_alignr_epi8(cdgh, t, 8));
}
#endif
#ifdef PK_ARM
PK_ARM_TARGET static void pk_sha256_arm(uint32_t *s, const uint8_t *p, size_t count) {
    uint32x4_t abcd = vld1q_u32(s), efgh = vld1q_u32(s + 4);
    for (; count--; p += 64) {
        uint32x4_t a = abcd, e = efgh, m[4], k, was;
        int i;
        for (i = 0; i < 16; i++) {
            if (i < 4) m[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i)));
            else m[i & 3] = vsha256su1q_u32(vsha256su0q_u32(m[i & 3], m[(i + 1) & 3]), m[(i + 2) & 3], m[(i + 3) & 3]);
            k = vaddq_u32(m[i & 3], vld1q_u32(pk_sha256_k + 4 * i));
            was = abcd;
            abcd = vsha256hq_u32(abcd, efgh, k);
            efgh = vsha256h2q_u32(efgh, was, k);
        }
        abcd = vaddq_u32(abcd, a);
        efgh = vaddq_u32(efgh, e);
    }
    vst1q_u32(s, abcd);
    vst1q_u32(s + 4, efgh);
}
#endif
static void pk_sha256_blocks(uint32_t *s, const uint8_t *p, size_t count) {
#ifdef PK_X86
    if (pk_has() & PK_HAS_SHA) { pk_sha256_ni(s, p, count); return; }
#endif
#ifdef PK_BMI
    if (pk_has() & PK_HAS_AVX2) { pk_sha256_bmi(s, p, count); return; }
#endif
#ifdef PK_ARM
    if (pk_has() & PK_HAS_SHA) { pk_sha256_arm(s, p, count); return; }
#endif
    pk_sha256_plain(s, p, count);
}
static void pk_sha512_blocks(uint64_t *s, const uint8_t *p, size_t count) {
#ifdef PK_BMI
    if (pk_has() & PK_HAS_AVX2) { pk_sha512_bmi(s, p, count); return; }
#endif
    pk_sha512_plain(s, p, count);
}

/* SHA-3 */
static void pk_keccak(uint64_t *s) {
    int round;
    uint64_t b[25], c0, c1, c2, c3, c4, d0, d1, d2, d3, d4;
    for (round = 0; round < 24; round++) {
        int y;
        c0 = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20]; c1 = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21]; c2 = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
        c3 = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23]; c4 = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];
        d0 = c4 ^ pk_rol64(c1, 1); d1 = c0 ^ pk_rol64(c2, 1); d2 = c1 ^ pk_rol64(c3, 1); d3 = c2 ^ pk_rol64(c4, 1); d4 = c3 ^ pk_rol64(c0, 1);
        b[0] = s[0] ^ d0;                 b[1] = pk_rol64(s[6] ^ d1, 44);   b[2] = pk_rol64(s[12] ^ d2, 43);  b[3] = pk_rol64(s[18] ^ d3, 21);  b[4] = pk_rol64(s[24] ^ d4, 14);
        b[5] = pk_rol64(s[3] ^ d3, 28);   b[6] = pk_rol64(s[9] ^ d4, 20);   b[7] = pk_rol64(s[10] ^ d0, 3);   b[8] = pk_rol64(s[16] ^ d1, 45);  b[9] = pk_rol64(s[22] ^ d2, 61);
        b[10] = pk_rol64(s[1] ^ d1, 1);   b[11] = pk_rol64(s[7] ^ d2, 6);   b[12] = pk_rol64(s[13] ^ d3, 25); b[13] = pk_rol64(s[19] ^ d4, 8);  b[14] = pk_rol64(s[20] ^ d0, 18);
        b[15] = pk_rol64(s[4] ^ d4, 27);  b[16] = pk_rol64(s[5] ^ d0, 36);  b[17] = pk_rol64(s[11] ^ d1, 10); b[18] = pk_rol64(s[17] ^ d2, 15); b[19] = pk_rol64(s[23] ^ d3, 56);
        b[20] = pk_rol64(s[2] ^ d2, 62);  b[21] = pk_rol64(s[8] ^ d3, 55);  b[22] = pk_rol64(s[14] ^ d4, 39); b[23] = pk_rol64(s[15] ^ d0, 41); b[24] = pk_rol64(s[21] ^ d1, 2);
        for (y = 0; y < 25; y += 5) {
            s[y] = b[y] ^ (~b[y + 1] & b[y + 2]); s[y + 1] = b[y + 1] ^ (~b[y + 2] & b[y + 3]); s[y + 2] = b[y + 2] ^ (~b[y + 3] & b[y + 4]);
            s[y + 3] = b[y + 3] ^ (~b[y + 4] & b[y]); s[y + 4] = b[y + 4] ^ (~b[y] & b[y + 1]);
        }
        s[0] ^= pk_keccak_k[round];
    }
}

/* BLAKE2b (total: with this block; last: is it the last one?) */
static void pk_blake2b_block(uint64_t *s, const uint8_t *p, uint64_t total, int last) {
    static const uint8_t order[12][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3}, {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
        {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8}, {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13}, {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11}, {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10}, {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
        {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}, {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3} };
    uint64_t v[16], w[16];
    int i;
    for (i = 0; i < 16; i++) w[i] = pk_le64(p + 8 * i);
    for (i = 0; i < 8; i++) { v[i] = s[i]; v[i + 8] = pk_sha512_start[i]; }
    v[12] ^= total;
    if (last) v[14] = ~v[14];
#define PK_BLAKE(a, b, c, d, x, y) \
    a += b + (x); d = pk_ror64(d ^ a, 32); c += d; b = pk_ror64(b ^ c, 24); a += b + (y); d = pk_ror64(d ^ a, 16); c += d; b = pk_ror64(b ^ c, 63)
    for (i = 0; i < 12; i++) {
        const uint8_t *o = order[i];
        PK_BLAKE(v[0], v[4], v[8], v[12], w[o[0]], w[o[1]]);    PK_BLAKE(v[1], v[5], v[9], v[13], w[o[2]], w[o[3]]);
        PK_BLAKE(v[2], v[6], v[10], v[14], w[o[4]], w[o[5]]);   PK_BLAKE(v[3], v[7], v[11], v[15], w[o[6]], w[o[7]]);
        PK_BLAKE(v[0], v[5], v[10], v[15], w[o[8]], w[o[9]]);   PK_BLAKE(v[1], v[6], v[11], v[12], w[o[10]], w[o[11]]);
        PK_BLAKE(v[2], v[7], v[8], v[13], w[o[12]], w[o[13]]);  PK_BLAKE(v[3], v[4], v[9], v[14], w[o[14]], w[o[15]]);
    }
    for (i = 0; i < 8; i++) s[i] ^= v[i] ^ v[i + 8];
}

/* ---- hashes: all of it ---- */

enum { PK_F_MD5, PK_F_SHA1, PK_F_SHA256, PK_F_SHA512, PK_F_SHA3, PK_F_BLAKE };
static const struct { const char *name; uint8_t size, block, family; } pk_hashes[] = {      /* (in the enum's order) */
    {"sha256", 32, 64, PK_F_SHA256}, {"sha224", 28, 64, PK_F_SHA256}, {"sha512", 64, 128, PK_F_SHA512}, {"sha384", 48, 128, PK_F_SHA512},
    {"sha512-256", 32, 128, PK_F_SHA512}, {"sha3-224", 28, 144, PK_F_SHA3}, {"sha3-256", 32, 136, PK_F_SHA3}, {"sha3-384", 48, 104, PK_F_SHA3},
    {"sha3-512", 64, 72, PK_F_SHA3}, {"blake2b", 64, 128, PK_F_BLAKE}, {"blake2b-256", 32, 128, PK_F_BLAKE}, {"md5", 16, 64, PK_F_MD5}, {"sha1", 20, 64, PK_F_SHA1} };

PK_DEF size_t pk_hash_size(pk_algorithm a) { return pk_hashes[a].size; }
PK_DEF const char *pk_hash_name(pk_algorithm a) { return pk_hashes[a].name; }
PK_DEF int pk_hash_named(const char *name) {
    int i;
    for (i = 0; i < (int)(sizeof pk_hashes / sizeof *pk_hashes); i++) if (!strcmp(pk_hashes[i].name, name)) return i;
    return -1;
}

static void pk_blocks(pk_hasher *h, const uint8_t *p, size_t count) {
    size_t size = pk_hashes[h->algorithm].block, i;
    switch (pk_hashes[h->algorithm].family) {
        case PK_F_MD5: pk_md5_blocks(h->state.w, p, count); return;
        case PK_F_SHA1: pk_sha1_blocks(h->state.w, p, count); return;
        case PK_F_SHA256: pk_sha256_blocks(h->state.w, p, count); return;
        case PK_F_SHA512: pk_sha512_blocks(h->state.q, p, count); return;
        case PK_F_SHA3:
            for (; count--; p += size) {
                for (i = 0; i < size / 8; i++) h->state.q[i] ^= pk_le64(p + 8 * i);
                pk_keccak(h->state.q);
            }
            return;
        default:
            for (; count--; p += size) { h->total += size; pk_blake2b_block(h->state.q, p, h->total, 0); }
    }
}
static void pk_blake2b_init(pk_hasher *h, size_t size, size_t klen) {
    memset(h, 0, sizeof *h);
    memcpy(h->state.q, pk_sha512_start, 64);
    h->state.q[0] ^= 0x01010000 ^ klen << 8 ^ size;
    h->algorithm = PK_BLAKE2B;
}
PK_DEF void pk_hash_init(pk_hasher *h, pk_algorithm a) {
    static const uint32_t s1[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
    int i;
    memset(h, 0, sizeof *h);
    switch (a) {
        case PK_MD5: case PK_SHA1: memcpy(h->state.w, s1, sizeof s1); break;
        case PK_SHA256: for (i = 0; i < 8; i++) h->state.w[i] = (uint32_t)(pk_sha512_start[i] >> 32); break;
        case PK_SHA224: for (i = 0; i < 8; i++) h->state.w[i] = (uint32_t)pk_sha384_start[i]; break;
        case PK_SHA512: memcpy(h->state.q, pk_sha512_start, 64); break;
        case PK_SHA384: memcpy(h->state.q, pk_sha384_start, 64); break;
        case PK_SHA512_256: memcpy(h->state.q, pk_sha512_256_start, 64); break;
        case PK_BLAKE2B: case PK_BLAKE2B_256: pk_blake2b_init(h, pk_hashes[a].size, 0); break;
        default: break;
    }
    h->algorithm = a;
}
PK_DEF void pk_hash_update(pk_hasher *h, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t size = pk_hashes[h->algorithm].block, n;
    int blake = pk_hashes[h->algorithm].family == PK_F_BLAKE;       /* (its last block: it has to be known as such) */
    if (!len) return;
    if (!blake) h->total += len;
    if (h->used) {
        n = size - h->used < len ? size - h->used : len;
        memcpy(h->block + h->used, p, n);
        h->used += n; p += n; len -= n;
        if (h->used < size || (blake && !len)) return;
        pk_blocks(h, h->block, 1);
        h->used = 0;
    }
    n = blake && len ? (len - 1) / size : len / size;
    if (n) { pk_blocks(h, p, n); p += n * size; len -= n * size; }
    if (len) { memcpy(h->block, p, len); h->used = len; }
}
PK_DEF void pk_hash_final(pk_hasher *h, uint8_t *out) {
    size_t size = pk_hashes[h->algorithm].block, len = pk_hashes[h->algorithm].size, i;
    int family = pk_hashes[h->algorithm].family;
    uint8_t *b = h->block;
    if (family == PK_F_BLAKE) {
        memset(b + h->used, 0, size - h->used);
        pk_blake2b_block(h->state.q, b, h->total + h->used, 1);
    } else if (family == PK_F_SHA3) {
        memset(b + h->used, 0, size - h->used);
        b[h->used] = 6;
        b[size - 1] |= 0x80;
        pk_blocks(h, b, 1);
    } else {
        size_t tail = size / 8;         /* (how long it was, in bits) */
        b[h->used++] = 0x80;
        if (h->used > size - tail) { memset(b + h->used, 0, size - h->used); pk_blocks(h, b, 1); h->used = 0; }
        memset(b + h->used, 0, size - h->used);
        if (family == PK_F_MD5) pk_put_le64(b + size - 8, h->total << 3);
        else { pk_put_be64(b + size - 8, h->total << 3); if (tail == 16) b[size - 9] = (uint8_t)(h->total >> 61); }
        pk_blocks(h, b, 1);
    }
    for (i = 0; i < len; i++) switch (family) {
        case PK_F_MD5: out[i] = (uint8_t)(h->state.w[i / 4] >> (i % 4 * 8)); break;
        case PK_F_SHA1: case PK_F_SHA256: out[i] = (uint8_t)(h->state.w[i / 4] >> (24 - i % 4 * 8)); break;
        case PK_F_SHA512: out[i] = (uint8_t)(h->state.q[i / 8] >> (56 - i % 8 * 8)); break;
        default: out[i] = (uint8_t)(h->state.q[i / 8] >> (i % 8 * 8));
    }
    pk_wipe(h, sizeof *h);
}
PK_DEF void pk_hash(pk_algorithm a, const void *data, size_t len, uint8_t *out) {
    pk_hasher h;
    pk_hash_init(&h, a);
    pk_hash_update(&h, data, len);
    pk_hash_final(&h, out);
}
PK_DEF void pk_blake2b(const void *data, size_t len, const void *key, size_t klen, uint8_t *out, size_t outlen) {
    pk_hasher h;
    uint8_t all[64];
    if (outlen > 64) outlen = 64;
    if (klen > 64) klen = 64;
    pk_blake2b_init(&h, outlen, klen);
    if (klen) { uint8_t block[128] = {0}; memcpy(block, key, klen); pk_hash_update(&h, block, 128); pk_wipe(block, 128); }
    pk_hash_update(&h, data, len);
    pk_hash_final(&h, all);
    pk_copy(out, all, outlen);
}

/* ---- keys ---- */

PK_DEF void pk_hmac_init(pk_hmacer *h, pk_algorithm a, const void *key, size_t klen) {
    uint8_t k[PK_MAX_BLOCK] = {0};
    size_t size = pk_hashes[a].block, i;
    if (klen > size) pk_hash(a, key, klen, k); else pk_copy(k, key, klen);
    for (i = 0; i < size; i++) k[i] ^= 0x36;
    pk_hash_init(&h->inner, a);
    pk_hash_update(&h->inner, k, size);
    for (i = 0; i < size; i++) k[i] ^= 0x36 ^ 0x5C;
    pk_hash_init(&h->outer, a);
    pk_hash_update(&h->outer, k, size);
    pk_wipe(k, sizeof k);
}
PK_DEF void pk_hmac_update(pk_hmacer *h, const void *data, size_t len) { pk_hash_update(&h->inner, data, len); }
PK_DEF void pk_hmac_final(pk_hmacer *h, uint8_t *out) {
    uint8_t in[PK_MAX_HASH];
    size_t size = pk_hashes[h->inner.algorithm].size;
    pk_hash_final(&h->inner, in);
    pk_hash_update(&h->outer, in, size);
    pk_hash_final(&h->outer, out);
    pk_wipe(in, sizeof in);
}
PK_DEF void pk_hmac(pk_algorithm a, const void *key, size_t klen, const void *data, size_t len, uint8_t *out) {
    pk_hmacer h;
    pk_hmac_init(&h, a, key, klen);
    pk_hmac_update(&h, data, len);
    pk_hmac_final(&h, out);
}

PK_DEF int pk_hkdf(pk_algorithm a, const void *secret, size_t slen, const void *salt, size_t saltlen,
                   const void *info, size_t infolen, uint8_t *out, size_t outlen) {
    uint8_t key[PK_MAX_HASH], t[PK_MAX_HASH], i = 0;
    size_t size = pk_hashes[a].size;
    pk_hmacer h;
    if (outlen > 255 * size) return 0;
    pk_hmac(a, salt, saltlen, secret, slen, key);
    while (outlen) {
        size_t n = outlen < size ? outlen : size;
        pk_hmac_init(&h, a, key, size);
        if (i) pk_hmac_update(&h, t, size);
        pk_hmac_update(&h, info, infolen);
        i++;
        pk_hmac_update(&h, &i, 1);
        pk_hmac_final(&h, t);
        memcpy(out, t, n);
        out += n; outlen -= n;
    }
    pk_wipe(key, sizeof key);
    pk_wipe(t, sizeof t);
    return 1;
}

PK_DEF int pk_pbkdf2(pk_algorithm a, const void *password, size_t plen, const void *salt, size_t saltlen,
                     uint32_t iterations, uint8_t *out, size_t outlen) {
    size_t size = pk_hashes[a].size, block = pk_hashes[a].block, k;
    int family = pk_hashes[a].family;
    uint32_t i = 0, j;
    pk_hmacer start, h;
    uint8_t u[PK_MAX_HASH], t[PK_MAX_HASH], b[4];
    if (!iterations || (outlen + size - 1) / size > 0xFFFFFFFFu) return 0;
    pk_hmac_init(&start, a, password, plen);
    while (outlen) {
        size_t n = outlen < size ? outlen : size;
        pk_put_be32(b, ++i);
        h = start;
        pk_hmac_update(&h, salt, saltlen);
        pk_hmac_update(&h, b, 4);
        pk_hmac_final(&h, u);
        memcpy(t, u, size);
        if (family == PK_F_SHA256 || family == PK_F_SHA512 || family == PK_F_SHA1) {
            /* (always the same two blocks: straight to it) */
            uint8_t last[128] = {0};
            int words = (int)size / 4, w;
            last[size] = 0x80;
            pk_put_be32(last + block - 4, (uint32_t)(block + size) * 8);
            memcpy(last, u, size);
            for (j = 1; j < iterations; j++) {
                int turn;
                for (turn = 0; turn < 2; turn++) {
                    if (family == PK_F_SHA512) {
                        uint64_t s[8];
                        memcpy(s, turn ? start.outer.state.q : start.inner.state.q, 64);
                        pk_sha512_blocks(s, last, 1);
                        for (w = 0; w < words / 2; w++) pk_put_be64(last + 8 * w, s[w]);
                    } else {
                        uint32_t s[8];
                        memcpy(s, turn ? start.outer.state.w : start.inner.state.w, 32);
                        if (family == PK_F_SHA1) pk_sha1_blocks(s, last, 1); else pk_sha256_blocks(s, last, 1);
                        for (w = 0; w < words; w++) pk_put_be32(last + 4 * w, s[w]);
                    }
                }
                for (k = 0; k < size; k++) t[k] ^= last[k];
            }
            pk_wipe(last, sizeof last);
        } else for (j = 1; j < iterations; j++) {
            h = start;
            pk_hmac_update(&h, u, size);
            pk_hmac_final(&h, u);
            for (k = 0; k < size; k++) t[k] ^= u[k];
        }
        memcpy(out, t, n);
        out += n; outlen -= n;
    }
    pk_wipe(&start, sizeof start);
    pk_wipe(u, sizeof u);
    pk_wipe(t, sizeof t);
    return 1;
}

#ifndef PK_NO_ARGON2
/* ---- Argon2id (RFC 9106) ---- */

typedef struct { uint64_t v[128]; } pk_kb;

/* (BLAKE2b, for any length) */
static void pk_blake2b_long(const uint8_t *in, size_t len, uint8_t *out, size_t outlen) {
    pk_hasher h;
    uint8_t v[64], n[4];
    size_t size = outlen < 64 ? outlen : 64;
    pk_put_le32(n, (uint32_t)outlen);
    pk_blake2b_init(&h, size, 0);
    pk_hash_update(&h, n, 4);
    pk_hash_update(&h, in, len);
    pk_hash_final(&h, v);
    if (outlen <= 64) { memcpy(out, v, outlen); return; }
    while (outlen > 64) {
        memcpy(out, v, 32);
        out += 32; outlen -= 32;
        pk_blake2b(v, 64, NULL, 0, v, outlen > 64 ? 64 : outlen);
    }
    memcpy(out, v, outlen);
}
#define PK_ARGON_MUL(x, y) (x + y + 2 * (uint64_t)(uint32_t)(x) * (uint32_t)(y))
#define PK_ARGON_G(a, b, c, d) \
    a = PK_ARGON_MUL(a, b); d = pk_ror64(d ^ a, 32); c = PK_ARGON_MUL(c, d); b = pk_ror64(b ^ c, 24); \
    a = PK_ARGON_MUL(a, b); d = pk_ror64(d ^ a, 16); c = PK_ARGON_MUL(c, d); b = pk_ror64(b ^ c, 63)
#define PK_ARGON_P(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p) \
    PK_ARGON_G(a, e, i, m); PK_ARGON_G(b, f, j, n); PK_ARGON_G(c, g, k, o); PK_ARGON_G(d, h, l, p); \
    PK_ARGON_G(a, f, k, p); PK_ARGON_G(b, g, l, m); PK_ARGON_G(c, h, i, n); PK_ARGON_G(d, e, j, o)
PK_INLINE void pk_argon_mix(uint64_t *r) {
    int i;
    for (i = 0; i < 8; i++) {
        uint64_t *v = r + 16 * i;
        PK_ARGON_P(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13], v[14], v[15]);
    }
    for (i = 0; i < 8; i++) {
        uint64_t *v = r + 2 * i;
        PK_ARGON_P(v[0], v[1], v[16], v[17], v[32], v[33], v[48], v[49], v[64], v[65], v[80], v[81], v[96], v[97], v[112], v[113]);
    }
}
static void pk_argon_mix_plain(uint64_t *r) { pk_argon_mix(r); }
#ifdef PK_X86
PK_TARGET("avx2") static void pk_argon_mix_avx2(uint64_t *r) {
    const __m256i r24 = _mm256_setr_epi8(3,4,5,6,7,0,1,2,11,12,13,14,15,8,9,10,3,4,5,6,7,0,1,2,11,12,13,14,15,8,9,10);
    const __m256i r16 = _mm256_setr_epi8(2,3,4,5,6,7,0,1,10,11,12,13,14,15,8,9,2,3,4,5,6,7,0,1,10,11,12,13,14,15,8,9);
    int i, turn;
#define PK_AVX_MUL(x, y) _mm256_add_epi64(_mm256_add_epi64(x, y), _mm256_slli_epi64(_mm256_mul_epu32(x, y), 1))
#define PK_AVX_G(a, b, c, d) \
    a = PK_AVX_MUL(a, b); d = _mm256_shuffle_epi32(_mm256_xor_si256(d, a), 0xB1); c = PK_AVX_MUL(c, d); b = _mm256_shuffle_epi8(_mm256_xor_si256(b, c), r24); \
    a = PK_AVX_MUL(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), r16); c = PK_AVX_MUL(c, d); b = _mm256_xor_si256(b, c); \
    b = _mm256_or_si256(_mm256_srli_epi64(b, 63), _mm256_add_epi64(b, b))
#define PK_AVX_LOAD(p) _mm256_loadu_si256((const __m256i *)(const void *)(p))
#define PK_AVX_STORE(p, x) _mm256_storeu_si256((__m256i *)(void *)(p), x)
#define PK_AVX_PAIR(p, q) _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i *)(const void *)(p))), _mm_loadu_si128((const __m128i *)(const void *)(q)), 1)
#define PK_AVX_UNPAIR(p, q, x) _mm_storeu_si128((__m128i *)(void *)(p), _mm256_castsi256_si128(x)); _mm_storeu_si128((__m128i *)(void *)(q), _mm256_extracti128_si256(x, 1))
    for (turn = 0; turn < 2; turn++)
        for (i = 0; i < 8; i++) {
            uint64_t *v = turn ? r + 2 * i : r + 16 * i;
            __m256i a, b, c, d;
            if (!turn) { a = PK_AVX_LOAD(v); b = PK_AVX_LOAD(v + 4); c = PK_AVX_LOAD(v + 8); d = PK_AVX_LOAD(v + 12); }
            else { a = PK_AVX_PAIR(v, v + 16); b = PK_AVX_PAIR(v + 32, v + 48); c = PK_AVX_PAIR(v + 64, v + 80); d = PK_AVX_PAIR(v + 96, v + 112); }
            PK_AVX_G(a, b, c, d);
            b = _mm256_permute4x64_epi64(b, 0x39); c = _mm256_permute4x64_epi64(c, 0x4E); d = _mm256_permute4x64_epi64(d, 0x93);
            PK_AVX_G(a, b, c, d);
            b = _mm256_permute4x64_epi64(b, 0x93); c = _mm256_permute4x64_epi64(c, 0x4E); d = _mm256_permute4x64_epi64(d, 0x39);
            if (!turn) { PK_AVX_STORE(v, a); PK_AVX_STORE(v + 4, b); PK_AVX_STORE(v + 8, c); PK_AVX_STORE(v + 12, d); }
            else { PK_AVX_UNPAIR(v, v + 16, a); PK_AVX_UNPAIR(v + 32, v + 48, b); PK_AVX_UNPAIR(v + 64, v + 80, c); PK_AVX_UNPAIR(v + 96, v + 112, d); }
        }
}
#endif
static void pk_argon_fill(const pk_kb *a, const pk_kb *b, pk_kb *to, int with) {
    pk_kb r, z;
    int i;
    for (i = 0; i < 128; i++) { r.v[i] = a->v[i] ^ b->v[i]; z.v[i] = with ? r.v[i] ^ to->v[i] : r.v[i]; }
#ifdef PK_X86
    if (pk_has() & PK_HAS_AVX2) pk_argon_mix_avx2(r.v); else
#endif
    pk_argon_mix_plain(r.v);
    for (i = 0; i < 128; i++) to->v[i] = r.v[i] ^ z.v[i];
}

PK_DEF int pk_argon2id(const void *password, size_t plen, const void *salt, size_t saltlen,
                       uint32_t memory, uint32_t passes, uint32_t lanes, uint8_t *out, size_t outlen) {
    uint32_t segment, length, blocks, pass, slice, lane, i;
    pk_kb *m;
    pk_hasher h;
    uint8_t h0[72], n[4], raw[1024];
    if (!passes || !lanes || lanes > 0xFFFFFF || memory / 8 < lanes || outlen < 4 || outlen > 0xFFFFFFFFu || saltlen < 8 ||
        plen > 0xFFFFFFFFu || saltlen > 0xFFFFFFFFu) return 0;
    segment = memory / (4 * lanes);
    length = segment * 4;
    blocks = length * lanes;
    if ((uint64_t)blocks * sizeof *m > (size_t)-1) return 0;
    m = (pk_kb *)PK_MALLOC((size_t)blocks * sizeof *m);
    if (!m) return 0;
    pk_blake2b_init(&h, 64, 0);
#define PK_ARGON_NUMBER(x) (pk_put_le32(n, (uint32_t)(x)), pk_hash_update(&h, n, 4))
    PK_ARGON_NUMBER(lanes); PK_ARGON_NUMBER(outlen); PK_ARGON_NUMBER(memory); PK_ARGON_NUMBER(passes);
    PK_ARGON_NUMBER(0x13); PK_ARGON_NUMBER(2);
    PK_ARGON_NUMBER(plen); pk_hash_update(&h, password, plen);
    PK_ARGON_NUMBER(saltlen); pk_hash_update(&h, salt, saltlen);
    PK_ARGON_NUMBER(0); PK_ARGON_NUMBER(0);
    pk_hash_final(&h, h0);
    for (lane = 0; lane < lanes; lane++)
        for (i = 0; i < 2; i++) {
            int w;
            pk_put_le32(h0 + 64, i);
            pk_put_le32(h0 + 68, lane);
            pk_blake2b_long(h0, 72, raw, 1024);
            for (w = 0; w < 128; w++) m[lane * length + i].v[w] = pk_le64(raw + 8 * w);
        }
    for (pass = 0; pass < passes; pass++)
        for (slice = 0; slice < 4; slice++)
            for (lane = 0; lane < lanes; lane++) {
                /* (at first, which block to look at can't depend on the password) */
                int blind = pass == 0 && slice < 2;
                pk_kb input, address, zero;
                pk_kb *mine = m + (size_t)lane * length;
                memset(&input, 0, sizeof input);
                memset(&zero, 0, sizeof zero);
                input.v[0] = pass; input.v[1] = lane; input.v[2] = slice; input.v[3] = blocks; input.v[4] = passes; input.v[5] = 2;
                for (i = 0; i < segment; i++) {
                    uint32_t at = slice * segment + i, before = at ? at - 1 : length - 1, from, area, first;
                    uint64_t random, x;
                    if (blind && i % 128 == 0) {
                        input.v[6]++;
                        pk_argon_fill(&zero, &input, &address, 0);
                        pk_argon_fill(&zero, &address, &address, 0);
                    }
                    if (pass == 0 && at < 2) continue;
                    random = blind ? address.v[i % 128] : mine[before].v[0];
                    from = (uint32_t)(random >> 32) % lanes;
                    if (pass == 0 && slice == 0) from = lane;
                    /* (how many blocks it can choose from) */
                    area = pass == 0 ? slice * segment : length - segment;
                    if (from == lane) area += i - 1;
                    else if (i == 0) area--;
                    x = (uint64_t)(uint32_t)random * (uint32_t)random >> 32;
                    x = area - 1 - ((uint64_t)area * x >> 32);
                    first = pass == 0 || slice == 3 ? 0 : (slice + 1) * segment;
                    pk_argon_fill(&mine[before], &m[(size_t)from * length + (first + (uint32_t)x) % length], &mine[at], pass > 0);
                }
            }
    for (lane = 1; lane < lanes; lane++)
        for (i = 0; i < 128; i++) m[length - 1].v[i] ^= m[(size_t)lane * length + length - 1].v[i];
    for (i = 0; i < 128; i++) pk_put_le64(raw + 8 * i, m[length - 1].v[i]);
    pk_blake2b_long(raw, 1024, out, outlen);
    pk_wipe(m, (size_t)blocks * sizeof *m);
    pk_wipe(raw, sizeof raw);
    pk_wipe(h0, sizeof h0);
    PK_FREE(m);
    return 1;
}
#endif /* PK_NO_ARGON2 */

/* ---- 64 x 64 -> 128 bits ---- */

#if defined(__SIZEOF_INT128__) && !defined(PK_NO_INT128)
#  if defined(__GNUC__)
__extension__
#  endif
typedef unsigned __int128 pk_u128;
#  define PK_MUL(a, b)   ((pk_u128)(a) * (b))
#  define PK_ADD(x, y)   ((x) + (y))
#  define PK_ADD64(x, y) ((x) + (uint64_t)(y))
#  define PK_LOW(x)      ((uint64_t)(x))
#  define PK_SHIFT(x, n) ((uint64_t)((x) >> (n)))
#else
typedef struct { uint64_t lo, hi; } pk_u128;
PK_INLINE pk_u128 pk_mul128(uint64_t a, uint64_t b) {
    pk_u128 r;
#  if defined(_MSC_VER) && defined(_M_X64)
    r.lo = _umul128(a, b, &r.hi);
#  else
    uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32;
    uint64_t ll = al * bl, lh = al * bh, hl = ah * bl, mid = (ll >> 32) + (uint32_t)lh + (uint32_t)hl;
    r.lo = mid << 32 | (uint32_t)ll;
    r.hi = ah * bh + (lh >> 32) + (hl >> 32) + (mid >> 32);
#  endif
    return r;
}
PK_INLINE pk_u128 pk_add128(pk_u128 x, pk_u128 y) { pk_u128 r; r.lo = x.lo + y.lo; r.hi = x.hi + y.hi + (r.lo < x.lo); return r; }
PK_INLINE pk_u128 pk_add64(pk_u128 x, uint64_t y) { pk_u128 r; r.lo = x.lo + y; r.hi = x.hi + (r.lo < y); return r; }
#  define PK_MUL(a, b)   pk_mul128(a, b)
#  define PK_ADD(x, y)   pk_add128(x, y)
#  define PK_ADD64(x, y) pk_add64(x, y)
#  define PK_LOW(x)      ((x).lo)
#  define PK_SHIFT(x, n) ((x).lo >> (n) | (x).hi << (64 - (n)))
#endif

/* ---- ChaCha20 ---- */

#define PK_QUARTER(a, b, c, d) \
    a += b; d = pk_rol32(d ^ a, 16); c += d; b = pk_rol32(b ^ c, 12); a += b; d = pk_rol32(d ^ a, 8); c += d; b = pk_rol32(b ^ c, 7)
static void pk_chacha_rounds(uint32_t *x) {
    int i;
    for (i = 0; i < 10; i++) {
        PK_QUARTER(x[0], x[4], x[8], x[12]); PK_QUARTER(x[1], x[5], x[9], x[13]); PK_QUARTER(x[2], x[6], x[10], x[14]); PK_QUARTER(x[3], x[7], x[11], x[15]);
        PK_QUARTER(x[0], x[5], x[10], x[15]); PK_QUARTER(x[1], x[6], x[11], x[12]); PK_QUARTER(x[2], x[7], x[8], x[13]); PK_QUARTER(x[3], x[4], x[9], x[14]);
    }
}
static void pk_chacha_start(uint32_t *s, const uint8_t *key, uint32_t counter, const uint8_t *nonce) {
    int i;
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (i = 0; i < 8; i++) s[4 + i] = pk_le32(key + 4 * i);
    s[12] = counter;
    for (i = 0; i < 3; i++) s[13 + i] = pk_le32(nonce + 4 * i);
}

/* a few blocks at once, side by side: 4 (or 8) of them in each vector */
#define PK_LANES(QUARTER) \
    for (i = 0; i < 10; i++) { \
        QUARTER(v[0], v[4], v[8], v[12]); QUARTER(v[1], v[5], v[9], v[13]); QUARTER(v[2], v[6], v[10], v[14]); QUARTER(v[3], v[7], v[11], v[15]); \
        QUARTER(v[0], v[5], v[10], v[15]); QUARTER(v[1], v[6], v[11], v[12]); QUARTER(v[2], v[7], v[8], v[13]); QUARTER(v[3], v[4], v[9], v[14]); \
    }
#ifdef PK_X86
static size_t pk_chacha_sse2(uint32_t *s, const uint8_t *in, uint8_t *out, size_t len) {
    size_t done = 0;
    int i;
    for (; len - done >= 256; done += 256) {
        __m128i v[16], o[16];
        for (i = 0; i < 16; i++) o[i] = _mm_set1_epi32((int)s[i]);
        o[12] = _mm_add_epi32(o[12], _mm_setr_epi32(0, 1, 2, 3));
        for (i = 0; i < 16; i++) v[i] = o[i];
#define PK_ROL4(x, n) _mm_or_si128(_mm_slli_epi32(x, n), _mm_srli_epi32(x, 32 - n))
#define PK_QUARTER4(a, b, c, d) \
        a = _mm_add_epi32(a, b); d = _mm_xor_si128(d, a); d = PK_ROL4(d, 16); c = _mm_add_epi32(c, d); b = _mm_xor_si128(b, c); b = PK_ROL4(b, 12); \
        a = _mm_add_epi32(a, b); d = _mm_xor_si128(d, a); d = PK_ROL4(d, 8); c = _mm_add_epi32(c, d); b = _mm_xor_si128(b, c); b = PK_ROL4(b, 7)
        PK_LANES(PK_QUARTER4)
        for (i = 0; i < 16; i += 4) {
            __m128i a = _mm_add_epi32(v[i], o[i]), b = _mm_add_epi32(v[i + 1], o[i + 1]), c = _mm_add_epi32(v[i + 2], o[i + 2]), d = _mm_add_epi32(v[i + 3], o[i + 3]);
            __m128i ab = _mm_unpacklo_epi32(a, b), AB = _mm_unpackhi_epi32(a, b), cd = _mm_unpacklo_epi32(c, d), CD = _mm_unpackhi_epi32(c, d), r[4];
            int k;
            r[0] = _mm_unpacklo_epi64(ab, cd); r[1] = _mm_unpackhi_epi64(ab, cd); r[2] = _mm_unpacklo_epi64(AB, CD); r[3] = _mm_unpackhi_epi64(AB, CD);
            for (k = 0; k < 4; k++) {
                size_t at = done + 64 * (size_t)k + 4 * (size_t)i;
                _mm_storeu_si128((__m128i *)(void *)(out + at), _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)(in + at)), r[k]));
            }
        }
        s[12] += 4;
    }
    return done;
}
PK_TARGET("avx2") static size_t pk_chacha_avx2(uint32_t *s, const uint8_t *in, uint8_t *out, size_t len) {
    const __m256i r16 = _mm256_setr_epi8(2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13,2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13);
    const __m256i r8 = _mm256_setr_epi8(3,0,1,2,7,4,5,6,11,8,9,10,15,12,13,14,3,0,1,2,7,4,5,6,11,8,9,10,15,12,13,14);
    size_t done = 0;
    int i;
    for (; len - done >= 512; done += 512) {
        __m256i v[16], o[16];
        for (i = 0; i < 16; i++) o[i] = _mm256_set1_epi32((int)s[i]);
        o[12] = _mm256_add_epi32(o[12], _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
        for (i = 0; i < 16; i++) v[i] = o[i];
#define PK_ROL8(x, n) _mm256_or_si256(_mm256_slli_epi32(x, n), _mm256_srli_epi32(x, 32 - n))
#define PK_QUARTER8(a, b, c, d) \
        a = _mm256_add_epi32(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), r16); c = _mm256_add_epi32(c, d); b = _mm256_xor_si256(b, c); b = PK_ROL8(b, 12); \
        a = _mm256_add_epi32(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), r8); c = _mm256_add_epi32(c, d); b = _mm256_xor_si256(b, c); b = PK_ROL8(b, 7)
        PK_LANES(PK_QUARTER8)
        for (i = 0; i < 16; i += 8) {
            __m256i t[8], r[8];
            int k;
            for (k = 0; k < 8; k += 4) {
                __m256i a = _mm256_add_epi32(v[i + k], o[i + k]), b = _mm256_add_epi32(v[i + k + 1], o[i + k + 1]);
                __m256i c = _mm256_add_epi32(v[i + k + 2], o[i + k + 2]), d = _mm256_add_epi32(v[i + k + 3], o[i + k + 3]);
                __m256i ab = _mm256_unpacklo_epi32(a, b), AB = _mm256_unpackhi_epi32(a, b), cd = _mm256_unpacklo_epi32(c, d), CD = _mm256_unpackhi_epi32(c, d);
                t[k] = _mm256_unpacklo_epi64(ab, cd); t[k + 1] = _mm256_unpackhi_epi64(ab, cd);
                t[k + 2] = _mm256_unpacklo_epi64(AB, CD); t[k + 3] = _mm256_unpackhi_epi64(AB, CD);
            }
            for (k = 0; k < 4; k++) { r[k] = _mm256_permute2x128_si256(t[k], t[k + 4], 0x20); r[k + 4] = _mm256_permute2x128_si256(t[k], t[k + 4], 0x31); }
            for (k = 0; k < 8; k++) {
                size_t at = done + 64 * (size_t)k + 4 * (size_t)i;
                _mm256_storeu_si256((__m256i *)(void *)(out + at), _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(const void *)(in + at)), r[k]));
            }
        }
        s[12] += 8;
    }
    return done;
}
#elif defined(PK_ARM)
static size_t pk_chacha_neon(uint32_t *s, const uint8_t *in, uint8_t *out, size_t len) {
    static const uint32_t steps[4] = {0, 1, 2, 3};
    size_t done = 0;
    int i;
    for (; len - done >= 256; done += 256) {
        uint32x4_t v[16], o[16];
        for (i = 0; i < 16; i++) o[i] = vdupq_n_u32(s[i]);
        o[12] = vaddq_u32(o[12], vld1q_u32(steps));
        for (i = 0; i < 16; i++) v[i] = o[i];
#define PK_ROLN(x, n) vorrq_u32(vshlq_n_u32(x, n), vshrq_n_u32(x, 32 - n))
#define PK_QUARTERN(a, b, c, d) \
        a = vaddq_u32(a, b); d = veorq_u32(d, a); d = PK_ROLN(d, 16); c = vaddq_u32(c, d); b = veorq_u32(b, c); b = PK_ROLN(b, 12); \
        a = vaddq_u32(a, b); d = veorq_u32(d, a); d = PK_ROLN(d, 8); c = vaddq_u32(c, d); b = veorq_u32(b, c); b = PK_ROLN(b, 7)
        PK_LANES(PK_QUARTERN)
        for (i = 0; i < 16; i += 4) {
            uint32_t w[4][4];
            int k, j;
            for (j = 0; j < 4; j++) vst1q_u32(w[j], vaddq_u32(v[i + j], o[i + j]));
            for (k = 0; k < 4; k++) {
                size_t at = done + 64 * (size_t)k + 4 * (size_t)i;
                uint32_t r[4];
                for (j = 0; j < 4; j++) r[j] = w[j][k];
                vst1q_u8(out + at, veorq_u8(vld1q_u8(in + at), vreinterpretq_u8_u32(vld1q_u32(r))));
            }
        }
        s[12] += 4;
    }
    return done;
}
#endif

static void pk_chacha20(const uint8_t *key, uint32_t counter, const uint8_t *nonce, const uint8_t *in, uint8_t *out, size_t len) {
    uint32_t s[16], x[16];
    size_t n;
    int i;
    pk_chacha_start(s, key, counter, nonce);
#ifdef PK_X86
    if (len >= 512 && pk_has() & PK_HAS_AVX2) { n = pk_chacha_avx2(s, in, out, len); in += n; out += n; len -= n; }
    if (len >= 256) { n = pk_chacha_sse2(s, in, out, len); in += n; out += n; len -= n; }
#elif defined(PK_ARM)
    if (len >= 256) { n = pk_chacha_neon(s, in, out, len); in += n; out += n; len -= n; }
#endif
    while (len) {
        uint8_t block[64];
        memcpy(x, s, sizeof x);
        pk_chacha_rounds(x);
        for (i = 0; i < 16; i++) pk_put_le32(block + 4 * i, x[i] + s[i]);
        n = len < 64 ? len : 64;
        for (i = 0; i < (int)n; i++) out[i] = in[i] ^ block[i];
        in += n; out += n; len -= n;
        s[12]++;
        if (!len) pk_wipe(block, sizeof block);
    }
    pk_wipe(s, sizeof s);
    pk_wipe(x, sizeof x);
}
/* (a key of its own, from the key & the first 16 bytes of a longer nonce) */
static void pk_hchacha20(uint8_t out[32], const uint8_t *key, const uint8_t *nonce) {
    uint32_t x[16];
    int i;
    pk_chacha_start(x, key, pk_le32(nonce), nonce + 4);
    pk_chacha_rounds(x);
    for (i = 0; i < 4; i++) { pk_put_le32(out + 4 * i, x[i]); pk_put_le32(out + 16 + 4 * i, x[12 + i]); }
    pk_wipe(x, sizeof x);
}

/* ---- Poly1305: 130 bits, in 44 + 44 + 42 ---- */

typedef struct { uint64_t r[3], h[3], pad[2]; } pk_poly;
#define PK_M44 0xFFFFFFFFFFFull
#define PK_M42 0x3FFFFFFFFFFull
static void pk_poly_init(pk_poly *p, const uint8_t key[32]) {
    uint64_t a = pk_le64(key), b = pk_le64(key + 8);
    p->r[0] = a & 0xFFC0FFFFFFFull;
    p->r[1] = (a >> 44 | b << 20) & 0xFFFFFC0FFFFull;
    p->r[2] = b >> 24 & 0x00FFFFFFC0Full;
    p->h[0] = p->h[1] = p->h[2] = 0;
    p->pad[0] = pk_le64(key + 16);
    p->pad[1] = pk_le64(key + 24);
}
/* (whole blocks) */
static void pk_poly_blocks(pk_poly *p, const uint8_t *m, size_t len) {
    uint64_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], s1 = r1 * 20, s2 = r2 * 20, c;
    for (; len >= 16; m += 16, len -= 16) {
        uint64_t a = pk_le64(m), b = pk_le64(m + 8);
        pk_u128 d0, d1, d2;
        h0 += a & PK_M44;
        h1 += (a >> 44 | b << 20) & PK_M44;
        h2 += b >> 24 | (uint64_t)1 << 40;
        d0 = PK_ADD(PK_ADD(PK_MUL(h0, r0), PK_MUL(h1, s2)), PK_MUL(h2, s1));
        d1 = PK_ADD(PK_ADD(PK_MUL(h0, r1), PK_MUL(h1, r0)), PK_MUL(h2, s2));
        d2 = PK_ADD(PK_ADD(PK_MUL(h0, r2), PK_MUL(h1, r1)), PK_MUL(h2, r0));
        c = PK_SHIFT(d0, 44); h0 = PK_LOW(d0) & PK_M44;
        d1 = PK_ADD64(d1, c); c = PK_SHIFT(d1, 44); h1 = PK_LOW(d1) & PK_M44;
        d2 = PK_ADD64(d2, c); c = PK_SHIFT(d2, 42); h2 = PK_LOW(d2) & PK_M42;
        h0 += c * 5; c = h0 >> 44; h0 &= PK_M44; h1 += c;
    }
    p->h[0] = h0; p->h[1] = h1; p->h[2] = h2;
}
/* (then zeros, up to a whole one) */
static void pk_poly_padded(pk_poly *p, const uint8_t *m, size_t len) {
    size_t whole = len & ~(size_t)15;
    if (whole) pk_poly_blocks(p, m, whole);
    if (len > whole) { uint8_t last[16] = {0}; memcpy(last, m + whole, len - whole); pk_poly_blocks(p, last, 16); }
}
static void pk_poly_final(pk_poly *p, uint8_t tag[16]) {
    uint64_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], g0, g1, g2, c, mask;
    int i;
    for (i = 0; i < 2; i++) {
        c = h1 >> 44; h1 &= PK_M44; h2 += c; c = h2 >> 42; h2 &= PK_M42; h0 += c * 5; c = h0 >> 44; h0 &= PK_M44; h1 += c;
    }
    /* (minus p - if it's not less than that already) */
    g0 = h0 + 5; c = g0 >> 44; g0 &= PK_M44;
    g1 = h1 + c; c = g1 >> 44; g1 &= PK_M44;
    g2 = h2 + c - ((uint64_t)1 << 42);
    mask = (g2 >> 63) - 1;
    h0 = (h0 & ~mask) | (g0 & mask); h1 = (h1 & ~mask) | (g1 & mask); h2 = (h2 & ~mask) | (g2 & mask);
    g0 = h0 | h1 << 44;
    g1 = h1 >> 20 | h2 << 24;
    c = g0 + p->pad[0];
    g1 += p->pad[1] + (c < g0);
    pk_put_le64(tag, c);
    pk_put_le64(tag + 8, g1);
    pk_wipe(p, sizeof *p);
}

/* ---- AES: encryption only (that's all GCM needs) ---- */

typedef struct { uint8_t keys[15 * 16]; int rounds; } pk_aes;

/* Without the CPU's help: bitsliced. 64 bytes (4 blocks) at a time: each bit of theirs in a word
 * of its own - & a circuit for the S-box (Boyar & Peralta's), instead of a table: how long it takes
 * says nothing about what's in there */
static void pk_aes_transpose(uint64_t *q) {
    int i;
    uint64_t t;
#define PK_SWAP(a, b, mask, n) t = (a >> n ^ b) & mask; b ^= t; a ^= t << n
    /* (each byte: its bits, across 8 words) */
    for (i = 0; i < 8; i += 2) { PK_SWAP(q[i], q[i + 1], 0x5555555555555555ull, 1); }
    for (i = 0; i < 8; i += (i & 1) ? 3 : 1) { PK_SWAP(q[i], q[i + 2], 0x3333333333333333ull, 2); }
    for (i = 0; i < 4; i++) { PK_SWAP(q[i], q[i + 4], 0x0F0F0F0F0F0F0F0Full, 4); }
}
static void pk_aes_sbox(uint64_t *q) {
    uint64_t x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4], x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];
    uint64_t y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, y15, y16, y17, y18, y19, y20, y21;
    uint64_t z0, z1, z2, z3, z4, z5, z6, z7, z8, z9, z10, z11, z12, z13, z14, z15, z16, z17;
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16, t17, t18, t19, t20, t21, t22, t23, t24, t25, t26, t27, t28, t29, t30, t31, t32, t33;
    uint64_t t34, t35, t36, t37, t38, t39, t40, t41, t42, t43, t44, t45, t46, t47, t48, t49, t50, t51, t52, t53, t54, t55, t56, t57, t58, t59, t60, t61, t62, t63, t64, t65, t66, t67;
    uint64_t s0, s1, s2, s3, s4, s5, s6, s7;
    y14 = x3 ^ x5; y13 = x0 ^ x6; y9 = x0 ^ x3; y8 = x0 ^ x5; t0 = x1 ^ x2; y1 = t0 ^ x7; y4 = y1 ^ x3; y12 = y13 ^ y14; y2 = y1 ^ x0; y5 = y1 ^ x6; y3 = y5 ^ y8;
    t1 = x4 ^ y12; y15 = t1 ^ x5; y20 = t1 ^ x1; y6 = y15 ^ x7; y10 = y15 ^ t0; y11 = y20 ^ y9; y7 = x7 ^ y11; y17 = y10 ^ y11; y19 = y10 ^ y8; y16 = t0 ^ y11; y21 = y13 ^ y16; y18 = x0 ^ y16;
    t2 = y12 & y15; t3 = y3 & y6; t4 = t3 ^ t2; t5 = y4 & x7; t6 = t5 ^ t2; t7 = y13 & y16; t8 = y5 & y1; t9 = t8 ^ t7; t10 = y2 & y7; t11 = t10 ^ t7; t12 = y9 & y11;
    t13 = y14 & y17; t14 = t13 ^ t12; t15 = y8 & y10; t16 = t15 ^ t12; t17 = t4 ^ t14; t18 = t6 ^ t16; t19 = t9 ^ t14; t20 = t11 ^ t16; t21 = t17 ^ y20; t22 = t18 ^ y19; t23 = t19 ^ y21; t24 = t20 ^ y18;
    t25 = t21 ^ t22; t26 = t21 & t23; t27 = t24 ^ t26; t28 = t25 & t27; t29 = t28 ^ t22; t30 = t23 ^ t24; t31 = t22 ^ t26; t32 = t31 & t30; t33 = t32 ^ t24; t34 = t23 ^ t33; t35 = t27 ^ t33;
    t36 = t24 & t35; t37 = t36 ^ t34; t38 = t27 ^ t36; t39 = t29 & t38; t40 = t25 ^ t39; t41 = t40 ^ t37; t42 = t29 ^ t33; t43 = t29 ^ t40; t44 = t33 ^ t37; t45 = t42 ^ t41;
    z0 = t44 & y15; z1 = t37 & y6; z2 = t33 & x7; z3 = t43 & y16; z4 = t40 & y1; z5 = t29 & y7; z6 = t42 & y11; z7 = t45 & y17; z8 = t41 & y10;
    z9 = t44 & y12; z10 = t37 & y3; z11 = t33 & y4; z12 = t43 & y13; z13 = t40 & y5; z14 = t29 & y2; z15 = t42 & y9; z16 = t45 & y14; z17 = t41 & y8;
    t46 = z15 ^ z16; t47 = z10 ^ z11; t48 = z5 ^ z13; t49 = z9 ^ z10; t50 = z2 ^ z12; t51 = z2 ^ z5; t52 = z7 ^ z8; t53 = z0 ^ z3; t54 = z6 ^ z7; t55 = z16 ^ z17; t56 = z12 ^ t48; t57 = t50 ^ t53;
    t58 = z4 ^ t46; t59 = z3 ^ t54; t60 = t46 ^ t57; t61 = z14 ^ t57; t62 = t52 ^ t58; t63 = t49 ^ t58; t64 = z4 ^ t59; t65 = t61 ^ t62; t66 = z1 ^ t63;
    s0 = t59 ^ t63; s6 = t56 ^ ~t62; s7 = t48 ^ ~t60; t67 = t64 ^ t65; s3 = t53 ^ t66; s4 = t51 ^ t66; s5 = t47 ^ t65; s1 = t64 ^ ~s3; s2 = t55 ^ ~t67;
    q[7] = s0; q[6] = s1; q[5] = s2; q[4] = s3; q[3] = s4; q[2] = s5; q[1] = s6; q[0] = s7;
}
/* (in q[k], byte i of the 64 is at bits i/8*... - see pk_aes_load) */
static void pk_aes_load(uint64_t *q, const uint8_t *in) {
    int i, k;
    /* (word k: bytes k, k + 8, k + 16... - so that, once transposed, bit k of every byte is in q[k]: byte i at bit (i%8) + 8 (i/8)) */
    for (k = 0; k < 8; k++) for (q[k] = 0, i = 0; i < 8; i++) q[k] |= (uint64_t)in[k + 8 * i] << (8 * i);
    pk_aes_transpose(q);
}
static void pk_aes_store(uint8_t *out, uint64_t *q) {
    int i, k;
    pk_aes_transpose(q);
    for (k = 0; k < 8; k++) for (i = 0; i < 8; i++) out[k + 8 * i] = (uint8_t)(q[k] >> (8 * i));
}
/* (each block: 16 bits of each word - 4 for each column) */
PK_INLINE uint64_t pk_aes_rows(uint64_t x) {
    uint64_t r1 = x & 0x2222222222222222ull, r2 = x & 0x4444444444444444ull, r3 = x & 0x8888888888888888ull;
    return (x & 0x1111111111111111ull) |
           ((r1 >> 4 & 0x0FFF0FFF0FFF0FFFull) | (r1 << 12 & 0xF000F000F000F000ull)) |
           ((r2 >> 8 & 0x00FF00FF00FF00FFull) | (r2 << 8 & 0xFF00FF00FF00FF00ull)) |
           ((r3 >> 12 & 0x000F000F000F000Full) | (r3 << 4 & 0xFFF0FFF0FFF0FFF0ull));
}
PK_INLINE uint64_t pk_aes_down(uint64_t x) { return (x >> 1 & 0x7777777777777777ull) | (x << 3 & 0x8888888888888888ull); }
PK_INLINE uint64_t pk_aes_down2(uint64_t x) { return (x >> 2 & 0x3333333333333333ull) | (x << 2 & 0xCCCCCCCCCCCCCCCCull); }
static void pk_aes_mix(uint64_t *q) {
    uint64_t n[8], up[8];
    int k;
    for (k = 0; k < 8; k++) { n[k] = pk_aes_down(q[k]); up[k] = q[k] ^ n[k]; }         /* (a ^ b) */
    for (k = 7; k >= 0; k--) {
        /* 2 (a ^ b) ^ b ^ c ^ d */
        uint64_t twice = k ? up[k - 1] : 0;
        if (k == 0 || k == 1 || k == 3 || k == 4) twice ^= up[7];
        q[k] = twice ^ n[k] ^ pk_aes_down2(up[k]);
    }
}
static void pk_aes_key(pk_aes *a, const uint8_t *key, size_t klen) {
    int words = (int)klen / 4, i, total;
    uint8_t rcon = 1, *w = a->keys;
    a->rounds = words + 6;
    total = 4 * (a->rounds + 1);
    memcpy(w, key, klen);
    for (i = words; i < total; i++) {
        uint8_t t[4];
        int k;
        memcpy(t, w + 4 * (i - 1), 4);
        if (i % words == 0 || (words > 6 && i % words == 4)) {
            uint8_t block[64] = {0};
            uint64_t q[8];
            if (i % words == 0) { uint8_t first = t[0]; t[0] = t[1]; t[1] = t[2]; t[2] = t[3]; t[3] = first; }
            memcpy(block, t, 4);
            pk_aes_load(q, block);
            pk_aes_sbox(q);
            pk_aes_store(block, q);
            memcpy(t, block, 4);
            if (i % words == 0) { t[0] ^= rcon; rcon = (uint8_t)(rcon << 1 ^ (rcon >> 7) * 0x1B); }
            pk_wipe(block, sizeof block);
            pk_wipe(q, sizeof q);
        }
        for (k = 0; k < 4; k++) w[4 * i + k] = w[4 * (i - words) + k] ^ t[k];
    }
}
/* (each round's key, 4 times over - sliced) */
static void pk_aes_slice(const pk_aes *a, uint64_t (*to)[8]) {
    int i, k;
    uint8_t four[64];
    for (i = 0; i <= a->rounds; i++) {
        for (k = 0; k < 4; k++) memcpy(four + 16 * k, a->keys + 16 * i, 16);
        pk_aes_load(to[i], four);
    }
    pk_wipe(four, sizeof four);
}
static void pk_aes_4(const uint64_t (*keys)[8], int rounds, uint8_t *blocks) {
    uint64_t q[8];
    int i, k;
    pk_aes_load(q, blocks);
    for (k = 0; k < 8; k++) q[k] ^= keys[0][k];
    for (i = 1; i <= rounds; i++) {
        pk_aes_sbox(q);
        for (k = 0; k < 8; k++) q[k] = pk_aes_rows(q[k]);
        if (i < rounds) pk_aes_mix(q);
        for (k = 0; k < 8; k++) q[k] ^= keys[i][k];
    }
    pk_aes_store(blocks, q);
}

/* ---- GCM ---- */

typedef struct {
    pk_aes aes;
    uint8_t h[8][16];       /* (with the CPU's help: H's powers)             */
    uint64_t h0, h1;        /* (without)                                     */
    uint8_t y[16];
    int fast;
} pk_gcm;

/* without the CPU's help: carry-less products, out of ordinary ones - with holes between the bits, for
 * the carries to fall into (as in BearSSL) */
PK_INLINE uint64_t pk_clmul(uint64_t x, uint64_t y) {
    const uint64_t m = 0x1111111111111111ull;
    uint64_t x0 = x & m, x1 = x & m << 1, x2 = x & m << 2, x3 = x & m << 3, y0 = y & m, y1 = y & m << 1, y2 = y & m << 2, y3 = y & m << 3;
    return (((x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)) & m) | (((x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)) & m << 1) |
           (((x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)) & m << 2) | (((x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)) & m << 3);
}
static uint64_t pk_reverse(uint64_t x) {
    x = (x & 0x5555555555555555ull) << 1 | (x >> 1 & 0x5555555555555555ull);
    x = (x & 0x3333333333333333ull) << 2 | (x >> 2 & 0x3333333333333333ull);
    x = (x & 0x0F0F0F0F0F0F0F0Full) << 4 | (x >> 4 & 0x0F0F0F0F0F0F0F0Full);
    x = (x & 0x00FF00FF00FF00FFull) << 8 | (x >> 8 & 0x00FF00FF00FF00FFull);
    x = (x & 0x0000FFFF0000FFFFull) << 16 | (x >> 16 & 0x0000FFFF0000FFFFull);
    return x << 32 | x >> 32;
}
static void pk_ghash_plain(pk_gcm *g, const uint8_t *p, size_t count) {
    uint64_t y1 = pk_be64(g->y), y0 = pk_be64(g->y + 8), h0 = g->h0, h1 = g->h1, h2 = h0 ^ h1;
    uint64_t h0r = pk_reverse(h0), h1r = pk_reverse(h1), h2r = h0r ^ h1r;
    for (; count--; p += 16) {
        uint64_t y0r, y1r, y2, y2r, z0, z1, z2, z0h, z1h, z2h, v0, v1, v2, v3;
        y1 ^= pk_be64(p);
        y0 ^= pk_be64(p + 8);
        y0r = pk_reverse(y0); y1r = pk_reverse(y1); y2 = y0 ^ y1; y2r = y0r ^ y1r;
        z0 = pk_clmul(y0, h0); z1 = pk_clmul(y1, h1); z2 = pk_clmul(y2, h2);
        z0h = pk_clmul(y0r, h0r); z1h = pk_clmul(y1r, h1r); z2h = pk_clmul(y2r, h2r);
        z2 ^= z0 ^ z1; z2h ^= z0h ^ z1h;
        z0h = pk_reverse(z0h) >> 1; z1h = pk_reverse(z1h) >> 1; z2h = pk_reverse(z2h) >> 1;
        v0 = z0; v1 = z0h ^ z2; v2 = z1 ^ z2h; v3 = z1h;
        v3 = v3 << 1 | v2 >> 63; v2 = v2 << 1 | v1 >> 63; v1 = v1 << 1 | v0 >> 63; v0 = v0 << 1;
        v2 ^= v0 ^ v0 >> 1 ^ v0 >> 2 ^ v0 >> 7; v1 ^= v0 << 63 ^ v0 << 62 ^ v0 << 57;
        v3 ^= v1 ^ v1 >> 1 ^ v1 >> 2 ^ v1 >> 7; v2 ^= v1 << 63 ^ v1 << 62 ^ v1 << 57;
        y0 = v2; y1 = v3;
    }
    pk_put_be64(g->y, y1);
    pk_put_be64(g->y + 8, y0);
}

/* with it. Each block, the bits of every byte reversed: then, bit i is just x^i - & the product, an ordinary one */
#ifdef PK_X86
#define PK_AES_TARGET PK_TARGET("aes,pclmul,ssse3,sse4.1")
#define PK_LOAD(p) _mm_loadu_si128((const __m128i *)(const void *)(p))
#define PK_STORE(p, x) _mm_storeu_si128((__m128i *)(void *)(p), x)
typedef __m128i pk_vec;
#define PK_VXOR _mm_xor_si128
#define PK_COUNT(x, c) _mm_insert_epi32(x, (int)(c), 3)
PK_AES_TARGET PK_INLINE __m128i pk_bits(__m128i x) {
    const __m128i low = _mm_set1_epi8(15), a = _mm_setr_epi8(0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15);
    const __m128i b = _mm_slli_epi16(a, 4);
    return _mm_or_si128(_mm_shuffle_epi8(b, _mm_and_si128(x, low)), _mm_shuffle_epi8(a, _mm_and_si128(_mm_srli_epi16(x, 4), low)));
}
/* lo, mid, hi ^= a * b */
#define PK_PRODUCT(lo, mid, hi, a, b) \
    lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(a, b, 0x00)); hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(a, b, 0x11)); \
    mid = _mm_xor_si128(mid, _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x01), _mm_clmulepi64_si128(a, b, 0x10)))
/* (x^128 = x^7 + x^2 + x + 1) */
PK_AES_TARGET PK_INLINE __m128i pk_reduce(__m128i lo, __m128i mid, __m128i hi) {
    const __m128i poly = _mm_set_epi64x(0, 0x87);
    __m128i t;
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    t = _mm_clmulepi64_si128(hi, poly, 0x01);           /* (its higher half: 64 to 71 bits further) */
    lo = _mm_xor_si128(lo, _mm_slli_si128(t, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(t, 8));
    return _mm_xor_si128(lo, _mm_clmulepi64_si128(hi, poly, 0x00));
}
#define PK_ZERO _mm_setzero_si128()
#endif
#ifdef PK_ARM
#define PK_AES_TARGET PK_ARM_TARGET
#define PK_LOAD(p) vld1q_u8((const uint8_t *)(p))
#define PK_STORE(p, x) vst1q_u8((uint8_t *)(p), x)
typedef uint8x16_t pk_vec;
#define PK_VXOR veorq_u8
#define PK_COUNT(x, c) vreinterpretq_u8_u32(vsetq_lane_u32(c, vreinterpretq_u32_u8(x), 3))
#define pk_bits vrbitq_u8
PK_AES_TARGET PK_INLINE uint8x16_t pk_pmull(uint8x16_t a, int i, uint8x16_t b, int j) {
    uint64_t x[2], y[2];
    vst1q_u64(x, vreinterpretq_u64_u8(a));
    vst1q_u64(y, vreinterpretq_u64_u8(b));
    return vreinterpretq_u8_p128(vmull_p64((poly64_t)x[i], (poly64_t)y[j]));
}
#define PK_PRODUCT(lo, mid, hi, a, b) \
    lo = veorq_u8(lo, pk_pmull(a, 0, b, 0)); hi = veorq_u8(hi, pk_pmull(a, 1, b, 1)); \
    mid = veorq_u8(mid, veorq_u8(pk_pmull(a, 0, b, 1), pk_pmull(a, 1, b, 0)))
PK_AES_TARGET PK_INLINE uint8x16_t pk_reduce(uint8x16_t lo, uint8x16_t mid, uint8x16_t hi) {
    const uint8x16_t none = vdupq_n_u8(0), poly = vsetq_lane_u8(0x87, none, 0);
    uint8x16_t t;
    lo = veorq_u8(lo, vextq_u8(none, mid, 8));
    hi = veorq_u8(hi, vextq_u8(mid, none, 8));
    t = pk_pmull(hi, 1, poly, 0);
    lo = veorq_u8(lo, vextq_u8(none, t, 8));
    hi = veorq_u8(hi, vextq_u8(t, none, 8));
    return veorq_u8(lo, pk_pmull(hi, 0, poly, 0));
}
#define PK_ZERO vdupq_n_u8(0)
#endif

#ifdef PK_AES_TARGET
PK_AES_TARGET static void pk_ghash_powers(pk_gcm *g, const uint8_t h[16]) {
    pk_vec first = pk_bits(PK_LOAD(h)), p = first;
    int i;
    PK_STORE(g->h[0], p);
    for (i = 1; i < 8; i++) {
        pk_vec lo = PK_ZERO, mid = PK_ZERO, hi = PK_ZERO;
        PK_PRODUCT(lo, mid, hi, p, first);
        p = pk_reduce(lo, mid, hi);
        PK_STORE(g->h[i], p);
    }
}
PK_AES_TARGET static void pk_ghash_fast(pk_gcm *g, const uint8_t *p, size_t count) {
    pk_vec y = pk_bits(PK_LOAD(g->y));
    while (count) {
        /* (8 at a time, one reduction) */
        size_t n = count < 8 ? count : 8, i;
        pk_vec lo = PK_ZERO, mid = PK_ZERO, hi = PK_ZERO;
        for (i = 0; i < n; i++, p += 16) {
            pk_vec x = pk_bits(PK_LOAD(p)), k = PK_LOAD(g->h[n - 1 - i]);
            if (!i) x = PK_VXOR(x, y);
            PK_PRODUCT(lo, mid, hi, x, k);
        }
        y = pk_reduce(lo, mid, hi);
        count -= n;
    }
    PK_STORE(g->y, pk_bits(y));
}
/* (whole blocks) */
PK_AES_TARGET static void pk_ctr_fast(const pk_aes *a, uint8_t *counter, const uint8_t *in, uint8_t *out, size_t count) {
    pk_vec k[15];
    uint32_t c = pk_be32(counter + 12);
    int r, rounds = a->rounds;
    pk_vec start = PK_LOAD(counter);
    size_t i;
    for (r = 0; r <= rounds; r++) k[r] = PK_LOAD(a->keys + 16 * r);
    while (count) {
        size_t n = count < 8 ? count : 8;
        pk_vec b[8];
        for (i = 0; i < 8; i++) b[i] = PK_COUNT(start, pk_swap32(c + (uint32_t)i));
#define PK_ALL_8(f, r) f(b[0], r); f(b[1], r); f(b[2], r); f(b[3], r); f(b[4], r); f(b[5], r); f(b[6], r); f(b[7], r)
#ifdef PK_X86
#define PK_AES_FIRST(x, r) x = _mm_xor_si128(x, k[r])
#define PK_AES_ROUND(x, r) x = _mm_aesenc_si128(x, k[r])
#define PK_AES_LAST(x, r)  x = _mm_aesenclast_si128(x, k[r])
        PK_ALL_8(PK_AES_FIRST, 0);
        for (r = 1; r < rounds; r++) { PK_ALL_8(PK_AES_ROUND, r); }
        PK_ALL_8(PK_AES_LAST, rounds);
#else
#define PK_AES_ROUND(x, r) x = vaesmcq_u8(vaeseq_u8(x, k[r]))
#define PK_AES_LAST(x, r)  x = veorq_u8(vaeseq_u8(x, k[r - 1]), k[r])
        for (r = 0; r < rounds - 1; r++) { PK_ALL_8(PK_AES_ROUND, r); }
        PK_ALL_8(PK_AES_LAST, rounds);
#endif
        if (n == 8) for (i = 0; i < 8; i++) PK_STORE(out + 16 * i, PK_VXOR(PK_LOAD(in + 16 * i), b[i]));
        else for (i = 0; i < n; i++) PK_STORE(out + 16 * i, PK_VXOR(PK_LOAD(in + 16 * i), b[i]));
        in += 16 * n;
        out += 16 * n;
        c += (uint32_t)n;
        count -= n;
    }
    pk_put_be32(counter + 12, c);
}
#endif

static void pk_ghash(pk_gcm *g, const uint8_t *p, size_t len) {
    size_t whole = len / 16;
    uint8_t last[16] = {0};
    if (whole) {
#ifdef PK_AES_TARGET
        if (g->fast) pk_ghash_fast(g, p, whole); else
#endif
        pk_ghash_plain(g, p, whole);
    }
    if (len % 16 == 0) return;
    memcpy(last, p + whole * 16, len % 16);
    pk_ghash(g, last, 16);
}
static void pk_ctr(const pk_gcm *g, uint8_t *counter, const uint8_t *in, uint8_t *out, size_t len) {
    size_t i, n;
#ifdef PK_AES_TARGET
    if (g->fast) {
        uint8_t last[16] = {0};
        pk_ctr_fast(&g->aes, counter, in, out, len / 16);
        n = len % 16;
        if (!n) return;
        in += len - n; out += len - n;
        memcpy(last, in, n);
        pk_ctr_fast(&g->aes, counter, last, last, 1);
        memcpy(out, last, n);
        return;
    }
#endif
    if (len) {
        uint64_t keys[15][8];
        uint8_t blocks[64];
        uint32_t c = pk_be32(counter + 12);
        pk_aes_slice(&g->aes, keys);
        while (len) {
            for (i = 0; i < 4; i++) { memcpy(blocks + 16 * i, counter, 12); pk_put_be32(blocks + 16 * i + 12, c + (uint32_t)i); }
            pk_aes_4((const uint64_t (*)[8])keys, g->aes.rounds, blocks);
            n = len < 64 ? len : 64;
            for (i = 0; i < n; i++) out[i] = in[i] ^ blocks[i];
            in += n; out += n; len -= n;
            c += (uint32_t)(n + 15) / 16;
        }
        pk_put_be32(counter + 12, c);
        pk_wipe(keys, sizeof keys);
        pk_wipe(blocks, sizeof blocks);
    }
}
static void pk_gcm_init(pk_gcm *g, const uint8_t *key, size_t klen, const uint8_t *nonce, size_t nlen, uint8_t counter[16], uint8_t mask[16]) {
    uint8_t h[16], zero[16] = {0}, none[16] = {0};
    memset(g, 0, sizeof *g);
#ifdef PK_AES_TARGET
    g->fast = (pk_has() & PK_HAS_AES) != 0;
#endif
    pk_aes_key(&g->aes, key, klen);
    pk_ctr(g, none, zero, h, 16);
#ifdef PK_AES_TARGET
    if (g->fast) pk_ghash_powers(g, h);
#endif
    g->h1 = pk_be64(h);
    g->h0 = pk_be64(h + 8);
    if (nlen == 12) { memcpy(counter, nonce, 12); pk_put_be32(counter + 12, 1); }
    else {
        uint8_t size[16] = {0};
        pk_ghash(g, nonce, nlen);
        pk_put_be64(size + 8, (uint64_t)nlen * 8);
        pk_ghash(g, size, 16);
        memcpy(counter, g->y, 16);
        memset(g->y, 0, 16);
    }
    pk_ctr(g, counter, zero, mask, 16);
    pk_wipe(h, sizeof h);
}

/* ---- all of the ciphers ---- */

static int pk_crypt(pk_cipher c, const uint8_t *key, size_t klen, const uint8_t *nonce, size_t nlen, const uint8_t *ad, size_t alen,
                    const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag, int opening) {
    uint8_t size[16], wanted[16];
    int fine = 1;
    if (c == PK_AES_GCM) {
        pk_gcm g;
        uint8_t counter[16], mask[16];
        int i;
        if ((klen != 16 && klen != 24 && klen != 32) || !nlen || (uint64_t)len > 0xFFFFFFFE0ull) return 0;
        pk_gcm_init(&g, key, klen, nonce, nlen, counter, mask);
        if (alen) pk_ghash(&g, ad, alen);
        /* (a bit at a time, while it's still in the cache) */
        if (opening) { if (len) pk_ghash(&g, in, len); }
        else {
            size_t at, n;
            for (at = 0; at < len; at += n) {
                n = len - at < 4096 ? len - at : 4096;
                pk_ctr(&g, counter, in + at, out + at, n);
                pk_ghash(&g, out + at, n);
            }
        }
        pk_put_be64(size, (uint64_t)alen * 8);
        pk_put_be64(size + 8, (uint64_t)len * 8);
        pk_ghash(&g, size, 16);
        for (i = 0; i < 16; i++) wanted[i] = g.y[i] ^ mask[i];
        if (opening) {
            fine = pk_equal(wanted, tag, 16);
            if (fine && len) pk_ctr(&g, counter, in, out, len);
        }
        pk_wipe(&g, sizeof g);
        pk_wipe(mask, sizeof mask);
    } else {
        uint8_t sub[32], short_nonce[12] = {0}, one[64] = {0};
        pk_poly p;
        if (klen != 32 || nlen != (c == PK_XCHACHA20_POLY1305 ? 24u : 12u) || (uint64_t)len > 0x3FFFFFFFC0ull) return 0;
        if (c == PK_XCHACHA20_POLY1305) { pk_hchacha20(sub, key, nonce); memcpy(short_nonce + 4, nonce + 16, 8); }
        else { memcpy(sub, key, 32); memcpy(short_nonce, nonce, 12); }
        pk_chacha20(sub, 0, short_nonce, one, one, 64);
        pk_poly_init(&p, one);
        pk_poly_padded(&p, ad, alen);
        if (opening) pk_poly_padded(&p, in, len);
        else {
            size_t at, n;
            for (at = 0; at < len; at += n) {
                n = len - at < 4096 ? len - at : 4096;
                pk_chacha20(sub, (uint32_t)(1 + at / 64), short_nonce, in + at, out + at, n);
                pk_poly_padded(&p, out + at, n);
            }
        }
        pk_put_le64(size, alen);
        pk_put_le64(size + 8, len);
        pk_poly_blocks(&p, size, 16);
        pk_poly_final(&p, wanted);
        if (opening) {
            fine = pk_equal(wanted, tag, 16);
            if (fine) pk_chacha20(sub, 1, short_nonce, in, out, len);
        }
        pk_wipe(sub, sizeof sub);
        pk_wipe(one, sizeof one);
    }
    if (!opening) memcpy(tag, wanted, 16);
    else if (!fine && len) memset(out, 0, len);
    pk_wipe(wanted, sizeof wanted);
    return fine;
}
PK_DEF int pk_encrypt(pk_cipher c, const void *key, size_t klen, const void *nonce, size_t nlen, const void *ad, size_t alen,
                      const void *in, size_t len, uint8_t *out, uint8_t tag[PK_TAG]) {
    return pk_crypt(c, (const uint8_t *)key, klen, (const uint8_t *)nonce, nlen, (const uint8_t *)ad, alen, (const uint8_t *)in, len, out, tag, 0);
}
PK_DEF int pk_decrypt(pk_cipher c, const void *key, size_t klen, const void *nonce, size_t nlen, const void *ad, size_t alen,
                      const void *in, size_t len, const uint8_t tag[PK_TAG], uint8_t *out) {
    uint8_t t[16];
    memcpy(t, tag, 16);
    return pk_crypt(c, (const uint8_t *)key, klen, (const uint8_t *)nonce, nlen, (const uint8_t *)ad, alen, (const uint8_t *)in, len, out, t, 1);
}
PK_DEF size_t pk_seal(const uint8_t key[32], const void *in, size_t len, uint8_t *out) {
    if (len) memmove(out + 24, in, len);        /* (first of all: it may be the same place) */
    if (!pk_random(out, 24) || !pk_encrypt(PK_XCHACHA20_POLY1305, key, 32, out, 24, NULL, 0, out + 24, len, out + 24, out + 24 + len)) {
        pk_wipe(out, len + 24);
        return 0;
    }
    return len + PK_SEAL_EXTRA;
}
PK_DEF ptrdiff_t pk_open(const uint8_t key[32], const void *in, size_t len, uint8_t *out) {
    const uint8_t *p = (const uint8_t *)in;
    uint8_t nonce[24], tag[PK_TAG];
    if (len < PK_SEAL_EXTRA) return -1;
    len -= PK_SEAL_EXTRA;
    /* (it may be the same place, 24 bytes later: moved first - many blocks at once would step on what's not read yet) */
    memcpy(nonce, p, 24);
    memcpy(tag, p + 24 + len, PK_TAG);
    if (len) memmove(out, p + 24, len);
    return pk_decrypt(PK_XCHACHA20_POLY1305, key, 32, nonce, 24, NULL, 0, out, len, tag, out) ? (ptrdiff_t)len : -1;
}

/* ---- numbers modulo 2^255 - 19: 5 of 51 bits ---- */

typedef uint64_t pk_fe[5];
#define PK_M51 0x7FFFFFFFFFFFFull

PK_INLINE void pk_fe_copy(pk_fe r, const pk_fe a) { memcpy(r, a, sizeof(pk_fe)); }
PK_INLINE void pk_fe_small(pk_fe r, uint64_t x) { r[0] = x; r[1] = r[2] = r[3] = r[4] = 0; }
PK_INLINE void pk_fe_add(pk_fe r, const pk_fe a, const pk_fe b) { int i; for (i = 0; i < 5; i++) r[i] = a[i] + b[i]; }
PK_INLINE void pk_fe_carry(pk_fe r) {
    uint64_t c;
    c = r[0] >> 51; r[0] &= PK_M51; r[1] += c; c = r[1] >> 51; r[1] &= PK_M51; r[2] += c; c = r[2] >> 51; r[2] &= PK_M51; r[3] += c;
    c = r[3] >> 51; r[3] &= PK_M51; r[4] += c; c = r[4] >> 51; r[4] &= PK_M51; r[0] += c * 19;
}
/* (a - b + 8p: b can be up to 53 bits) */
PK_INLINE void pk_fe_sub(pk_fe r, const pk_fe a, const pk_fe b) {
    r[0] = a[0] + 0x3FFFFFFFFFFF68ull - b[0];
    r[1] = a[1] + 0x3FFFFFFFFFFFF8ull - b[1]; r[2] = a[2] + 0x3FFFFFFFFFFFF8ull - b[2];
    r[3] = a[3] + 0x3FFFFFFFFFFFF8ull - b[3]; r[4] = a[4] + 0x3FFFFFFFFFFFF8ull - b[4];
    pk_fe_carry(r);
}
#define PK_FE_FOLD(r, d0, d1, d2, d3, d4) do { \
    uint64_t c_; \
    c_ = PK_SHIFT(d0, 51); r[0] = PK_LOW(d0) & PK_M51; d1 = PK_ADD64(d1, c_); c_ = PK_SHIFT(d1, 51); r[1] = PK_LOW(d1) & PK_M51; \
    d2 = PK_ADD64(d2, c_); c_ = PK_SHIFT(d2, 51); r[2] = PK_LOW(d2) & PK_M51; d3 = PK_ADD64(d3, c_); c_ = PK_SHIFT(d3, 51); r[3] = PK_LOW(d3) & PK_M51; \
    d4 = PK_ADD64(d4, c_); c_ = PK_SHIFT(d4, 51); r[4] = PK_LOW(d4) & PK_M51; \
    r[0] += c_ * 19; c_ = r[0] >> 51; r[0] &= PK_M51; r[1] += c_; } while (0)
static void pk_fe_mul(pk_fe r, const pk_fe a, const pk_fe b) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3], b4 = b[4];
    uint64_t c1 = b1 * 19, c2 = b2 * 19, c3 = b3 * 19, c4 = b4 * 19;
    pk_u128 d0, d1, d2, d3, d4;
    d0 = PK_ADD(PK_ADD(PK_ADD(PK_ADD(PK_MUL(a0, b0), PK_MUL(a1, c4)), PK_MUL(a2, c3)), PK_MUL(a3, c2)), PK_MUL(a4, c1));
    d1 = PK_ADD(PK_ADD(PK_ADD(PK_ADD(PK_MUL(a0, b1), PK_MUL(a1, b0)), PK_MUL(a2, c4)), PK_MUL(a3, c3)), PK_MUL(a4, c2));
    d2 = PK_ADD(PK_ADD(PK_ADD(PK_ADD(PK_MUL(a0, b2), PK_MUL(a1, b1)), PK_MUL(a2, b0)), PK_MUL(a3, c4)), PK_MUL(a4, c3));
    d3 = PK_ADD(PK_ADD(PK_ADD(PK_ADD(PK_MUL(a0, b3), PK_MUL(a1, b2)), PK_MUL(a2, b1)), PK_MUL(a3, b0)), PK_MUL(a4, c4));
    d4 = PK_ADD(PK_ADD(PK_ADD(PK_ADD(PK_MUL(a0, b4), PK_MUL(a1, b3)), PK_MUL(a2, b2)), PK_MUL(a3, b1)), PK_MUL(a4, b0));
    PK_FE_FOLD(r, d0, d1, d2, d3, d4);
}
static void pk_fe_squares(pk_fe r, const pk_fe a, int n) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    while (n--) {
        uint64_t t0 = a0 * 2, t1 = a1 * 2, t2 = a2 * 2, n3 = a3 * 19, n4 = a4 * 19;
        pk_u128 d0, d1, d2, d3, d4;
        d0 = PK_ADD(PK_ADD(PK_MUL(a0, a0), PK_MUL(t1, n4)), PK_MUL(t2, n3));
        d1 = PK_ADD(PK_ADD(PK_MUL(t0, a1), PK_MUL(t2, n4)), PK_MUL(a3, n3));
        d2 = PK_ADD(PK_ADD(PK_MUL(t0, a2), PK_MUL(a1, a1)), PK_MUL(a3 * 2, n4));
        d3 = PK_ADD(PK_ADD(PK_MUL(t0, a3), PK_MUL(t1, a2)), PK_MUL(a4, n4));
        d4 = PK_ADD(PK_ADD(PK_MUL(t0, a4), PK_MUL(t1, a3)), PK_MUL(a2, a2));
        PK_FE_FOLD(r, d0, d1, d2, d3, d4);
        a0 = r[0]; a1 = r[1]; a2 = r[2]; a3 = r[3]; a4 = r[4];
    }
}
#define PK_FE_SQUARE(r, a) pk_fe_squares(r, a, 1)
static void pk_fe_load(pk_fe r, const uint8_t s[32]) {
    uint64_t a = pk_le64(s), b = pk_le64(s + 8), c = pk_le64(s + 16), d = pk_le64(s + 24);
    r[0] = a & PK_M51; r[1] = (a >> 51 | b << 13) & PK_M51; r[2] = (b >> 38 | c << 26) & PK_M51; r[3] = (c >> 25 | d << 39) & PK_M51; r[4] = d >> 12 & PK_M51;
}
static void pk_fe_store(uint8_t s[32], const pk_fe a) {
    pk_fe t;
    uint64_t c;
    int i;
    pk_fe_copy(t, a);
    pk_fe_carry(t);
    pk_fe_carry(t);
    /* (is it p, or more? Then, minus p) */
    c = (t[0] + 19) >> 51;
    for (i = 1; i < 5; i++) c = (t[i] + c) >> 51;
    t[0] += 19 * c;
    for (i = 0; i < 4; i++) { t[i + 1] += t[i] >> 51; t[i] &= PK_M51; }
    t[4] &= PK_M51;
    pk_put_le64(s, t[0] | t[1] << 51); pk_put_le64(s + 8, t[1] >> 13 | t[2] << 38);
    pk_put_le64(s + 16, t[2] >> 26 | t[3] << 25); pk_put_le64(s + 24, t[3] >> 39 | t[4] << 12);
}
/* r = b ? a : r (or: swapped) - without asking */
PK_INLINE void pk_fe_move(pk_fe r, const pk_fe a, uint64_t b) { int i; for (i = 0; i < 5; i++) r[i] ^= (0 - b) & (r[i] ^ a[i]); }
PK_INLINE void pk_fe_swap(pk_fe a, pk_fe b, uint64_t yes) { int i; for (i = 0; i < 5; i++) { uint64_t t = (0 - yes) & (a[i] ^ b[i]); a[i] ^= t; b[i] ^= t; } }
/* z^(2^250 - 1) (& z^11) */
static void pk_fe_power(pk_fe r, pk_fe z11, const pk_fe z) {
    pk_fe t0, t1, t2;
    PK_FE_SQUARE(t0, z); pk_fe_squares(t1, t0, 2); pk_fe_mul(t1, z, t1); pk_fe_mul(z11, t0, t1); PK_FE_SQUARE(t0, z11); pk_fe_mul(t0, t1, t0);    /* 2^5 - 1 */
    pk_fe_squares(t1, t0, 5); pk_fe_mul(t0, t1, t0);         /* 10 */
    pk_fe_squares(t1, t0, 10); pk_fe_mul(t1, t1, t0);        /* 20 */
    pk_fe_squares(t2, t1, 20); pk_fe_mul(t1, t2, t1);        /* 40 */
    pk_fe_squares(t1, t1, 10); pk_fe_mul(t0, t1, t0);        /* 50 */
    pk_fe_squares(t1, t0, 50); pk_fe_mul(t1, t1, t0);        /* 100 */
    pk_fe_squares(t2, t1, 100); pk_fe_mul(t1, t2, t1);       /* 200 */
    pk_fe_squares(t1, t1, 50); pk_fe_mul(r, t1, t0);         /* 250 */
}
static void pk_fe_invert(pk_fe r, const pk_fe z) { pk_fe t, z11; pk_fe_power(t, z11, z); pk_fe_squares(t, t, 5); pk_fe_mul(r, t, z11); }
static int pk_fe_zero(const pk_fe a) { uint8_t s[32], zero[32] = {0}; pk_fe_store(s, a); return pk_equal(s, zero, 32); }

/* ---- X25519 ---- */

PK_DEF int pk_x25519(uint8_t shared[32], const uint8_t secret[32], const uint8_t pub[32]) {
    uint8_t k[32], zero[32] = {0};
    pk_fe x1, x2, z2, x3, z3, a, b, aa, bb, e, c, d;
    uint64_t swap = 0;
    int i;
    memcpy(k, secret, 32);
    k[0] &= 248; k[31] = (uint8_t)((k[31] & 127) | 64);
    pk_fe_load(x1, pub);
    pk_fe_small(x2, 1); pk_fe_small(z2, 0); pk_fe_copy(x3, x1); pk_fe_small(z3, 1);
    for (i = 254; i >= 0; i--) {
        uint64_t bit = k[i >> 3] >> (i & 7) & 1;
        pk_fe_swap(x2, x3, swap ^ bit); pk_fe_swap(z2, z3, swap ^ bit);
        swap = bit;
        pk_fe_add(a, x2, z2); pk_fe_sub(b, x2, z2);
        pk_fe_add(c, x3, z3); pk_fe_sub(d, x3, z3);
        pk_fe_mul(d, d, a); pk_fe_mul(c, c, b);
        PK_FE_SQUARE(aa, a); PK_FE_SQUARE(bb, b);
        pk_fe_add(x3, d, c); PK_FE_SQUARE(x3, x3);
        pk_fe_sub(z3, d, c); PK_FE_SQUARE(z3, z3); pk_fe_mul(z3, z3, x1);
        pk_fe_mul(x2, aa, bb);
        pk_fe_sub(e, aa, bb);
        {   /* z2 = e (aa + 121665 e) */
            pk_fe small;
            pk_fe_small(small, 121665);
            pk_fe_mul(a, e, small);
            pk_fe_add(a, a, aa);
            pk_fe_mul(z2, e, a);
        }
    }
    pk_fe_swap(x2, x3, swap); pk_fe_swap(z2, z3, swap);
    pk_fe_invert(z2, z2);
    pk_fe_mul(x2, x2, z2);
    pk_fe_store(shared, x2);
    pk_wipe(k, sizeof k); pk_wipe(x2, sizeof x2); pk_wipe(z2, sizeof z2); pk_wipe(x3, sizeof x3); pk_wipe(z3, sizeof z3);
    return !pk_equal(shared, zero, 32);
}

/* ---- Ed25519: points ---- */

typedef struct { pk_fe x, y, z, t; } pk_ge;             /* (x/z, y/z; t = xy/z) */
typedef struct { pk_fe plus, minus, z, t2d; } pk_near;  /* (y + x, y - x, 2z, 2dt: ready to be added) */

/* (the last step of both, below: E = b - a, H = b + a) */
static void pk_ge_finish(pk_ge *r, const pk_fe e, const pk_fe f, const pk_fe g, const pk_fe h) {
    pk_fe_mul(r->x, e, f); pk_fe_mul(r->y, g, h); pk_fe_mul(r->t, e, h); pk_fe_mul(r->z, f, g);
}
static void pk_ge_add(pk_ge *r, const pk_ge *p, const uint64_t *plus, const uint64_t *minus, const uint64_t *t2d, const uint64_t *z2) {
    pk_fe a, b, c, d, e, f, g, h;
    pk_fe_sub(a, p->y, p->x); pk_fe_mul(a, a, minus);
    pk_fe_add(b, p->y, p->x); pk_fe_mul(b, b, plus);
    pk_fe_mul(c, p->t, t2d);
    if (z2) pk_fe_mul(d, p->z, z2); else pk_fe_add(d, p->z, p->z);
    pk_fe_sub(e, b, a); pk_fe_sub(f, d, c); pk_fe_add(g, d, c); pk_fe_add(h, b, a);
    pk_ge_finish(r, e, f, g, h);
}
static void pk_ge_double(pk_ge *r, const pk_ge *p) {
    pk_fe a, b, c, e, f, g, h;
    PK_FE_SQUARE(a, p->x); PK_FE_SQUARE(b, p->y); PK_FE_SQUARE(c, p->z); pk_fe_add(c, c, c);
    pk_fe_add(h, a, b);
    pk_fe_add(e, p->x, p->y); PK_FE_SQUARE(e, e); pk_fe_sub(e, h, e);
    pk_fe_sub(g, a, b); pk_fe_add(f, c, g);
    pk_ge_finish(r, e, f, g, h);
}
static void pk_ge_near(pk_near *r, const pk_ge *p) {
    pk_fe_add(r->plus, p->y, p->x); pk_fe_sub(r->minus, p->y, p->x); pk_fe_add(r->z, p->z, p->z); pk_fe_mul(r->t2d, p->t, pk_fe_d2);
}
static void pk_ge_none(pk_ge *p) { pk_fe_small(p->x, 0); pk_fe_small(p->y, 1); pk_fe_small(p->z, 1); pk_fe_small(p->t, 0); }
static void pk_ge_store(uint8_t s[32], const pk_ge *p) {
    pk_fe i, x, y;
    uint8_t sx[32];
    pk_fe_invert(i, p->z); pk_fe_mul(x, p->x, i); pk_fe_mul(y, p->y, i);
    pk_fe_store(s, y);
    pk_fe_store(sx, x);
    s[31] ^= (uint8_t)((sx[0] & 1) << 7);
}
/* (minus that point - 0: it isn't one) */
static int pk_ge_load_negative(pk_ge *p, const uint8_t s[32]) {
    pk_fe u, v, v3, x2, t;
    uint8_t c[32], b[32];
    int sign = s[31] >> 7;
    pk_fe_load(p->y, s);
    /* (written in the one way it can be) */
    pk_fe_store(c, p->y);
    memcpy(b, s, 32);
    b[31] &= 127;
    if (!pk_equal(b, c, 32)) return 0;
    pk_fe_small(p->z, 1);
    PK_FE_SQUARE(u, p->y); pk_fe_mul(v, u, pk_fe_d); pk_fe_sub(u, u, p->z); pk_fe_add(v, v, p->z);
    /* x = u v^3 (u v^7)^((p-5)/8) */
    PK_FE_SQUARE(v3, v); pk_fe_mul(v3, v3, v);
    PK_FE_SQUARE(p->x, v3); pk_fe_mul(p->x, p->x, v); pk_fe_mul(p->x, p->x, u);
    pk_fe_power(p->x, t, p->x);
    {   /* (2^250 - 1, then 2 more squares & once more: 2^252 - 3) */
        pk_fe w;
        PK_FE_SQUARE(w, v3); pk_fe_mul(w, w, v); pk_fe_mul(w, w, u);
        pk_fe_squares(p->x, p->x, 2);
        pk_fe_mul(p->x, p->x, w);
    }
    pk_fe_mul(p->x, p->x, v3); pk_fe_mul(p->x, p->x, u);
    PK_FE_SQUARE(x2, p->x); pk_fe_mul(x2, x2, v);
    pk_fe_sub(t, x2, u);
    if (!pk_fe_zero(t)) {
        pk_fe_add(t, x2, u);
        if (!pk_fe_zero(t)) return 0;
        pk_fe_mul(p->x, p->x, pk_fe_i);
    }
    pk_fe_store(c, p->x);
    if (sign && pk_fe_zero(p->x)) return 0;
    if ((c[0] & 1) == sign) { pk_fe_small(t, 0); pk_fe_sub(p->x, t, p->x); }
    pk_fe_mul(p->t, p->x, p->y);
    return 1;
}

/* s B: 64 digits, from -8 to 8 - in 4 rows of 16. Every one of them looks at all of its table */
static void pk_ge_base_times(pk_ge *r, const uint8_t s[32]) {
    int8_t d[64];
    int i, j, k, carry = 0;
    for (i = 0; i < 32; i++) { d[2 * i] = (int8_t)(s[i] & 15); d[2 * i + 1] = (int8_t)(s[i] >> 4); }
    for (i = 0; i < 63; i++) { d[i] = (int8_t)(d[i] + carry); carry = (d[i] + 8) >> 4; d[i] = (int8_t)(d[i] - carry * 16); }
    d[63] = (int8_t)(d[63] + carry);
    pk_ge_none(r);
    for (i = 15; i >= 0; i--) {
        if (i < 15) for (k = 0; k < 4; k++) pk_ge_double(r, r);
        for (j = 0; j < 4; j++) {
            int digit = d[16 * j + i];
            uint64_t negative = (uint64_t)(uint32_t)digit >> 31, size = (uint64_t)((digit ^ -(int)negative) + (int)negative);
            pk_fe plus, minus, t, other, zero;
            pk_fe_small(plus, 1); pk_fe_small(minus, 1); pk_fe_small(t, 0); pk_fe_small(zero, 0);
            for (k = 0; k < 8; k++) {
                uint64_t it = ((size ^ (uint64_t)(k + 1)) - 1) >> 63;
                pk_fe_move(plus, pk_ge_base[j][k][0], it); pk_fe_move(minus, pk_ge_base[j][k][1], it); pk_fe_move(t, pk_ge_base[j][k][2], it);
            }
            pk_fe_swap(plus, minus, negative);
            pk_fe_sub(other, zero, t);
            pk_fe_move(t, other, negative);
            pk_ge_add(r, r, plus, minus, t, NULL);
        }
    }
    pk_wipe(d, sizeof d);
}

/* (odd digits, from -15 to 15, with at least 4 zeros after each: for what's not a secret) */
static void pk_digits(int8_t *d, const uint8_t s[32]) {
    int i, b, k;
    for (i = 0; i < 256; i++) d[i] = (int8_t)(s[i >> 3] >> (i & 7) & 1);
    for (i = 0; i < 256; i++) {
        if (!d[i]) continue;
        for (b = 1; b <= 5 && i + b < 256; b++) {
            if (!d[i + b]) continue;
            if (d[i] + d[i + b] * (1 << b) <= 15) { d[i] = (int8_t)(d[i] + d[i + b] * (1 << b)); d[i + b] = 0; }
            else if (d[i] - d[i + b] * (1 << b) >= -15) {
                d[i] = (int8_t)(d[i] - d[i + b] * (1 << b));
                for (k = i + b; k < 256; k++) { if (!d[k]) { d[k] = 1; break; } d[k] = 0; }
            } else break;
        }
    }
}
/* a A + b B (nothing secret in it) */
static void pk_ge_both_times(pk_ge *r, const uint8_t a[32], const pk_ge *A, const uint8_t b[32]) {
    int8_t da[256], db[256];
    pk_near odd[8];
    pk_ge p, twice;
    pk_near two;
    int i;
    pk_digits(da, a);
    pk_digits(db, b);
    pk_ge_near(&odd[0], A);
    pk_ge_double(&twice, A);
    pk_ge_near(&two, &twice);
    p = *A;
    for (i = 1; i < 8; i++) { pk_ge_add(&p, &p, two.plus, two.minus, two.t2d, two.z); pk_ge_near(&odd[i], &p); }
    pk_ge_none(r);
    for (i = 255; i >= 0 && !da[i] && !db[i]; i--) ;
    for (; i >= 0; i--) {
        pk_fe t, zero;
        pk_ge_double(r, r);
        pk_fe_small(zero, 0);
        if (da[i] > 0) { const pk_near *n = &odd[da[i] / 2]; pk_ge_add(r, r, n->plus, n->minus, n->t2d, n->z); }
        if (da[i] < 0) { const pk_near *n = &odd[-da[i] / 2]; pk_fe_sub(t, zero, n->t2d); pk_ge_add(r, r, n->minus, n->plus, t, n->z); }
        if (db[i] > 0) { const uint64_t (*n)[5] = pk_ge_odd[db[i] / 2]; pk_ge_add(r, r, n[0], n[1], n[2], NULL); }
        if (db[i] < 0) { const uint64_t (*n)[5] = pk_ge_odd[-db[i] / 2]; pk_fe_sub(t, zero, n[2]); pk_ge_add(r, r, n[1], n[0], t, NULL); }
    }
}

PK_DEF void pk_x25519_public(uint8_t pub[32], const uint8_t secret[32]) {
    /* (the base point times that, on the other curve - where there's a table - & back: (z + y) / (z - y)) */
    uint8_t k[32];
    pk_ge p;
    pk_fe a, b;
    memcpy(k, secret, 32);
    k[0] &= 248; k[31] = (uint8_t)((k[31] & 127) | 64);
    pk_ge_base_times(&p, k);
    pk_fe_add(a, p.z, p.y); pk_fe_sub(b, p.z, p.y);
    pk_fe_invert(b, b); pk_fe_mul(a, a, b);
    pk_fe_store(pub, a);
    pk_wipe(k, sizeof k); pk_wipe(&p, sizeof p);
}

/* ---- Ed25519: signatures ---- */

/* x (64 numbers, of a byte each) modulo the group's order */
static void pk_order_mod(uint8_t r[32], int64_t x[64]) {
    static const int64_t L[32] = {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10};
    int64_t carry;
    int i, j;
#define PK_DOWN(x, n) ((x) >= 0 ? (x) >> (n) : ~(~(x) >> (n)))
    for (i = 63; i >= 32; i--) {
        carry = 0;
        for (j = i - 32; j < i - 12; j++) { x[j] += carry - 16 * x[i] * L[j - (i - 32)]; carry = (x[j] + 128) >> 8; x[j] -= carry * 256; }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) { x[j] += carry - (x[31] >> 4) * L[j]; carry = x[j] >> 8; x[j] &= 255; }
    for (j = 0; j < 32; j++) x[j] -= carry * L[j];
    for (i = 0; i < 32; i++) { if (i < 31) x[i + 1] += x[i] >> 8; r[i] = (uint8_t)(x[i] & 255); }
}
static void pk_order_hash(uint8_t r[32], const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, const void *msg, size_t len) {
    pk_hasher h;
    uint8_t d[64];
    int64_t x[64];
    int i;
    pk_hash_init(&h, PK_SHA512);
    pk_hash_update(&h, a, alen);
    pk_hash_update(&h, b, blen);
    pk_hash_update(&h, msg, len);
    pk_hash_final(&h, d);
    for (i = 0; i < 64; i++) x[i] = d[i];
    pk_order_mod(r, x);
    pk_wipe(d, sizeof d); pk_wipe(x, sizeof x);
}
static void pk_ed25519_expand(uint8_t d[64], const uint8_t secret[32]) {
    pk_hash(PK_SHA512, secret, 32, d);
    d[0] &= 248; d[31] = (uint8_t)((d[31] & 127) | 64);
}
PK_DEF void pk_ed25519_public(uint8_t pub[32], const uint8_t secret[32]) {
    uint8_t d[64];
    pk_ge p;
    pk_ed25519_expand(d, secret);
    pk_ge_base_times(&p, d);
    pk_ge_store(pub, &p);
    pk_wipe(d, sizeof d); pk_wipe(&p, sizeof p);
}
PK_DEF void pk_ed25519_sign(uint8_t sig[64], const void *msg, size_t len, const uint8_t secret[32], const uint8_t pub[32]) {
    uint8_t d[64], r[32], k[32], R[32];
    int64_t x[64] = {0};
    pk_ge p;
    int i, j;
    pk_ed25519_expand(d, secret);
    pk_order_hash(r, d + 32, 32, NULL, 0, msg, len);
    pk_ge_base_times(&p, r);
    pk_ge_store(R, &p);
    pk_order_hash(k, R, 32, pub, 32, msg, len);
    for (i = 0; i < 32; i++) x[i] = r[i];
    for (i = 0; i < 32; i++) for (j = 0; j < 32; j++) x[i + j] += (int64_t)k[i] * d[j];
    memcpy(sig, R, 32);
    pk_order_mod(sig + 32, x);
    pk_wipe(d, sizeof d); pk_wipe(r, sizeof r); pk_wipe(x, sizeof x); pk_wipe(&p, sizeof p);
}
PK_DEF int pk_ed25519_verify(const uint8_t sig[64], const void *msg, size_t len, const uint8_t pub[32]) {
    static const uint8_t L[32] = {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10};
    uint8_t k[32], R[32];
    pk_ge a, r;
    int i;
    /* (its second half has to be less than the order: or else, there'd be more than one good signature) */
    for (i = 31; i >= 0 && sig[32 + i] == L[i]; i--) ;
    if (i < 0 || sig[32 + i] > L[i]) return 0;
    if (!pk_ge_load_negative(&a, pub)) return 0;
    pk_order_hash(k, sig, 32, pub, 32, msg, len);
    pk_ge_both_times(&r, k, &a, sig + 32);
    pk_ge_store(R, &r);
    return pk_equal(R, sig, 32);
}

/* ---- SHAKE: SHA-3's, for as many bytes as needed ---- */

typedef struct pk_shake { uint64_t s[25]; size_t rate, at; } pk_shake;
enum { PK_SHAKE128 = 168, PK_SHAKE256 = 136 };          /* (their rates) */

static void pk_shake_init(pk_shake *k, size_t rate) { memset(k, 0, sizeof *k); k->rate = rate; }
static void pk_shake_add(pk_shake *k, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    while (len) {
        if (k->at == k->rate) { pk_keccak(k->s); k->at = 0; }
        if (!(k->at & 7) && len >= 8) { k->s[k->at / 8] ^= pk_le64(p); k->at += 8; p += 8; len -= 8; }
        else { k->s[k->at / 8] ^= (uint64_t)*p++ << (k->at % 8 * 8); k->at++; len--; }
    }
}
static void pk_shake_end(pk_shake *k) {
    if (k->at == k->rate) { pk_keccak(k->s); k->at = 0; }
    k->s[k->at / 8] ^= (uint64_t)0x1f << (k->at % 8 * 8);
    k->s[k->rate / 8 - 1] ^= (uint64_t)1 << 63;
    k->at = k->rate;
}
static void pk_shake_get(pk_shake *k, uint8_t *out, size_t len) {
    while (len) {
        if (k->at == k->rate) { pk_keccak(k->s); k->at = 0; }
        if (!(k->at & 7) && len >= 8) { pk_put_le64(out, k->s[k->at / 8]); k->at += 8; out += 8; len -= 8; }
        else { *out++ = (uint8_t)(k->s[k->at / 8] >> (k->at % 8 * 8)); k->at++; len--; }
    }
}
/* SHAKE256 of a, then b */
static void pk_shake256(uint8_t *out, size_t outlen, const void *a, size_t alen, const void *b, size_t blen) {
    pk_shake k;
    pk_shake_init(&k, PK_SHAKE256);
    pk_shake_add(&k, a, alen);
    pk_shake_add(&k, b, blen);
    pk_shake_end(&k);
    pk_shake_get(&k, out, outlen);
    pk_wipe(&k, sizeof k);
}

/* ---- ML-KEM & ML-DSA: what they share ---- */

/* 256 numbers, of that many bits each (from here on, >> of something negative keeps its sign: so it does, everywhere) */
static void pk_pack(uint8_t *out, const int32_t *x, int bits) {
    uint64_t all = 0;
    int i, n = 0;
    for (i = 0; i < 256; i++) {
        all |= (uint64_t)(uint32_t)x[i] << n;
        for (n += bits; n >= 8; n -= 8) { *out++ = (uint8_t)all; all >>= 8; }
    }
}
static void pk_unpack(int32_t *x, const uint8_t *in, int bits) {
    uint64_t all = 0;
    int i, n = 0;
    for (i = 0; i < 256; i++) {
        for (; n < bits; n += 8) all |= (uint64_t)*in++ << n;
        x[i] = (int32_t)(all & (((uint32_t)1 << bits) - 1));
        all >>= bits;
        n -= bits;
    }
}
/* the same number - only, the compiler can't tell: it won't make a jump out of it */
static uint32_t pk_veiled(uint32_t x) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(x));
    return x;
#else
    volatile uint32_t v = x;
    return v;
#endif
}

/* ---- ML-KEM-768 (FIPS 203) ---- */

enum { PK_KEM_Q = 3329, PK_KEM_PUBLIC = 1184, PK_KEM_KEY = 2400, PK_KEM_BOX = 1088 };

static int16_t pk_kem_mont(int32_t a) {                 /* a / 2^16 modulo q, for |a| < 2^15 q: between -q & q */
    int16_t t = (int16_t)((int16_t)a * -3327);
    return (int16_t)((a - (int32_t)t * PK_KEM_Q) >> 16);
}
static int16_t pk_kem_reduce(int16_t a) {               /* between -q/2 & q/2 */
    return (int16_t)(a - (int16_t)((((int32_t)20159 * a + (1 << 25)) >> 26) * PK_KEM_Q));
}
static void pk_kem_ntt(int16_t *r) {
    int len, start, j, k = 1;
    for (len = 128; len >= 2; len >>= 1)
        for (start = 0; start < 256; start += 2 * len) {
            int16_t zeta = pk_kem_zetas[k++], *a = r + start, *b = a + len;
            for (j = 0; j < len; j++) { int16_t t = pk_kem_mont((int32_t)zeta * b[j]); b[j] = (int16_t)(a[j] - t); a[j] = (int16_t)(a[j] + t); }
        }
    for (j = 0; j < 256; j++) r[j] = pk_kem_reduce(r[j]);
}
static void pk_kem_back(int16_t *r) {                   /* (& times 2^16) */
    int len, start, j, k = 127;
    for (len = 2; len <= 128; len <<= 1)
        for (start = 0; start < 256; start += 2 * len) {
            int16_t zeta = pk_kem_zetas[k--], *a = r + start, *b = a + len;
            for (j = 0; j < len; j++) { int16_t t = a[j]; a[j] = pk_kem_reduce((int16_t)(t + b[j])); b[j] = pk_kem_mont((int32_t)zeta * (b[j] - t)); }
        }
    for (j = 0; j < 256; j++) r[j] = pk_kem_mont((int32_t)1441 * r[j]);
}
/* a1 b1 + a2 b2 + a3 b3 (& divided by 2^16) */
static void pk_kem_dot(int16_t *r, int16_t a[3][256], int16_t b[3][256]) {
    int i, j;
    for (i = 0; i < 256; i += 2) {
        int32_t zeta = pk_kem_zetas[64 + i / 4], even = 0, odd = 0;
        if (i & 2) zeta = -zeta;
        for (j = 0; j < 3; j++) {
            even += (int32_t)a[j][i] * b[j][i] + (int32_t)a[j][i + 1] * pk_kem_mont(zeta * b[j][i + 1]);
            odd += (int32_t)a[j][i] * b[j][i + 1] + (int32_t)a[j][i + 1] * b[j][i];
        }
        r[i] = pk_kem_mont(even);
        r[i + 1] = pk_kem_mont(odd);
    }
}
static int32_t pk_kem_whole(int16_t a) { a = pk_kem_reduce(a); return a + ((a >> 15) & PK_KEM_Q); }     /* 0 to q - 1 */

/* one of the matrix' entries (there's nothing secret in it) */
static void pk_kem_uniform(int16_t *r, const uint8_t rho[32], int x, int y) {
    pk_shake k;
    uint8_t b[PK_SHAKE128], at[2];
    int n = 0, i;
    at[0] = (uint8_t)x; at[1] = (uint8_t)y;
    pk_shake_init(&k, PK_SHAKE128);
    pk_shake_add(&k, rho, 32);
    pk_shake_add(&k, at, 2);
    pk_shake_end(&k);
    while (n < 256) {
        pk_shake_get(&k, b, sizeof b);
        for (i = 0; i < (int)sizeof b && n < 256; i += 3) {
            int one = b[i] | (b[i + 1] & 15) << 8, two = b[i + 1] >> 4 | b[i + 2] << 4;
            if (one < PK_KEM_Q) r[n++] = (int16_t)one;
            if (two < PK_KEM_Q && n < 256) r[n++] = (int16_t)two;
        }
    }
}
/* small ones: -2 to 2 */
static void pk_kem_noise(int16_t *r, const uint8_t seed[32], int turn) {
    uint8_t b[128], n = (uint8_t)turn;
    int i;
    pk_shake256(b, 128, seed, 32, &n, 1);
    for (i = 0; i < 256; i++) {
        int x = b[i / 2] >> (i % 2 * 4);
        r[i] = (int16_t)((x & 1) + (x >> 1 & 1) - (x >> 2 & 1) - (x >> 3 & 1));
    }
    pk_wipe(b, sizeof b);
}
static void pk_kem_store(uint8_t *out, const int16_t *a) {
    int32_t x[256];
    int i;
    for (i = 0; i < 256; i++) x[i] = pk_kem_whole(a[i]);
    pk_pack(out, x, 12);
    pk_wipe(x, sizeof x);
}
static int pk_kem_load(int16_t *a, const uint8_t *in) {     /* 0: something in there is too large */
    int32_t x[256];
    int i, fine = 1;
    pk_unpack(x, in, 12);
    for (i = 0; i < 256; i++) { a[i] = (int16_t)x[i]; fine &= (x[i] - PK_KEM_Q) >> 31 & 1; }
    pk_wipe(x, sizeof x);
    return fine;
}
/* round(2^bits / q a), for 1, 4 or 10 bits: with no divisions (how long they take may depend on what's divided) */
static int32_t pk_kem_squeeze(int32_t a, int bits) {
    return (int32_t)((((uint64_t)(uint32_t)a << bits) + 1665) * 1290167 >> 32) & ((1 << bits) - 1);
}

/* what's sent: pub; what's kept: key (the secret itself, pub, its hash & what to answer with, when something's wrong) */
static void pk_kem_keys(uint8_t pub[PK_KEM_PUBLIC], uint8_t key[PK_KEM_KEY], const uint8_t seed[64]) {
    uint8_t d[33], g[64];
    int16_t s[3][256], row[3][256], t[256], e[256];
    int i, j;
    memcpy(d, seed, 32);
    d[32] = 3;
    pk_hash(PK_SHA3_512, d, 33, g);
    for (i = 0; i < 3; i++) { pk_kem_noise(s[i], g + 32, i); pk_kem_ntt(s[i]); pk_kem_store(key + 384 * i, s[i]); }
    for (i = 0; i < 3; i++) {
        for (j = 0; j < 3; j++) pk_kem_uniform(row[j], g, j, i);
        pk_kem_dot(t, row, s);
        pk_kem_noise(e, g + 32, 3 + i);
        pk_kem_ntt(e);
        for (j = 0; j < 256; j++) t[j] = (int16_t)(pk_kem_mont((int32_t)1353 * t[j]) + e[j]);
        pk_kem_store(pub + 384 * i, t);
    }
    memcpy(pub + 1152, g, 32);
    memcpy(key + 1152, pub, PK_KEM_PUBLIC);
    pk_hash(PK_SHA3_256, pub, PK_KEM_PUBLIC, key + 1152 + PK_KEM_PUBLIC);
    memcpy(key + PK_KEM_KEY - 32, seed + 32, 32);
    pk_wipe(d, sizeof d); pk_wipe(g, sizeof g); pk_wipe(s, sizeof s); pk_wipe(e, sizeof e); pk_wipe(t, sizeof t);
}
static int pk_kem_encrypt(uint8_t box[PK_KEM_BOX], const uint8_t pub[PK_KEM_PUBLIC], const uint8_t m[32], const uint8_t coins[32]) {
    int16_t r[3][256], row[3][256], u[256], e[256];
    int32_t x[256];
    int i, j, fine = 1;
    for (i = 0; i < 3; i++) { pk_kem_noise(r[i], coins, i); pk_kem_ntt(r[i]); }
    for (i = 0; i < 3; i++) {
        for (j = 0; j < 3; j++) pk_kem_uniform(row[j], pub + 1152, i, j);
        pk_kem_dot(u, row, r);
        pk_kem_back(u);
        pk_kem_noise(e, coins, 3 + i);
        for (j = 0; j < 256; j++) x[j] = pk_kem_squeeze(pk_kem_whole((int16_t)(u[j] + e[j])), 10);
        pk_pack(box + 320 * i, x, 10);
    }
    for (i = 0; i < 3; i++) fine &= pk_kem_load(row[i], pub + 384 * i);
    pk_kem_dot(u, row, r);
    pk_kem_back(u);
    pk_kem_noise(e, coins, 6);
    for (j = 0; j < 256; j++) {
        int32_t bit = (int32_t)pk_veiled(m[j / 8] >> (j % 8) & 1u);
        x[j] = pk_kem_squeeze(pk_kem_whole((int16_t)(u[j] + e[j] + (-bit & 1665))), 4);
    }
    pk_pack(box + 960, x, 4);
    pk_wipe(r, sizeof r); pk_wipe(u, sizeof u); pk_wipe(e, sizeof e); pk_wipe(x, sizeof x);
    return fine;
}
static int pk_kem_encapsulate(uint8_t box[PK_KEM_BOX], uint8_t shared[32], const uint8_t pub[PK_KEM_PUBLIC], const uint8_t m[32]) {
    uint8_t both[64], g[64];
    int fine;
    memcpy(both, m, 32);
    pk_hash(PK_SHA3_256, pub, PK_KEM_PUBLIC, both + 32);
    pk_hash(PK_SHA3_512, both, 64, g);
    fine = pk_kem_encrypt(box, pub, m, g + 32);
    memcpy(shared, g, 32);
    if (!fine) { memset(box, 0, PK_KEM_BOX); memset(shared, 0, 32); }
    pk_wipe(both, sizeof both); pk_wipe(g, sizeof g);
    return fine;
}
static void pk_kem_decapsulate(uint8_t shared[32], const uint8_t box[PK_KEM_BOX], const uint8_t key[PK_KEM_KEY]) {
    int16_t s[3][256], u[3][256], w[256];
    int32_t x[256];
    uint8_t m[64] = {0}, g[64], other[32], again[PK_KEM_BOX], mask;
    int i, j;
    for (i = 0; i < 3; i++) {
        pk_unpack(x, box + 320 * i, 10);
        for (j = 0; j < 256; j++) u[i][j] = (int16_t)((x[j] * PK_KEM_Q + 512) >> 10);
        pk_kem_ntt(u[i]);
        pk_kem_load(s[i], key + 384 * i);
    }
    pk_kem_dot(w, s, u);
    pk_kem_back(w);
    pk_unpack(x, box + 960, 4);
    for (j = 0; j < 256; j++) {
        int32_t v = (x[j] * PK_KEM_Q + 8) >> 4;
        m[j / 8] = (uint8_t)(m[j / 8] | pk_kem_squeeze(pk_kem_whole((int16_t)(v - w[j])), 1) << (j % 8));
    }
    memcpy(m + 32, key + 1152 + PK_KEM_PUBLIC, 32);
    pk_hash(PK_SHA3_512, m, 64, g);
    /* encrypted again, is it the same? If not, nobody gets to know: it's just another secret */
    pk_shake256(other, 32, key + PK_KEM_KEY - 32, 32, box, PK_KEM_BOX);
    pk_kem_encrypt(again, key + 1152, m, g + 32);
    mask = (uint8_t)(0u - pk_veiled((uint32_t)pk_equal(box, again, PK_KEM_BOX)));
    for (i = 0; i < 32; i++) shared[i] = (uint8_t)(other[i] ^ (mask & (other[i] ^ g[i])));
    pk_wipe(s, sizeof s); pk_wipe(w, sizeof w); pk_wipe(x, sizeof x); pk_wipe(m, sizeof m); pk_wipe(g, sizeof g);
    pk_wipe(other, sizeof other); pk_wipe(again, sizeof again);
}
PK_DEF void pk_mlkem_public(uint8_t pub[PK_MLKEM_PUBLIC], const uint8_t secret[64]) {
    uint8_t key[PK_KEM_KEY];
    pk_kem_keys(pub, key, secret);
    pk_wipe(key, sizeof key);
}
PK_DEF int pk_mlkem_encapsulate(uint8_t box[PK_MLKEM_BOX], uint8_t shared[32], const uint8_t pub[PK_MLKEM_PUBLIC]) {
    uint8_t m[32];
    int fine = pk_random(m, 32) && pk_kem_encapsulate(box, shared, pub, m);
    pk_wipe(m, sizeof m);
    return fine;
}
PK_DEF void pk_mlkem_decapsulate(uint8_t shared[32], const uint8_t box[PK_MLKEM_BOX], const uint8_t secret[64]) {
    uint8_t pub[PK_KEM_PUBLIC], key[PK_KEM_KEY];
    pk_kem_keys(pub, key, secret);
    pk_kem_decapsulate(shared, box, key);
    pk_wipe(key, sizeof key);
}

/* ---- X-Wing: ML-KEM-768 & X25519 ---- */

static void pk_xwing_mix(uint8_t shared[32], const uint8_t kem[32], const uint8_t x[32], const uint8_t box[32], const uint8_t pub[32]) {
    pk_hasher h;
    pk_hash_init(&h, PK_SHA3_256);
    pk_hash_update(&h, kem, 32);
    pk_hash_update(&h, x, 32);
    pk_hash_update(&h, box, 32);
    pk_hash_update(&h, pub, 32);
    pk_hash_update(&h, "\\.//^\\", 6);
    pk_hash_final(&h, shared);
}
static int pk_xwing_encapsulate_with(uint8_t box[PK_XWING_BOX], uint8_t shared[32], const uint8_t pub[PK_XWING_PUBLIC], const uint8_t seed[64]) {
    uint8_t kem[32], x[32];
    int fine = pk_kem_encapsulate(box, kem, pub, seed);
    pk_x25519_public(box + PK_KEM_BOX, seed + 32);
    pk_x25519(x, seed + 32, pub + PK_KEM_PUBLIC);
    pk_xwing_mix(shared, kem, x, box + PK_KEM_BOX, pub + PK_KEM_PUBLIC);
    if (!fine) { memset(box, 0, PK_XWING_BOX); memset(shared, 0, 32); }
    pk_wipe(kem, sizeof kem); pk_wipe(x, sizeof x);
    return fine;
}
PK_DEF void pk_xwing_public(uint8_t pub[PK_XWING_PUBLIC], const uint8_t secret[32]) {
    uint8_t all[96];
    pk_shake256(all, 96, secret, 32, NULL, 0);
    pk_mlkem_public(pub, all);
    pk_x25519_public(pub + PK_KEM_PUBLIC, all + 64);
    pk_wipe(all, sizeof all);
}
PK_DEF int pk_xwing_encapsulate(uint8_t box[PK_XWING_BOX], uint8_t shared[32], const uint8_t pub[PK_XWING_PUBLIC]) {
    uint8_t seed[64];
    int fine = pk_random(seed, 64) && pk_xwing_encapsulate_with(box, shared, pub, seed);
    pk_wipe(seed, sizeof seed);
    return fine;
}
PK_DEF void pk_xwing_decapsulate(uint8_t shared[32], const uint8_t box[PK_XWING_BOX], const uint8_t secret[32]) {
    uint8_t all[96], kem[32], x[32], pub[32];
    pk_shake256(all, 96, secret, 32, NULL, 0);
    pk_mlkem_decapsulate(kem, box, all);
    pk_x25519(x, all + 64, box + PK_KEM_BOX);
    pk_x25519_public(pub, all + 64);
    pk_xwing_mix(shared, kem, x, box + PK_KEM_BOX, pub);
    pk_wipe(all, sizeof all); pk_wipe(kem, sizeof kem); pk_wipe(x, sizeof x);
}
PK_DEF size_t pk_seal_for(const uint8_t pub[PK_XWING_PUBLIC], const void *in, size_t len, uint8_t *out) {
    uint8_t box[PK_XWING_BOX], key[32];
    size_t n = 0;
    if (pk_xwing_encapsulate(box, key, pub)) {
        if (len) memmove(out + PK_XWING_BOX, in, len);
        n = pk_seal(key, out + PK_XWING_BOX, len, out + PK_XWING_BOX);
        if (n) memcpy(out, box, PK_XWING_BOX);
    }
    pk_wipe(key, sizeof key);
    return n ? n + PK_XWING_BOX : 0;
}
PK_DEF ptrdiff_t pk_open_with(const uint8_t secret[32], const void *in, size_t len, uint8_t *out) {
    uint8_t key[32];
    ptrdiff_t n;
    if (len < PK_SEAL_FOR_EXTRA) return -1;
    pk_xwing_decapsulate(key, (const uint8_t *)in, secret);
    n = pk_open(key, (const uint8_t *)in + PK_XWING_BOX, len - PK_XWING_BOX, out);
    pk_wipe(key, sizeof key);
    return n;
}

/* ---- ML-DSA (FIPS 204) ---- */

enum { PK_DSA_Q = 8380417 };
static const struct pk_dsa_set { int32_t k, l, eta, tau, hash, bits, omega, beta, gamma1, gamma2; } pk_dsa_sets[] = {   /* (in the enum's order) */
    {4, 4, 2, 39, 32, 18, 80, 78, 1 << 17, (PK_DSA_Q - 1) / 88},
    {6, 5, 4, 49, 48, 20, 55, 196, 1 << 19, (PK_DSA_Q - 1) / 32} };
typedef struct pk_dsa_set pk_dsa_set;
/* all of a secret key (what may be multiplied: already transformed) */
typedef struct pk_dsa_key { int32_t a[6][5][256], s1[5][256], s2[6][256], t0[6][256]; uint8_t seed[32], pub[64]; } pk_dsa_key;

static int32_t pk_dsa_mont(int64_t a) {                 /* a / 2^32 modulo q, for |a| < 2^31 q: between -q & q */
    int32_t t = (int32_t)((uint32_t)a * 58728449u);
    return (int32_t)((a - (int64_t)t * PK_DSA_Q) >> 32);
}
static int32_t pk_dsa_reduce(int32_t a) { return a - ((a + (1 << 22)) >> 23) * PK_DSA_Q; }          /* (|a| < 0.75 q) */
static int32_t pk_dsa_whole(int32_t a) { a = pk_dsa_reduce(a); return a + ((a >> 31) & PK_DSA_Q); }     /* 0 to q - 1 */
static void pk_dsa_ntt(int32_t *r) {
    int len, start, j, k = 1;
    for (len = 128; len; len >>= 1)
        for (start = 0; start < 256; start += 2 * len) {
            int32_t zeta = pk_dsa_zetas[k++], *a = r + start, *b = a + len;
            for (j = 0; j < len; j++) { int32_t t = pk_dsa_mont((int64_t)zeta * b[j]); b[j] = a[j] - t; a[j] += t; }
        }
}
static void pk_dsa_back(int32_t *r) {                   /* (& times 2^32) */
    int len, start, j, k = 255;
    for (len = 1; len < 256; len <<= 1)
        for (start = 0; start < 256; start += 2 * len) {
            int32_t zeta = -pk_dsa_zetas[k--], *a = r + start, *b = a + len;
            for (j = 0; j < len; j++) { int32_t t = a[j]; a[j] = t + b[j]; b[j] = pk_dsa_mont((int64_t)zeta * (t - b[j])); }
        }
    for (j = 0; j < 256; j++) r[j] = pk_dsa_mont((int64_t)41978 * r[j]);
}
static void pk_dsa_times(int32_t *r, const int32_t *a, const int32_t *b) {
    int j;
    for (j = 0; j < 256; j++) r[j] = pk_dsa_mont((int64_t)a[j] * b[j]);
    pk_dsa_back(r);
}

/* one of the matrix' entries (there's nothing secret in it) */
static void pk_dsa_uniform(int32_t *r, const uint8_t rho[32], int row, int column) {
    pk_shake k;
    uint8_t b[PK_SHAKE128], at[2];
    int n = 0, i;
    at[0] = (uint8_t)column; at[1] = (uint8_t)row;
    pk_shake_init(&k, PK_SHAKE128);
    pk_shake_add(&k, rho, 32);
    pk_shake_add(&k, at, 2);
    pk_shake_end(&k);
    while (n < 256) {
        pk_shake_get(&k, b, sizeof b);
        for (i = 0; i < (int)sizeof b && n < 256; i += 3) {
            int32_t x = b[i] | b[i + 1] << 8 | (b[i + 2] & 127) << 16;
            if (x < PK_DSA_Q) r[n++] = x;
        }
    }
}
/* small ones: -eta to eta (how many had to be left out isn't a secret; which ones were kept, is) */
static void pk_dsa_small(int32_t *r, const uint8_t seed[64], int turn, int eta) {
    pk_shake k;
    uint8_t b[PK_SHAKE256], at[2];
    int n = 0, i;
    at[0] = (uint8_t)turn; at[1] = 0;
    pk_shake_init(&k, PK_SHAKE256);
    pk_shake_add(&k, seed, 64);
    pk_shake_add(&k, at, 2);
    pk_shake_end(&k);
    while (n < 256) {
        pk_shake_get(&k, b, sizeof b);
        for (i = 0; i < 2 * (int)sizeof b && n < 256; i++) {
            int32_t x = b[i / 2] >> (i % 2 * 4) & 15;
            if (eta == 2) { if (x < 15) r[n++] = 2 - (x - (205 * x >> 10) * 5); }
            else if (x < 9) r[n++] = 4 - x;
        }
    }
    pk_wipe(&k, sizeof k); pk_wipe(b, sizeof b);
}
/* tau of them: 1 or -1; all others: 0 */
static void pk_dsa_ball(const pk_dsa_set *p, int32_t *c, const uint8_t *hash) {
    pk_shake k;
    uint8_t b[8], j;
    uint64_t signs;
    int i;
    pk_shake_init(&k, PK_SHAKE256);
    pk_shake_add(&k, hash, (size_t)p->hash);
    pk_shake_end(&k);
    pk_shake_get(&k, b, 8);
    signs = pk_le64(b);
    memset(c, 0, 256 * sizeof *c);
    for (i = 256 - p->tau; i < 256; i++) {
        do pk_shake_get(&k, &j, 1); while (j > i);
        c[i] = c[j];
        c[j] = 1 - 2 * (int32_t)(signs & 1);
        signs >>= 1;
    }
}
/* a (0 to q - 1) = high 2 gamma2 + low */
static int32_t pk_dsa_split(const pk_dsa_set *p, int32_t a, int32_t *low) {
    int32_t high = (a + 127) >> 7;
    if (p->gamma2 == (PK_DSA_Q - 1) / 32) high = ((high * 1025 + (1 << 21)) >> 22) & 15;
    else { high = (high * 11275 + (1 << 23)) >> 24; high ^= ((43 - high) >> 31) & high; }
    *low = a - high * 2 * p->gamma2;
    *low -= (((PK_DSA_Q - 1) / 2 - *low) >> 31) & PK_DSA_Q;
    return high;
}
static int pk_dsa_within(const int32_t *a, int32_t limit) {     /* is every one of them (already reduced) less than that? */
    int32_t over = 0;
    int j;
    for (j = 0; j < 256; j++) { int32_t sign = a[j] >> 31, size = (a[j] ^ sign) - sign; over |= (limit - 1 - size) >> 31; }
    return !over;
}
static size_t pk_dsa_public_size(const pk_dsa_set *p) { return 32 + 320 * (size_t)p->k; }
static size_t pk_dsa_signature_size(const pk_dsa_set *p) { return (size_t)(p->hash + p->l * 32 * p->bits + p->omega + p->k); }

static void pk_dsa_keys(const pk_dsa_set *p, pk_dsa_key *key, uint8_t *pub, const uint8_t secret[32]) {
    uint8_t all[128], size[2];
    int32_t t[256], high[256];
    int i, j, n;
    size[0] = (uint8_t)p->k; size[1] = (uint8_t)p->l;
    pk_shake256(all, 128, secret, 32, size, 2);
    memcpy(key->seed, all + 96, 32);
    memcpy(pub, all, 32);
    for (j = 0; j < p->l; j++) { pk_dsa_small(key->s1[j], all + 32, j, p->eta); pk_dsa_ntt(key->s1[j]); }
    for (i = 0; i < p->k; i++) {
        for (j = 0; j < p->l; j++) pk_dsa_uniform(key->a[i][j], all, i, j);
        for (n = 0; n < 256; n++) {
            int64_t sum = 0;
            for (j = 0; j < p->l; j++) sum += (int64_t)key->a[i][j][n] * key->s1[j][n];
            t[n] = pk_dsa_mont(sum);
        }
        pk_dsa_back(t);
        pk_dsa_small(key->s2[i], all + 32, p->l + i, p->eta);
        for (n = 0; n < 256; n++) {
            int32_t x = pk_dsa_whole(t[n] + key->s2[i][n]);
            high[n] = (x + (1 << 12) - 1) >> 13;
            key->t0[i][n] = x - high[n] * (1 << 13);
        }
        pk_pack(pub + 32 + 320 * i, high, 10);
        pk_dsa_ntt(key->s2[i]);
        pk_dsa_ntt(key->t0[i]);
    }
    pk_shake256(key->pub, 64, pub, pk_dsa_public_size(p), NULL, 0);
    pk_wipe(all, sizeof all); pk_wipe(t, sizeof t);
}
/* what's signed, in the end: the message, what it's for & whose key it is */
static void pk_dsa_message(uint8_t mu[64], const uint8_t pub[64], const void *context, size_t clen, const void *msg, size_t len) {
    pk_shake k;
    uint8_t head[2];
    head[0] = 0; head[1] = (uint8_t)clen;
    pk_shake_init(&k, PK_SHAKE256);
    pk_shake_add(&k, pub, 64);
    pk_shake_add(&k, head, 2);
    pk_shake_add(&k, context, clen);
    pk_shake_add(&k, msg, len);
    pk_shake_end(&k);
    pk_shake_get(&k, mu, 64);
}
static void pk_dsa_sign(const pk_dsa_set *p, uint8_t *sig, const uint8_t mu[64], const uint8_t noise[32], const pk_dsa_key *key) {
    int32_t y[5][256], z[5][256], high[6][256], low[6][256], c[256], t[256];
    uint8_t seed[64], b[640], w[6 * 192], *hints = sig + p->hash + p->l * 32 * p->bits;
    int32_t wbits = p->gamma2 == (PK_DSA_Q - 1) / 32 ? 4 : 6;
    unsigned turn = 0;
    int i, j, n, count, fine;
    pk_shake k;
    pk_shake_init(&k, PK_SHAKE256);
    pk_shake_add(&k, key->seed, 32);
    pk_shake_add(&k, noise, 32);
    pk_shake_add(&k, mu, 64);
    pk_shake_end(&k);
    pk_shake_get(&k, seed, 64);
    /* again & again, until there's one that says nothing about the key (4 or 5 times, usually) */
    do {
        fine = 1;
        count = 0;
        for (j = 0; j < p->l; j++, turn++) {
            uint8_t at[2];
            at[0] = (uint8_t)turn; at[1] = (uint8_t)(turn >> 8);
            pk_shake256(b, (size_t)(32 * p->bits), seed, 64, at, 2);
            pk_unpack(y[j], b, p->bits);
            for (n = 0; n < 256; n++) z[j][n] = y[j][n] = p->gamma1 - y[j][n];
            pk_dsa_ntt(z[j]);
        }
        for (i = 0; i < p->k; i++) {
            for (n = 0; n < 256; n++) {
                int64_t sum = 0;
                for (j = 0; j < p->l; j++) sum += (int64_t)key->a[i][j][n] * z[j][n];
                t[n] = pk_dsa_mont(sum);
            }
            pk_dsa_back(t);
            for (n = 0; n < 256; n++) high[i][n] = pk_dsa_split(p, pk_dsa_whole(t[n]), &low[i][n]);
            pk_pack(w + 32 * wbits * i, high[i], wbits);
        }
        pk_shake256(sig, (size_t)p->hash, mu, 64, w, (size_t)(32 * wbits * p->k));
        pk_dsa_ball(p, c, sig);
        pk_dsa_ntt(c);
        for (j = 0; j < p->l && fine; j++) {
            pk_dsa_times(t, c, key->s1[j]);
            for (n = 0; n < 256; n++) t[n] = pk_dsa_reduce(t[n] + y[j][n]);
            fine = pk_dsa_within(t, p->gamma1 - p->beta);
            for (n = 0; n < 256; n++) z[j][n] = p->gamma1 - t[n];
        }
        for (i = 0; i < p->k && fine; i++) {
            pk_dsa_times(t, c, key->s2[i]);
            for (n = 0; n < 256; n++) low[i][n] = pk_dsa_reduce(low[i][n] - t[n]);
            fine = pk_dsa_within(low[i], p->gamma2 - p->beta);
        }
        if (fine) memset(hints, 0, (size_t)(p->omega + p->k));
        for (i = 0; i < p->k && fine; i++) {
            pk_dsa_times(t, c, key->t0[i]);
            for (n = 0; n < 256; n++) t[n] = pk_dsa_reduce(t[n]);
            fine = pk_dsa_within(t, p->gamma2);
            for (n = 0; n < 256 && fine; n++) {
                int32_t x = low[i][n] + t[n];
                if (x > p->gamma2 || x < -p->gamma2 || (x == -p->gamma2 && high[i][n])) {
                    if (count == p->omega) fine = 0;
                    else hints[count++] = (uint8_t)n;
                }
            }
            hints[p->omega + i] = (uint8_t)count;
        }
    } while (!fine);
    for (j = 0; j < p->l; j++) pk_pack(sig + p->hash + 32 * p->bits * j, z[j], p->bits);
    pk_wipe(&k, sizeof k); pk_wipe(seed, sizeof seed); pk_wipe(b, sizeof b); pk_wipe(w, sizeof w); pk_wipe(y, sizeof y);
    pk_wipe(z, sizeof z); pk_wipe(high, sizeof high); pk_wipe(low, sizeof low); pk_wipe(t, sizeof t);
}
static int pk_dsa_verify(const pk_dsa_set *p, const uint8_t *sig, const uint8_t mu[64], const uint8_t *pub) {
    const uint8_t *hints = sig + p->hash + p->l * 32 * p->bits;
    int32_t z[5][256], c[256], t[256], a[256];
    int64_t sum[256];
    uint8_t w[6 * 192], hash[48];
    int32_t wbits = p->gamma2 == (PK_DSA_Q - 1) / 32 ? 4 : 6, most = p->gamma2 == (PK_DSA_Q - 1) / 32 ? 15 : 43;
    int i, j, n, at = 0;
    /* (there's only one way to write them: in order, & zeros after them) */
    for (i = 0; i < p->k; i++) {
        int end = hints[p->omega + i];
        if (end < at || end > p->omega) return 0;
        for (n = at + 1; n < end; n++) if (hints[n] <= hints[n - 1]) return 0;
        at = end;
    }
    for (; at < p->omega; at++) if (hints[at]) return 0;
    for (j = 0; j < p->l; j++) {
        pk_unpack(z[j], sig + p->hash + 32 * p->bits * j, p->bits);
        for (n = 0; n < 256; n++) z[j][n] = p->gamma1 - z[j][n];
        if (!pk_dsa_within(z[j], p->gamma1 - p->beta)) return 0;
        pk_dsa_ntt(z[j]);
    }
    pk_dsa_ball(p, c, sig);
    pk_dsa_ntt(c);
    for (i = at = 0; i < p->k; i++) {
        memset(sum, 0, sizeof sum);
        for (j = 0; j < p->l; j++) {
            pk_dsa_uniform(a, pub, i, j);
            for (n = 0; n < 256; n++) sum[n] += (int64_t)a[n] * z[j][n];
        }
        pk_unpack(t, pub + 32 + 320 * i, 10);
        for (n = 0; n < 256; n++) t[n] *= 1 << 13;
        pk_dsa_ntt(t);
        for (n = 0; n < 256; n++) t[n] = pk_dsa_mont(sum[n] - (int64_t)c[n] * t[n]);
        pk_dsa_back(t);
        for (n = 0; n < 256; n++) {
            int32_t low, high = pk_dsa_split(p, pk_dsa_whole(t[n]), &low);
            if (at < hints[p->omega + i] && hints[at] == n) {
                at++;
                if (low > 0) high = high == most ? 0 : high + 1;
                else high = high ? high - 1 : most;
            }
            t[n] = high;
        }
        pk_pack(w + 32 * wbits * i, t, wbits);
    }
    pk_shake256(hash, (size_t)p->hash, mu, 64, w, (size_t)(32 * wbits * p->k));
    return pk_equal(hash, sig, (size_t)p->hash);
}
PK_DEF void pk_mldsa_public(pk_mldsa v, uint8_t *pub, const uint8_t secret[32]) {
    pk_dsa_key key;
    pk_dsa_keys(&pk_dsa_sets[v], &key, pub, secret);
    pk_wipe(&key, sizeof key);
}
PK_DEF int pk_mldsa_sign(pk_mldsa v, uint8_t *sig, const void *msg, size_t len, const void *context, size_t clen, const uint8_t secret[32]) {
    pk_dsa_key key;
    uint8_t pub[PK_MLDSA65_PUBLIC], mu[64], noise[32];
    if (clen > 255) return 0;
    pk_dsa_keys(&pk_dsa_sets[v], &key, pub, secret);
    pk_dsa_message(mu, key.pub, context, clen, msg, len);
    if (!pk_random(noise, 32)) memset(noise, 0, 32);        /* (it's fine without, too: then, always the same signature) */
    pk_dsa_sign(&pk_dsa_sets[v], sig, mu, noise, &key);
    pk_wipe(&key, sizeof key); pk_wipe(noise, sizeof noise);
    return 1;
}
PK_DEF int pk_mldsa_verify(pk_mldsa v, const uint8_t *sig, const void *msg, size_t len, const void *context, size_t clen, const uint8_t *pub) {
    uint8_t mu[64], hash[64];
    if (clen > 255) return 0;
    pk_shake256(hash, 64, pub, pk_dsa_public_size(&pk_dsa_sets[v]), NULL, 0);
    pk_dsa_message(mu, hash, context, clen, msg, len);
    return pk_dsa_verify(&pk_dsa_sets[v], sig, mu, pub);
}

/* ---- ML-DSA & Ed25519 (RFC 10073) ---- */

enum { PK_LABEL = 30 };
static const char *const pk_hybrid_labels[] = {"COMPSIG-MLDSA44-Ed25519-SHA512", "COMPSIG-MLDSA65-Ed25519-SHA512"};
/* what both of them sign (out: 32 + 30 + 1 + 255 + 64 bytes, at most) */
static size_t pk_hybrid_message(pk_mldsa v, uint8_t *out, const void *msg, size_t len, const void *context, size_t clen) {
    size_t n = 32 + PK_LABEL;
    memcpy(out, "CompositeAlgorithmSignatures2025", 32);
    memcpy(out + 32, pk_hybrid_labels[v], PK_LABEL);
    out[n++] = (uint8_t)clen;
    if (clen) memcpy(out + n, context, clen);
    pk_hash(PK_SHA512, msg, len, out + n + clen);
    return n + clen + 64;
}
PK_DEF void pk_hybrid_public(pk_mldsa v, uint8_t *pub, const uint8_t secret[64]) {
    pk_mldsa_public(v, pub, secret);
    pk_ed25519_public(pub + pk_dsa_public_size(&pk_dsa_sets[v]), secret + 32);
}
PK_DEF int pk_hybrid_sign(pk_mldsa v, uint8_t *sig, const void *msg, size_t len, const void *context, size_t clen, const uint8_t secret[64]) {
    uint8_t all[32 + PK_LABEL + 1 + 255 + 64], pub[32];
    size_t n;
    if (clen > 255) return 0;
    n = pk_hybrid_message(v, all, msg, len, context, clen);
    pk_mldsa_sign(v, sig, all, n, pk_hybrid_labels[v], PK_LABEL, secret);
    pk_ed25519_public(pub, secret + 32);
    pk_ed25519_sign(sig + pk_dsa_signature_size(&pk_dsa_sets[v]), all, n, secret + 32, pub);
    return 1;
}
PK_DEF int pk_hybrid_verify(pk_mldsa v, const uint8_t *sig, const void *msg, size_t len, const void *context, size_t clen, const uint8_t *pub) {
    uint8_t all[32 + PK_LABEL + 1 + 255 + 64];
    size_t n;
    if (clen > 255) return 0;
    n = pk_hybrid_message(v, all, msg, len, context, clen);
    return pk_ed25519_verify(sig + pk_dsa_signature_size(&pk_dsa_sets[v]), all, n, pub + pk_dsa_public_size(&pk_dsa_sets[v]))
        && pk_mldsa_verify(v, sig, all, n, pk_hybrid_labels[v], PK_LABEL, pub);
}

#endif /* PK_IMPLEMENTATION */
