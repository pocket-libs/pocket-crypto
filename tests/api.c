/* The official examples (NIST's, the RFCs'), the API, & what should be refused. (Also compiled as C++) */
#ifdef PK_SHIM
#include "shim.h"
#endif
#define PK_IMPLEMENTATION
#include "../pocketcrypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vectors.h"

static int checks, bad;
#define CHECK(x) do { checks++; if (!(x)) { bad++; printf("line %d: %s\n", __LINE__, #x); } } while (0)

static const uint8_t *hex(const char *s) {      /* (a few at a time) */
    static uint8_t some[8][512];
    static int turn;
    uint8_t *to = some[turn = (turn + 1) % 8];
    if (pk_unhex(s, strlen(s), to) < 0) printf("not hex: %s\n", s);
    return to;
}
static void is(const uint8_t *got, size_t n, const char *want, int line) {
    char s[1025];
    pk_hex(got, n, s);
    checks++;
    if (strcmp(s, want)) { bad++; printf("line %d: %s\n     not %s\n", line, s, want); }
}
#define IS(got, n, want) is(got, n, want, __LINE__)
static void hashed(pk_algorithm a, const char *text, const char *want, int line) {
    uint8_t h[PK_MAX_HASH];
    pk_hash(a, text, strlen(text), h);
    is(h, pk_hash_size(a), want, line);
}
#define HASHED(a, text, want) hashed(a, text, want, __LINE__)

static uint8_t *base64(const char *s, size_t *n) {      /* (exactly as long: one byte too many, & we'd know) */
    uint8_t *to = (uint8_t *)malloc(strlen(s)), *all;
    ptrdiff_t len = pk_unbase64(s, strlen(s), to);
    if (len < 0) { printf("not base64: %.20s...\n", s); len = 0; }
    all = (uint8_t *)malloc((size_t)len + 1 - !!len);
    memcpy(all, to, (size_t)len);
    free(to);
    if (n) *n = (size_t)len;
    return all;
}
static void sum_is(const uint8_t *got, size_t n, const char *want, int line) {
    uint8_t h[32];
    pk_hash(PK_SHA3_256, got, n, h);
    is(h, 32, want, line);
}
#define SUM_IS(got, n, want) sum_is(got, n, want, __LINE__)

static void post_quantum(void) {
    static uint8_t pub[PK_HYBRID65_PUBLIC], sig[PK_HYBRID65_SIGNATURE], box[PK_XWING_BOX], out[3000], back[3000];
    uint8_t secret[64], shared[32], other[32];
    size_t i, k, n;

    /* X-Wing's own examples; NIST's */
    CHECK(sizeof xwing / sizeof *xwing == 3 && sizeof nist / sizeof *nist == 6 && sizeof composite / sizeof *composite == 4);
    for (i = 0; i < sizeof xwing / sizeof *xwing; i++) {
        memcpy(secret, hex(xwing[i].secret), 32);
        pk_xwing_public(pub, secret);
        SUM_IS(pub, PK_XWING_PUBLIC, xwing[i].pub);
        CHECK(pk_xwing_encapsulate_with(box, shared, pub, hex(xwing[i].seed)));
        SUM_IS(box, PK_XWING_BOX, xwing[i].box);
        IS(shared, 32, xwing[i].shared);
        pk_xwing_decapsulate(other, box, secret);
        IS(other, 32, xwing[i].shared);
    }
    for (i = 0; i < sizeof nist / sizeof *nist; i++) {
        const uint8_t *s = hex(nist[i].secret);
        if (!nist[i].kind) { pk_mlkem_public(pub, s); SUM_IS(pub, PK_MLKEM_PUBLIC, nist[i].pub); }
        else { pk_mldsa_public((pk_mldsa)(nist[i].kind - 1), pub, s); SUM_IS(pub, nist[i].kind == 1 ? PK_MLDSA44_PUBLIC : PK_MLDSA65_PUBLIC, nist[i].pub); }
    }

    /* what isn't a public key (a number that's too large), or isn't what was sent */
    pk_random(secret, 64);
    pk_mlkem_public(pub, secret);
    CHECK(pk_mlkem_encapsulate(box, shared, pub));
    pk_mlkem_decapsulate(other, box, secret);
    CHECK(!memcmp(shared, other, 32));
    for (i = 0; i < PK_MLKEM_BOX; i += 41) {
        box[i] ^= 1;
        pk_mlkem_decapsulate(other, box, secret);
        CHECK(memcmp(shared, other, 32));
        box[i] ^= 1;
    }
    memset(pub + 384, 255, 2);
    CHECK(!pk_mlkem_encapsulate(box, shared, pub) && !pk_xwing_encapsulate(box, shared, pub));
    pub[384] = 0x01; pub[385] = (uint8_t)((pub[385] & 0xf0) | 0x0d);                    /* (q itself: 0xd01) */
    CHECK(!pk_mlkem_encapsulate(box, shared, pub) && !pk_seal_for(pub, "x", 1, out));
    pub[384] = 0x00;                                                                    /* (q - 1) */
    CHECK(pk_mlkem_encapsulate(box, shared, pub));

    /* sealed for somebody */
    pk_xwing_public(pub, secret);
    for (n = 0; n < 1000; n += 1 + n) {
        for (i = 0; i < n; i++) back[i] = (uint8_t)(i * 7);
        CHECK(pk_seal_for(pub, back, n, out) == n + PK_SEAL_FOR_EXTRA);
        memset(back, 0, n);
        CHECK(pk_open_with(secret, out, n + PK_SEAL_FOR_EXTRA, back) == (ptrdiff_t)n);
        for (i = 0; i < n; i++) if (back[i] != (uint8_t)(i * 7)) { CHECK(!"the same"); break; }
        CHECK(pk_open_with(secret + 32, out, n + PK_SEAL_FOR_EXTRA, back) == -1);
        CHECK(pk_open_with(secret, out, n + PK_SEAL_FOR_EXTRA - 1, back) == -1);
        for (i = 0; i < n + PK_SEAL_FOR_EXTRA; i += 97) { out[i] ^= 4; CHECK(pk_open_with(secret, out, n + PK_SEAL_FOR_EXTRA, back) == -1); out[i] ^= 4; }
    }
    CHECK(pk_open_with(secret, out, PK_SEAL_FOR_EXTRA - 1, back) == -1 && pk_open_with(secret, out, 0, back) == -1);
    memcpy(out, "in place", 8);
    CHECK(pk_seal_for(pub, out, 8, out) == 8 + PK_SEAL_FOR_EXTRA && pk_open_with(secret, out, 8 + PK_SEAL_FOR_EXTRA, out) == 8 && !memcmp(out, "in place", 8));

    memcpy(out, "in place", 8);
    CHECK(pk_seal(secret, out, 8, out) == 8 + PK_SEAL_EXTRA && pk_open(secret, out, 8 + PK_SEAL_EXTRA, out) == 8 && !memcmp(out, "in place", 8));
    /* (...of every length: many blocks at once, too) */
    {
        static uint8_t same[1500 + PK_SEAL_FOR_EXTRA];
        size_t len, k, wrong = 0;
        for (len = 0; len <= 1500; len += len < 1100 ? 1 : 57) {
            size_t n;
            for (k = 0; k < len; k++) same[k] = (uint8_t)(k * 7 + len);
            n = pk_seal(secret, same, len, same);
            if (n != len + PK_SEAL_EXTRA || pk_open(secret, same, n, same) != (ptrdiff_t)len) wrong++;
            for (k = 0; k < len; k++) if (same[k] != (uint8_t)(k * 7 + len)) { wrong++; break; }
            if (len % 100) continue;
            n = pk_seal_for(pub, same, len, same);
            if (n != len + PK_SEAL_FOR_EXTRA || pk_open_with(secret, same, n, same) != (ptrdiff_t)len) wrong++;
            for (k = 0; k < len; k++) if (same[k] != (uint8_t)(k * 7 + len)) { wrong++; break; }
        }
        CHECK(!wrong);
        /* (& if somebody changed it: nothing) */
        pk_seal(secret, same, 1000, same);
        same[900] ^= 1;
        CHECK(pk_open(secret, same, 1000 + PK_SEAL_EXTRA, same) == -1);
        for (k = wrong = 0; k < 1000; k++) wrong += same[k] != 0;
        CHECK(!wrong);
    }

    /* RFC 10073's examples: ML-DSA, then with Ed25519 */
    for (i = 0; i < sizeof composite / sizeof *composite; i++) {
        const pk_mldsa v = composite[i].v;
        int (*const sign)(pk_mldsa, uint8_t *, const void *, size_t, const void *, size_t, const uint8_t *) = composite[i].hybrid ? pk_hybrid_sign : pk_mldsa_sign;
        int (*const verify)(pk_mldsa, const uint8_t *, const void *, size_t, const void *, size_t, const uint8_t *) = composite[i].hybrid ? pk_hybrid_verify : pk_mldsa_verify;
        const size_t len = strlen(signed_text), clen = strlen(signed_context);
        size_t publen, siglen;
        uint8_t *theirs = base64(composite[i].pub, &publen), *one = base64(composite[i].sig, &siglen), *two = base64(composite[i].with_context, NULL);
        memcpy(secret, hex(composite[i].secret), composite[i].hybrid ? 64 : 32);
        (composite[i].hybrid ? pk_hybrid_public : pk_mldsa_public)(v, pub, secret);
        CHECK(!memcmp(pub, theirs, publen));
        CHECK(verify(v, one, signed_text, len, NULL, 0, theirs) && verify(v, two, signed_text, len, signed_context, clen, theirs));
        CHECK(!verify(v, one, signed_text, len, signed_context, clen, theirs) && !verify(v, two, signed_text, len, NULL, 0, theirs));
        CHECK(!verify(v, one, signed_text, len - 1, NULL, 0, theirs));
        for (k = 0; k < siglen; k += k + 90 < siglen ? 23 : 1) {        /* (its end: the hints, every byte of them - & Ed25519's) */
            one[k] ^= (uint8_t)(1 << k % 8);
            if (verify(v, one, signed_text, len, NULL, 0, theirs)) CHECK(!"another signature");
            one[k] ^= (uint8_t)(1 << k % 8);
        }
        for (k = 0; k < publen; k += 101) { theirs[k] ^= 1; CHECK(!verify(v, one, signed_text, len, NULL, 0, theirs)); theirs[k] ^= 1; }
        for (k = 0; k < 12; k++) {
            CHECK(sign(v, sig, signed_text, len - k, signed_context, k, secret) && verify(v, sig, signed_text, len - k, signed_context, k, theirs));
            CHECK(!verify(v, sig, signed_text, len - k, signed_context, k + 1, theirs));
        }
        CHECK(memcmp(sig, one, siglen));
        CHECK(!sign(v, sig, signed_text, len, out, 256, secret) && sign(v, sig, signed_text, len, out, 255, secret) && verify(v, sig, signed_text, len, out, 255, theirs));
        free(theirs); free(one); free(two);
    }
}

int main(void) {
    static uint8_t a[2048], b[2048], c[2048];
    uint8_t h[64], tag[16], key[32], pub[32], pub2[32], secret[32], sig[64];
    size_t n, i;
    int k;

    /* FIPS 180-4, FIPS 202, RFC 7693, RFC 1321, RFC 3174 */
    HASHED(PK_SHA256, "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    HASHED(PK_SHA256, "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    HASHED(PK_SHA256, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    HASHED(PK_SHA224, "abc", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
    HASHED(PK_SHA512, "abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    HASHED(PK_SHA384, "abc", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    HASHED(PK_SHA512_256, "abc", "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    HASHED(PK_SHA3_224, "abc", "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf");
    HASHED(PK_SHA3_256, "abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    HASHED(PK_SHA3_384, "abc", "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25");
    HASHED(PK_SHA3_512, "abc", "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
    HASHED(PK_BLAKE2B, "abc", "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    HASHED(PK_BLAKE2B_256, "abc", "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
    HASHED(PK_MD5, "", "d41d8cd98f00b204e9800998ecf8427e");
    HASHED(PK_MD5, "message digest", "f96b697d7cb7938d525a2f31aaf161d0");
    HASHED(PK_SHA1, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d");
    /* a million a's, in pieces of every size */
    {
        pk_hasher x;
        memset(a, 'a', sizeof a);
        pk_hash_init(&x, PK_SHA256);
        for (i = 0; i < 1000000; i += n) { n = 1 + i % 777; if (n > 1000000 - i) n = 1000000 - i; pk_hash_update(&x, a, n); }
        pk_hash_final(&x, h);
        IS(h, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }
    /* every length around a block's, in one that's exactly as long (one byte too many, & we'd know) */
    for (k = 0; k <= PK_SHA1; k++)
        for (n = 0; n < 300; n++) {
            uint8_t *p = (uint8_t *)malloc(n ? n : 1), h2[64];
            pk_hasher x;
            memset(p, (int)n, n);
            pk_hash((pk_algorithm)k, p, n, h);
            pk_hash_init(&x, (pk_algorithm)k);
            pk_hash_update(&x, p, n / 3);
            pk_hash_update(&x, p + n / 3, n - n / 3);
            pk_hash_final(&x, h2);
            if (memcmp(h, h2, pk_hash_size((pk_algorithm)k))) CHECK(!"in pieces: not the same");
            free(p);
        }
    CHECK(pk_hash_named("sha3-256") == PK_SHA3_256 && pk_hash_named("sha257") == -1);
    CHECK(!strcmp(pk_hash_name(PK_SHA1), "sha1") && !strcmp(pk_hash_name(PK_BLAKE2B), "blake2b"));
    CHECK(pk_crc32(0, "123456789", 9) == 0xCBF43926 && pk_crc32(pk_crc32(0, "1234", 4), "56789", 5) == 0xCBF43926);
    pk_blake2b("", 0, hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"), 64, h, 64);
    IS(h, 64, "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568");

    /* RFC 4231, RFC 5869, RFC 7914's PBKDF2 */
    pk_hmac(PK_SHA256, "Jefe", 4, "what do ya want for nothing?", 28, h);
    IS(h, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    memset(a, 0xaa, 131);
    pk_hmac(PK_SHA256, a, 131, "Test Using Larger Than Block-Size Key - Hash Key First", 54, h);
    IS(h, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    memset(a, 0x0b, 22);
    CHECK(pk_hkdf(PK_SHA256, a, 22, hex("000102030405060708090a0b0c"), 13, hex("f0f1f2f3f4f5f6f7f8f9"), 10, b, 42));
    IS(b, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    CHECK(!pk_hkdf(PK_SHA256, a, 22, NULL, 0, NULL, 0, b, 255 * 32 + 1));
    CHECK(pk_pbkdf2(PK_SHA256, "passwd", 6, "salt", 4, 1, b, 64));
    IS(b, 64, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
    CHECK(pk_pbkdf2(PK_SHA1, "password", 8, "salt", 4, 4096, b, 20));
    IS(b, 20, "4b007901b765489abead49d926f721d065a429c1");
    CHECK(!pk_pbkdf2(PK_SHA256, "x", 1, "salt", 4, 0, b, 32));
#ifndef PK_NO_ARGON2
    CHECK(pk_argon2id("password", 8, "somesalt", 8, 65536, 2, 1, b, 32));
    IS(b, 32, "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
    CHECK(!pk_argon2id("password", 8, "somesalt", 8, 7, 2, 1, b, 32));
    CHECK(!pk_argon2id("password", 8, "short", 5, 64, 2, 1, b, 32));
#endif

    /* GCM (McGrew & Viega's test case 4), RFC 8439, the XChaCha draft */
    memcpy(a, hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"), 60);
    CHECK(pk_encrypt(PK_AES_GCM, hex("feffe9928665731c6d6a8f9467308308"), 16, hex("cafebabefacedbaddecaf888"), 12, hex("feedfacedeadbeeffeedfacedeadbeefabaddad2"), 20, a, 60, b, tag));
    IS(b, 60, "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091");
    IS(tag, 16, "5bc94fbc3221a5db94fae95ae7121a47");
    CHECK(pk_encrypt(PK_AES_GCM, hex("00000000000000000000000000000000"), 16, hex("000000000000000000000000"), 12, NULL, 0, NULL, 0, NULL, tag));
    IS(tag, 16, "58e2fccefa7e3061367f1d57a4e7455a");
    {
        const char *text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        const uint8_t *k80 = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"), *ad = hex("50515253c0c1c2c3c4c5c6c7");
        CHECK(pk_encrypt(PK_CHACHA20_POLY1305, k80, 32, hex("070000004041424344454647"), 12, ad, 12, text, 114, b, tag));
        IS(b, 16, "d31a8d34648e60db7b86afbc53ef7ec2");
        IS(tag, 16, "1ae10b594f09e26a7e902ecbd0600691");
        CHECK(pk_encrypt(PK_XCHACHA20_POLY1305, k80, 32, hex("404142434445464748494a4b4c4d4e4f5051525354555657"), 24, ad, 12, text, 114, b, tag));
        IS(b, 16, "bd6d179d3e83d43b9576579493c0e939");
        IS(tag, 16, "c0875924c1c7987947deafd8780acf49");
    }
    /* there & back, any length; & nothing changed goes unnoticed */
    pk_random(key, 32);
    for (k = 0; k < 3; k++)
        for (n = 0; n < 1100; n += n < 300 ? 1 : 37) {
            uint8_t *p = (uint8_t *)malloc(n ? n : 1), *q = (uint8_t *)malloc(n ? n : 1);
            size_t nlen = k == 2 ? 24 : 12;
            pk_random(p, n);
            if (!pk_encrypt((pk_cipher)k, key, 32, key, nlen, "ad", 2, p, n, q, tag)) CHECK(!"encrypt");
            if (!pk_decrypt((pk_cipher)k, key, 32, key, nlen, "ad", 2, q, n, tag, q) || (n && memcmp(p, q, n))) CHECK(!"decrypt");
            tag[n % 16] ^= 1;
            if (pk_decrypt((pk_cipher)k, key, 32, key, nlen, "ad", 2, p, n, tag, q)) CHECK(!"another tag");
            for (i = 0; i < n; i++) if (q[i]) { CHECK(!"it should be all zeros"); break; }
            free(p);
            free(q);
        }
    CHECK(!pk_encrypt(PK_AES_GCM, key, 15, key, 12, NULL, 0, a, 1, b, tag));
    CHECK(!pk_encrypt(PK_CHACHA20_POLY1305, key, 32, key, 24, NULL, 0, a, 1, b, tag));
    CHECK(!pk_encrypt(PK_XCHACHA20_POLY1305, key, 32, key, 12, NULL, 0, a, 1, b, tag));
    n = pk_seal(key, "hello", 5, a);
    CHECK(n == 5 + PK_SEAL_EXTRA && pk_open(key, a, n, b) == 5 && !memcmp(b, "hello", 5));
    for (i = 0; i < n; i++) { a[i] ^= 4; if (pk_open(key, a, n, b) != -1) CHECK(!"tampered with"); a[i] ^= 4; }
    CHECK(pk_open(key, a, n - 1, b) == -1 && pk_open(key, a, 39, b) == -1);
    key[0] ^= 1;
    CHECK(pk_open(key, a, n, b) == -1);

    /* RFC 7748 */
    CHECK(pk_x25519(h, hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")));
    IS(h, 32, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    memset(a, 0, 32);
    a[0] = 9;
    memcpy(b, a, 32);
    for (i = 0; i < 1000; i++) { pk_x25519(c, a, b); memcpy(b, a, 32); memcpy(a, c, 32); }
    IS(a, 32, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    pk_random(key, 32);
    pk_random(secret, 32);
    pk_x25519_public(pub, key);
    pk_x25519_public(pub2, secret);
    CHECK(pk_x25519(a, key, pub2) && pk_x25519(b, secret, pub) && !memcmp(a, b, 32));
    memset(a, 0, 32);
    CHECK(!pk_x25519(b, key, a));
    a[0] = 1;
    CHECK(!pk_x25519(b, key, a));
    CHECK(!pk_x25519(b, key, hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")));

    /* RFC 8032 */
    memcpy(secret, hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), 32);
    pk_ed25519_public(pub, secret);
    IS(pub, 32, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    pk_ed25519_sign(sig, "", 0, secret, pub);
    IS(sig, 64, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    CHECK(pk_ed25519_verify(sig, "", 0, pub) && !pk_ed25519_verify(sig, "x", 1, pub));
    memcpy(secret, hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"), 32);
    pk_ed25519_public(pub, secret);
    IS(pub, 32, "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    pk_ed25519_sign(sig, "\x72", 1, secret, pub);
    IS(sig, 64, "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    CHECK(pk_ed25519_verify(sig, "\x72", 1, pub));
    for (i = 0; i < 512; i++) { sig[i / 8] ^= (uint8_t)(1 << i % 8); if (pk_ed25519_verify(sig, "\x72", 1, pub)) CHECK(!"another signature"); sig[i / 8] ^= (uint8_t)(1 << i % 8); }
    {   /* (the same one, plus the group's order: it would be right - but there should be only one) */
        const uint8_t *L = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        int carry = 0;
        for (i = 0; i < 32; i++) { carry += sig[32 + i] + L[i]; sig[32 + i] = (uint8_t)carry; carry >>= 8; }
        CHECK(!pk_ed25519_verify(sig, "\x72", 1, pub));
    }

    post_quantum();

    /* the rest */
    CHECK(pk_random(a, 32) && pk_random(b, 32) && memcmp(a, b, 32));
    CHECK(pk_equal("abc", "abc", 3) && !pk_equal("abc", "abd", 3) && !pk_equal("abc", "bbc", 3) && pk_equal("a", "b", 0));
    pk_wipe(a, 32);
    for (i = 0; i < 32; i++) if (a[i]) CHECK(!"wiped");
    CHECK(pk_unhex("00fFa9", 6, a) == 3 && a[0] == 0 && a[1] == 255 && a[2] == 0xa9);
    CHECK(pk_unhex("abc", 3, a) == -1 && pk_unhex("0g", 2, a) == -1 && pk_unhex("/0", 2, a) == -1 && pk_unhex("", 0, a) == 0);
    {
        static const char *const pairs[][2] = {{"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}};
        char s[40];
        for (i = 0; i < 7; i++) {
            size_t len = strlen(pairs[i][0]);
            CHECK(pk_base64(pairs[i][0], len, s, 0) == strlen(pairs[i][1]) && !strcmp(s, pairs[i][1]) && strlen(s) < PK_BASE64_SIZE(len));
            CHECK(pk_unbase64(s, strlen(s), a) == (ptrdiff_t)len && !memcmp(a, pairs[i][0], len));
            pk_base64(pairs[i][0], len, s, PK_NO_PADDING);
            CHECK(!strchr(s, '=') && pk_unbase64(s, strlen(s), a) == (ptrdiff_t)len);
        }
        pk_base64("\xfb\xff\xfe", 3, s, 0);
        CHECK(!strcmp(s, "+//+"));
        pk_base64("\xfb\xff\xfe", 3, s, PK_URL);
        CHECK(!strcmp(s, "-__-") && pk_unbase64(s, 4, a) == 3 && a[0] == 0xfb && a[2] == 0xfe);
        CHECK(pk_unbase64("Zm9v\r\nYg==\n", 11, a) == 4);
        CHECK(pk_unbase64("Z", 1, a) == -1 && pk_unbase64("Zh==", 4, a) == -1 && pk_unbase64("Zg=", 3, a) == -1 && pk_unbase64("Z*==", 4, a) == -1 && pk_unbase64("Zg==Zg", 6, a) == -1);
    }
    printf("(%s) %d checks, %d wrong\n", *pk_cpu() ? pk_cpu() : "plain C", checks, bad);
    return bad != 0;
}
