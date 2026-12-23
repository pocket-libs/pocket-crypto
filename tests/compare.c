/* PocketCrypto against OpenSSL (linked with -lcrypto): random everything, side by side
 *
 *     compare [rounds] [seed]
 */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef PK_SHIM
#include "shim.h"
#endif
#define PK_IMPLEMENTATION
#include "../pocketcrypto.h"

static uint32_t state = 1;
static uint32_t R(uint32_t n) { state ^= state << 13; state ^= state >> 17; state ^= state << 5; return state % n; }
static void fill(uint8_t *p, size_t n) { while (n--) *p++ = (uint8_t)(R(6) ? R(256) : R(2) ? 255 : 0); }
static long checks, bad;
static void same(const char *what, const void *a, const void *b, size_t n, size_t len) {
    checks++;
    if (n && memcmp(a, b, n)) { if (bad++ < 40) printf("DIFFERENT: %s, of %zu bytes\n", what, len); }
}
static int kdf(const char *name, OSSL_PARAM *p, uint8_t *out, size_t n) {
    EVP_KDF *k = EVP_KDF_fetch(NULL, name, NULL);
    EVP_KDF_CTX *c;
    if (!k) return 0;           /* (Argon2: only since 3.2) */
    c = EVP_KDF_CTX_new(k);
    if (EVP_KDF_derive(c, out, n, p) <= 0) printf("(%s: OpenSSL won't)\n", name);
    EVP_KDF_CTX_free(c);
    EVP_KDF_free(k);
    return 1;
}

int main(int argc, char **argv) {
    static const char *theirs[] = {"SHA256","SHA224","SHA512","SHA384","SHA512-256","SHA3-224","SHA3-256","SHA3-384","SHA3-512","BLAKE2B-512","","MD5","SHA1"};
    static uint8_t text[20000], a[30000], b[30000], c[30000];
    long rounds = argc > 1 ? atol(argv[1]) : 2000;
    const EVP_MD *md[13];
    int i;
    if (argc > 2) state = (uint32_t)atol(argv[2]) * 2654435761u + 1;
    for (i = 0; i < 13; i++) md[i] = *theirs[i] ? EVP_MD_fetch(NULL, theirs[i], NULL) : NULL;
    printf("cpu: %s\n", pk_cpu());
    while (rounds-- > 0) {
        size_t len = R(4) ? R(700) : R(20000), alen = R(3) ? R(80) : R(3000), klen = R(200), nlen, at, n;
        uint8_t key[256], nonce[200], tag[16], tag2[16], h[64], h2[64], pub[32], pub2[32], sig[64];
        unsigned size;
        size_t z;
        int l, ok;
        fill(text, len); fill(key, sizeof key); fill(nonce, sizeof nonce);
        /* hashes: at once, piece by piece; & HMAC */
        for (i = 0; i < 13; i++) {
            pk_hasher hs;
            if (!md[i]) continue;
            if ((int)pk_hash_size((pk_algorithm)i) != EVP_MD_get_size(md[i])) printf("size: %s\n", theirs[i]);
            EVP_Digest(text, len, h2, &size, md[i], NULL);
            pk_hash((pk_algorithm)i, text, len, h);
            same(theirs[i], h, h2, size, len);
            pk_hash_init(&hs, (pk_algorithm)i);
            for (at = 0; at < len; at += n) { n = R(300); if (n > len - at) n = len - at; pk_hash_update(&hs, text + at, n); }
            pk_hash_final(&hs, h);
            same("piece by piece", h, h2, size, len);
            HMAC(md[i], key, (int)klen, text, len, h2, &size);
            pk_hmac((pk_algorithm)i, key, klen, text, len, h);
            same("HMAC", h, h2, size, len);
        }
        /* PBKDF2, HKDF */
        i = (int)R(13);
        if (md[i]) {
            int turns = 1 + (int)R(20);
            n = 1 + R(150);
            PKCS5_PBKDF2_HMAC((char *)key, (int)klen, nonce, 20, turns, md[i], (int)n, b);
            pk_pbkdf2((pk_algorithm)i, key, klen, nonce, 20, (uint32_t)turns, a, n);
            same("PBKDF2", a, b, n, klen);
            if (i < 5 || i > 10) {
                OSSL_PARAM p[5];
                p[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)theirs[i], 0);
                p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key, klen + 1);
                p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, nonce, 33);
                p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, text, len < 300 ? len : 300);
                p[4] = OSSL_PARAM_construct_end();
                kdf("HKDF", p, b, n);
                pk_hkdf((pk_algorithm)i, key, klen + 1, nonce, 33, text, len < 300 ? len : 300, a, n);
                same("HKDF", a, b, n, klen);
            }
        }
        /* Argon2id */
        if (R(10) == 0) {
            uint32_t lanes = 1 + R(4), memory = 8 * lanes + R(300), passes = 1 + R(3), one = 1;
            OSSL_PARAM p[7];
            n = 4 + R(200);
            p[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, key, klen);
            p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, nonce, 16);
            p[2] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes);
            p[3] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
            p[4] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory);
            p[5] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &one);
            p[6] = OSSL_PARAM_construct_end();
            if (kdf("ARGON2ID", p, b, n)) {
                if (!pk_argon2id(key, klen, nonce, 16, memory, passes, lanes, a, n)) { bad++; printf("Argon2id: it won't\n"); }
                same("Argon2id", a, b, n, memory);
            }
        }
        /* AES-GCM & ChaCha20-Poly1305 */
        for (i = 0; i < 4; i++) {
            static const int sizes[] = {16, 24, 32, 32};
            const EVP_CIPHER *cipher = i == 0 ? EVP_aes_128_gcm() : i == 1 ? EVP_aes_192_gcm() : i == 2 ? EVP_aes_256_gcm() : EVP_chacha20_poly1305();
            EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
            pk_cipher mine = i < 3 ? PK_AES_GCM : PK_CHACHA20_POLY1305;
            nlen = i == 3 || R(3) ? 12 : 1 + R(100);
            EVP_EncryptInit_ex(x, cipher, NULL, NULL, NULL);
            EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, (int)nlen, NULL);
            EVP_EncryptInit_ex(x, NULL, NULL, key, nonce);
            if (alen) EVP_EncryptUpdate(x, NULL, &l, a + 100, (int)alen);
            memcpy(c, a + 100, alen);
            EVP_EncryptUpdate(x, b, &l, text, (int)len);
            EVP_EncryptFinal_ex(x, b + l, &l);
            EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag2);
            EVP_CIPHER_CTX_free(x);
            memcpy(a, text, len);
            ok = pk_encrypt(mine, key, (size_t)sizes[i], nonce, nlen, c, alen, a, len, a, tag);      /* (in place) */
            same("encrypted", a, b, len, len);
            same("tag", tag, tag2, 16, len);
            if (!ok) printf("it won't encrypt\n");
            if (!pk_decrypt(mine, key, (size_t)sizes[i], nonce, nlen, c, alen, a, len, tag, a)) { bad++; printf("it won't decrypt\n"); }
            same("decrypted", a, text, len, len);
            if (len) {
                b[R((uint32_t)len)] ^= (uint8_t)(1 << R(8));
                if (pk_decrypt(mine, key, (size_t)sizes[i], nonce, nlen, c, alen, b, len, tag, b)) { bad++; printf("tampered with, & decrypted\n"); }
            }
        }
        /* X25519 & Ed25519 */
        for (i = 0; i < 2; i++) {
            EVP_PKEY *mine = EVP_PKEY_new_raw_private_key(i ? EVP_PKEY_ED25519 : EVP_PKEY_X25519, NULL, key, 32), *other;
            z = 32;
            EVP_PKEY_get_raw_public_key(mine, pub2, &z);
            if (!i) {
                EVP_PKEY_CTX *x = EVP_PKEY_CTX_new(mine, NULL);
                pk_x25519_public(pub, key);
                same("X25519's public key", pub, pub2, 32, 32);
                other = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, nonce, 32);
                EVP_PKEY_derive_init(x);
                z = 32;
                ok = EVP_PKEY_derive_set_peer(x, other) > 0 && EVP_PKEY_derive(x, h2, &z) > 0;
                if (ok != pk_x25519(h, key, nonce)) { bad++; printf("X25519: fine or not?\n"); }
                if (ok) same("X25519", h, h2, 32, 32);
                EVP_PKEY_free(other);
                EVP_PKEY_CTX_free(x);
            } else {
                EVP_MD_CTX *x = EVP_MD_CTX_new();
                int turn;
                pk_ed25519_public(pub, key);
                same("Ed25519's public key", pub, pub2, 32, 32);
                z = 64;
                EVP_DigestSignInit(x, NULL, NULL, NULL, mine);
                EVP_DigestSign(x, h2, &z, text, len);
                pk_ed25519_sign(sig, text, len, key, pub);
                same("Ed25519's signature", sig, h2, 64, len);
                EVP_MD_CTX_free(x);
                for (turn = 0; turn < 4; turn++) {
                    /* (as it is; then with something else, somewhere) */
                    if (turn == 1) sig[R(64)] ^= (uint8_t)(1 << R(8));
                    if (turn == 2) pub[R(32)] ^= (uint8_t)(1 << R(8));
                    if (turn == 3) { fill(pub, 32); }
                    x = EVP_MD_CTX_new();
                    other = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
                    EVP_DigestVerifyInit(x, NULL, NULL, NULL, other);
                    ok = EVP_DigestVerify(x, sig, 64, text, len) == 1;
                    checks++;
                    if (ok != pk_ed25519_verify(sig, text, len, pub) || ok != !turn) { bad++; printf("Ed25519: verified? they say %d (%d)\n", ok, turn); }
                    EVP_PKEY_free(other);
                    EVP_MD_CTX_free(x);
                }
            }
            EVP_PKEY_free(mine);
        }
        /* text */
        pk_base64(text, len, (char *)a, 0);
        EVP_EncodeBlock(b, text, (int)len);
        same("base64", a, b, strlen((char *)b) + 1, len);
        if (pk_unbase64((char *)a, strlen((char *)a), c) != (ptrdiff_t)len) { bad++; printf("base64: back\n"); }
        same("base64, back", c, text, len, len);
        n = len < 5000 ? len : 5000;
        pk_hex(text, n, (char *)a);
        if (pk_unhex((char *)a, 2 * n, c) != (ptrdiff_t)n) { bad++; printf("hex: back\n"); }
        same("hex, back", c, text, n, n);
    }
    printf("%ld checks, %ld different\n", checks, bad);
    for (i = 0; i < 13; i++) EVP_MD_free((EVP_MD *)md[i]);
    return bad != 0;
}
