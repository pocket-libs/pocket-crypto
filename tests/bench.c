/* How fast is it? (with -DWITH_OPENSSL & -lcrypto: next to OpenSSL) */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#ifdef WITH_OPENSSL
#include <openssl/evp.h>
#endif
#define PK_IMPLEMENTATION
#include "../pocketcrypto.h"

static double now(void) { return (double)clock() / CLOCKS_PER_SEC; }
/* the best of a few turns: seconds each */
#define TIME(result, code) do { int turn_; result = 1e9; for (turn_ = 0; turn_ < 5; turn_++) { double t_ = now(); int k_ = 0; \
    do { code; k_++; } while (now() - t_ < 0.02); t_ = (now() - t_) / k_; if (t_ < result) result = t_; } } while (0)

int main(void) {
    enum { N = 1 << 20 };
    uint8_t *text = (uint8_t *)malloc(N + 64), *out = (uint8_t *)malloc(N + 64), key[32], nonce[24] = {0}, tag[16], h[64], pub[32], sig[64];
    double t;       /* seconds */
    static volatile uint32_t sum;
    int i;
    pk_random(text, N);
    pk_random(key, 32);
    printf("cpu: %s\n\nMB/s                     PocketCrypto%s\n", pk_cpu(),
#ifdef WITH_OPENSSL
        "   OpenSSL"
#else
        ""
#endif
        );
    for (i = 0; i <= PK_SHA1; i++) {
        TIME(t, pk_hash((pk_algorithm)i, text, N, h));
        printf("%-24s %12.0f", pk_hash_name((pk_algorithm)i), N / t / 1e6);
#ifdef WITH_OPENSSL
        {
            static const char *theirs[] = {"SHA256","SHA224","SHA512","SHA384","SHA512-256","SHA3-224","SHA3-256","SHA3-384","SHA3-512","BLAKE2B-512","","MD5","SHA1"};
            const EVP_MD *md = *theirs[i] ? EVP_MD_fetch(NULL, theirs[i], NULL) : NULL;
            if (md) { TIME(t, EVP_Digest(text, N, h, NULL, md, NULL)); printf(" %9.0f", N / t / 1e6); }
        }
#endif
        printf("\n");
    }
    TIME(t, sum = pk_crc32(sum, text, N));
    printf("%-24s %12.0f\n", "crc32", N / t / 1e6);
    for (i = 0; i < 3; i++) {
        size_t klen = i == 0 ? 16 : 32;
        pk_cipher c = i < 2 ? PK_AES_GCM : PK_CHACHA20_POLY1305;
        TIME(t, pk_encrypt(c, key, klen, nonce, 12, NULL, 0, text, N, out, tag));
        printf("%-24s %12.0f", i == 0 ? "AES-128-GCM" : i == 1 ? "AES-256-GCM" : "ChaCha20-Poly1305", N / t / 1e6);
#ifdef WITH_OPENSSL
        {
            const EVP_CIPHER *cipher = i == 0 ? EVP_aes_128_gcm() : i == 1 ? EVP_aes_256_gcm() : EVP_chacha20_poly1305();
            EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
            int l;
            TIME(t, (EVP_EncryptInit_ex(x, cipher, NULL, key, nonce), EVP_EncryptUpdate(x, out, &l, text, N), EVP_EncryptFinal_ex(x, out + l, &l)));
            printf(" %9.0f", N / t / 1e6);
            EVP_CIPHER_CTX_free(x);
        }
#endif
        printf("\n");
    }
    printf("\nmicroseconds\n");
#ifdef WITH_OPENSSL
    {
        EVP_PKEY *x = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, key, 32), *e = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, key, 32), *o;
        EVP_PKEY_CTX *c;
        EVP_MD_CTX *m = EVP_MD_CTX_new();
        size_t z;
        double t2;
#define LINE(name) printf("%-24s %12.1f %9.1f\n", name, t * 1e6, t2 * 1e6)
#else
#define LINE(name) printf("%-24s %12.1f\n", name, t * 1e6)
#endif
        TIME(t, pk_x25519_public(pub, key));
#ifdef WITH_OPENSSL
        TIME(t2, { EVP_PKEY *q = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, key, 32); EVP_PKEY_free(q); });
#endif
        LINE("X25519: a public key");
        TIME(t, pk_x25519(h, key, pub));
#ifdef WITH_OPENSSL
        o = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, 32);
        c = EVP_PKEY_CTX_new(x, NULL);
        EVP_PKEY_derive_init(c);
        EVP_PKEY_derive_set_peer(c, o);
        TIME(t2, (z = 32, EVP_PKEY_derive(c, h, &z)));
#endif
        LINE("X25519: a secret");
        pk_ed25519_public(pub, key);
        TIME(t, pk_ed25519_sign(sig, text, 100, key, pub));
#ifdef WITH_OPENSSL
        TIME(t2, (z = 64, EVP_DigestSignInit(m, NULL, NULL, NULL, e), EVP_DigestSign(m, sig, &z, text, 100)));
#endif
        LINE("Ed25519: signing");
        TIME(t, pk_ed25519_verify(sig, text, 100, pub));
#ifdef WITH_OPENSSL
        TIME(t2, (EVP_DigestVerifyInit(m, NULL, NULL, NULL, e), EVP_DigestVerify(m, sig, 64, text, 100)));
#endif
        LINE("Ed25519: verifying");
        {
            static uint8_t pq[PK_HYBRID65_PUBLIC], box[PK_XWING_BOX], signature[PK_HYBRID65_SIGNATURE], secret[64];
            int v;
            pk_random(secret, 64);
#ifdef WITH_OPENSSL
            t2 = 0;
#define THEIRS(name, how, ...) do { EVP_PKEY_CTX *n_ = EVP_PKEY_CTX_new_from_name(NULL, name, NULL); EVP_PKEY *k = NULL; OSSL_PARAM p_[2]; \
    p_[0] = OSSL_PARAM_construct_octet_string("seed", secret, how); p_[1] = OSSL_PARAM_construct_end(); \
    if (n_ && EVP_PKEY_fromdata_init(n_) > 0 && EVP_PKEY_fromdata(n_, &k, EVP_PKEY_KEYPAIR, p_) > 0) { __VA_ARGS__; } \
    EVP_PKEY_free(k); EVP_PKEY_CTX_free(n_); } while (0)
#else
#define THEIRS(name, how, ...) do { } while (0)
#endif
            TIME(t, pk_mlkem_public(pq, secret));
            THEIRS("ML-KEM-768", 64, TIME(t2, { EVP_PKEY *q = NULL; EVP_PKEY_fromdata(n_, &q, EVP_PKEY_KEYPAIR, p_); EVP_PKEY_free(q); }));
            LINE("ML-KEM-768: a public key");
            TIME(t, pk_mlkem_encapsulate(box, h, pq));
            THEIRS("ML-KEM-768", 64, { size_t a = PK_MLKEM_BOX, b = 32; EVP_PKEY_CTX *c_ = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL); EVP_PKEY_encapsulate_init(c_, NULL); TIME(t2, EVP_PKEY_encapsulate(c_, out, &a, h, &b)); EVP_PKEY_CTX_free(c_); });
            LINE("...encapsulating");
            TIME(t, pk_mlkem_decapsulate(h, box, secret));
            THEIRS("ML-KEM-768", 64, { size_t b = 32; EVP_PKEY_CTX *c_ = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL); EVP_PKEY_decapsulate_init(c_, NULL); TIME(t2, EVP_PKEY_decapsulate(c_, h, &b, box, PK_MLKEM_BOX)); EVP_PKEY_CTX_free(c_); });
            LINE("...decapsulating");
            for (v = 0; v < 2; v++) {
                /* (how many turns it takes to sign depends on the message: 200 of them) */
                int i_;
                size_t siglen = v ? PK_MLDSA65_SIGNATURE : PK_MLDSA44_SIGNATURE;
                TIME(t, for (i_ = 0; i_ < 200; i_++) pk_mldsa_sign((pk_mldsa)v, signature, text + i_, 100, NULL, 0, secret));
                t /= 200;
                THEIRS(v ? "ML-DSA-65" : "ML-DSA-44", 32, { size_t a; int fine = 1; TIME(t2, for (i_ = 0; i_ < 200; i_++) {
                    EVP_MD_CTX *d = EVP_MD_CTX_new(); a = siglen; fine &= EVP_DigestSignInit_ex(d, NULL, NULL, NULL, NULL, k, NULL) > 0 && EVP_DigestSign(d, out, &a, text + i_, 100) > 0; EVP_MD_CTX_free(d); });
                    t2 = fine ? t2 / 200 : 0; });
                LINE(v ? "ML-DSA-65: signing" : "ML-DSA-44: signing");
                pk_mldsa_public((pk_mldsa)v, pq, secret);
                pk_mldsa_sign((pk_mldsa)v, signature, text, 100, NULL, 0, secret);
                TIME(t, pk_mldsa_verify((pk_mldsa)v, signature, text, 100, NULL, 0, pq));
                THEIRS(v ? "ML-DSA-65" : "ML-DSA-44", 32, { int fine = 1; TIME(t2, {
                    EVP_MD_CTX *d = EVP_MD_CTX_new(); fine &= EVP_DigestVerifyInit_ex(d, NULL, NULL, NULL, NULL, k, NULL) > 0 && EVP_DigestVerify(d, signature, siglen, text, 100) == 1; EVP_MD_CTX_free(d); });
                    if (!fine) t2 = 0; });
                LINE("...verifying");
                (void)siglen;
            }
            pk_xwing_public(pq, secret);
            printf("\n");
            TIME(t, pk_seal_for(pq, text, 1000, out));
            printf("%-24s %12.1f\n", "sealing for (1000 bytes)", t * 1e6);
            TIME(t, pk_open_with(secret, out, 1000 + PK_SEAL_FOR_EXTRA, text + 2000));
            printf("%-24s %12.1f\n", "...opening", t * 1e6);
            for (v = 0; v < 2; v++) {
                pk_hybrid_sign((pk_mldsa)v, signature, text, 100, NULL, 0, secret);
                pk_hybrid_public((pk_mldsa)v, pq, secret);
                TIME(t, pk_hybrid_verify((pk_mldsa)v, signature, text, 100, NULL, 0, pq));
                printf("%-24s %12.1f\n", v ? "hybrid 65: verifying" : "hybrid 44: verifying", t * 1e6);
            }
        }
#ifdef WITH_OPENSSL
        printf("\n");
        TIME(t2, PKCS5_PBKDF2_HMAC("password", 8, nonce, 16, 100000, EVP_sha256(), 32, h));
        TIME(t, pk_pbkdf2(PK_SHA256, "password", 8, nonce, 16, 100000, h, 32));
        LINE("PBKDF2, 100000 turns");
    }
#else
    TIME(t, pk_pbkdf2(PK_SHA256, "password", 8, nonce, 16, 100000, h, 32));
    LINE("PBKDF2, 100000 turns");
#endif
    TIME(t, pk_argon2id("password", 8, nonce, 16, 65536, 3, 4, h, 32));
    printf("%-24s %12.1f\n", "Argon2id, 64 MB, 3", t * 1e6);
    free(text);
    free(out);
    return 0;
}
