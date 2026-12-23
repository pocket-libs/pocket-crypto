<h1 align="center">
    PocketCrypto
</h1>

<p align="center">
    <b>Small, fast & portable<br>cryptography, in a single C header</b>
    <br><br>
    <img src="https://img.shields.io/github/license/pocket-libs/pocket-crypto?style=for-the-badge">
    <img src="https://img.shields.io/badge/language-C-6489E2.svg?style=for-the-badge" alt="Language"/>
    <a href="https://github.com/pocket-libs/pocket-crypto/actions/workflows/ci.yml" style="text-decoration: none; display: inline-block;"><img src="https://img.shields.io/github/actions/workflow/status/pocket-libs/pocket-crypto/ci.yml?branch=main&label=tests&style=for-the-badge" alt="Tests"/></a>
</p>

---

<!--ts-->

* [What does this library do?](#what-does-this-library-do)
* [How do I use it?](#how-do-i-use-it)
    * [Hashes](#hashes)
    * [Encryption](#encryption)
    * [Passwords & keys](#passwords--keys)
    * [Public keys](#public-keys)
    * [Post-quantum](#post-quantum)
    * [Options](#options)
* [What's in it?](#whats-in-it)
* [How fast is it?](#how-fast-is-it)
* [Testing](#testing)
* [Limitations](#limitations)
* [License](#license)

<!--te-->

---

### What does this library do?

Hashes, authenticated encryption, passwords, key exchange and signatures - with no dependencies whatsoever: just one header file you drop into your project.

That is: what most programs actually need from OpenSSL or mbedTLS, without the rest of it.

> [!WARNING]
> Everything in here is a standard algorithm, checked against its official examples and against OpenSSL - but the code itself hasn't been reviewed by anybody else. If lives, or a lot of money, depend on it: use something that has been. And if what you need is TLS, this isn't it.

### How do I use it?

Include it, and define `PK_IMPLEMENTATION` in exactly one `.c` file (or just compile `pocketcrypto.c`).

#### Hashes

```c
#define PK_IMPLEMENTATION
#include "pocketcrypto.h"

uint8_t hash[PK_MAX_HASH];
char text[2 * PK_MAX_HASH + 1];

pk_hash(PK_SHA256, "abc", 3, hash);
pk_hex(hash, pk_hash_size(PK_SHA256), text);        /* ba7816bf8f01cfea... */

pk_hasher h;                                        /* ...or piece by piece */
pk_hash_init(&h, PK_BLAKE2B);
while ((n = fread(buffer, 1, sizeof buffer, file)) > 0) pk_hash_update(&h, buffer, n);
pk_hash_final(&h, hash);
```

#### Encryption

```c
uint8_t key[32];
pk_random(key, 32);                                 /* once - & keep it secret */

uint8_t *box = malloc(len + PK_SEAL_EXTRA);
size_t n = pk_seal(key, text, len, box);            /* a random nonce, what's encrypted & a tag */

uint8_t *back = malloc(n);
ptrdiff_t m = pk_open(key, box, n, back);           /* -1: it's not that key, or somebody changed something */
```

For any other format, there's `pk_encrypt` & `pk_decrypt`: `PK_AES_GCM`, `PK_CHACHA20_POLY1305` or `PK_XCHACHA20_POLY1305`, with a nonce of your own (never the same one twice!) and, optionally, additional data.

#### Passwords & keys

```c
uint8_t salt[16], key[32];
pk_random(salt, 16);                                /* (not a secret: to be kept next to what's encrypted) */
pk_argon2id(password, plen, salt, 16, 65536, 3, 4, key, 32);        /* 64 MB, 3 passes, 4 lanes */
```

...or `pk_pbkdf2`, for what already uses it. For keys out of other keys: `pk_hkdf`. For authenticating a message: `pk_hmac` (& `pk_equal`, to compare).

#### Public keys

```c
uint8_t secret[32], pub[32], shared[32], sig[64];
pk_random(secret, 32);

pk_x25519_public(pub, secret);                      /* send it to them, get theirs... */
if (pk_x25519(shared, secret, theirs)) ...          /* ...& both of you have the same secret */

pk_ed25519_public(pub, secret);
pk_ed25519_sign(sig, msg, len, secret, pub);
if (pk_ed25519_verify(sig, msg, len, pub)) ...
```

(A secret for one of them, and another one for the other.)

#### Post-quantum

A large enough quantum computer would break X25519 and Ed25519 (and RSA, and all other elliptic curves). There isn't one yet - but what's encrypted today can be recorded, and decrypted when there is. (Hashes, AES-256 and ChaCha20 aren't affected: there's nothing to replace there.)

So, there are new algorithms: ML-KEM and ML-DSA. As they're much younger, they're used here *together* with the older ones: to break it, somebody would have to break both.

```c
uint8_t secret[32], pub[PK_XWING_PUBLIC];
pk_random(secret, 32);
pk_xwing_public(pub, secret);                       /* for everybody to see */

size_t n = pk_seal_for(pub, text, len, box);        /* anyone can: len + PK_SEAL_FOR_EXTRA bytes... */
ptrdiff_t m = pk_open_with(secret, box, n, back);   /* ...& only they can open it */
```

And signatures:

```c
uint8_t secret[64], pub[PK_HYBRID44_PUBLIC], sig[PK_HYBRID44_SIGNATURE];
pk_random(secret, 64);

pk_hybrid_public(PK_MLDSA44, pub, secret);          /* (or PK_MLDSA65: stronger & larger) */
pk_hybrid_sign(PK_MLDSA44, sig, msg, len, "my-app", 6, secret);
if (pk_hybrid_verify(PK_MLDSA44, sig, msg, len, "my-app", 6, pub)) ...
```

| | what it is | secret | public key | sent |
|---|---|---:|---:|---:|
| `pk_xwing_*` | [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/): ML-KEM-768 & X25519 | 32 | 1216 | 1120 |
| `pk_hybrid_*`, `PK_MLDSA44` | ML-DSA-44 & Ed25519 ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073)) | 64 | 1344 | 2484 |
| `pk_hybrid_*`, `PK_MLDSA65` | ML-DSA-65 & Ed25519 (RFC 10073) | 64 | 1984 | 3373 |
| `pk_mlkem_*` | ML-KEM-768 (FIPS 203), on its own | 64 | 1184 | 1088 |
| `pk_mldsa_*` | ML-DSA-44 & 65 (FIPS 204), on their own | 32 | 1312, 1952 | 2420, 3309 |

`pk_seal_for` is X-Wing's box, followed by what `pk_seal` makes with that secret: a format of its own - for anything that has to be read by something else, use the pieces. And it doesn't say who a message is from: if that matters, sign it.

#### Options

At compile time: `PK_STATIC` (everything `static`), `PK_PORTABLE` (plain C: none of the CPU's own instructions), `PK_NO_ARGON2` (no Argon2id: then, nothing in here ever allocates memory), `PK_MALLOC`/`PK_FREE`.

### What's in it?

| | |
|---|---|
| Hashes | SHA-256, SHA-224, SHA-512, SHA-384, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, BLAKE2b (of any size, keyed or not) - and, for what still uses them, MD5, SHA-1 & CRC-32 |
| Keys | HMAC & HKDF (with any of the hashes), PBKDF2, Argon2id |
| Encryption | AES-128/192/256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305 |
| Public keys | X25519, Ed25519 |
| Post-quantum | ML-KEM-768, ML-DSA-44, ML-DSA-65 - and, together with the above: X-Wing, ML-DSA & Ed25519 |
| & also | random bytes (from the system), constant-time comparison, wiping, hex, base64 |

- **The CPU's own instructions**, wherever they are - it's checked while running, nothing to configure: AES-NI, PCLMULQDQ, AVX2 & SHA-NI on x86-64; NEON, AES, PMULL & SHA-2 on ARM64 (with GCC & Clang).
- **Without them**, still no tables for a cache to give away: AES is bitsliced, 4 blocks at a time; GCM's multiplication is made out of ordinary ones.
- **Secrets** never decide where to jump, or what to read: X25519 & Ed25519 take the same steps for every key, their tables are read in full; and ML-KEM & ML-DSA have no divisions of anything secret. (Signing with ML-DSA tries again until it finds a signature that says nothing about the key: how many times isn't a secret - that's how it's designed.) (For what the compiler makes out of that, there's no guarantee: C doesn't have one.) And they're wiped, once they're no longer needed.

### How fast is it?

On an x86-64 Mac (Intel i5-8259U: AES-NI & AVX2, but no SHA-NI), next to OpenSSL 4.1 and its hand-written assembly (`make bench-openssl`: all of them):

| | PocketCrypto | OpenSSL | plain C (`PK_PORTABLE`) |
|---|---:|---:|---:|
| SHA-256 | 275 MB/s | 452 MB/s | 230 MB/s |
| SHA-512 | 422 MB/s | 693 MB/s | 340 MB/s |
| SHA3-256 | 268 MB/s | 380 MB/s | 268 MB/s |
| BLAKE2b | 568 MB/s | 777 MB/s | 585 MB/s |
| AES-128-GCM | 2910 MB/s | 5411 MB/s | 94 MB/s |
| AES-256-GCM | 2482 MB/s | 3894 MB/s | 77 MB/s |
| ChaCha20-Poly1305 | 992 MB/s | 2068 MB/s | 367 MB/s |
| X25519: a public key | **24 µs** | 45 µs | 23 µs |
| X25519: a shared secret | 69 µs | 34 µs | 68 µs |
| Ed25519: signing | **30 µs** | 45 µs | 30 µs |
| Ed25519: verifying | **63 µs** | 116 µs | 64 µs |

And post-quantum (all of it plain C, from the 32 or 64 bytes of the secret every time - OpenSSL has its keys ready):

| | PocketCrypto | OpenSSL |
|---|---:|---:|
| ML-KEM-768: a public key | **66 µs** | 257 µs |
| ML-KEM-768: encapsulating | 73 µs | 65 µs |
| ML-KEM-768: decapsulating | 155 µs | 101 µs |
| ML-DSA-44: signing | 445 µs | 347 µs |
| ML-DSA-44: verifying | 135 µs | 111 µs |
| ML-DSA-65: signing | 745 µs | 582 µs |
| ML-DSA-65: verifying | 222 µs | 180 µs |

With everything in it, it takes some 180K (110K with `-Os`).

### Testing

```sh
make test               # the official examples (NIST's, the RFCs'), every length, & what should be refused:
                        #   api:         as it is (ASan + UBSan)
                        #   api-plain:   with none of the CPU's own instructions
                        #   api-narrow:  ...and no 128-bit integers
                        #   cxx:         built as C++
make shim               # the code for SHA-NI & ARM - with their instructions played by plain C, on any x86-64
make compare            # random everything, next to OpenSSL (ROUNDS=... - 3.5 or later, for ML-KEM & ML-DSA)
make bench              # how fast; bench-openssl: next to OpenSSL
make tables             # the constants in the header, computed again
```

Every push is tested on Linux (amd64 & arm64, GCC & Clang), macOS (arm64 & Intel), Windows (MinGW, and MSVC on amd64 & arm64) and 32-bit Linux.

### Limitations

- Not reviewed by anybody else (yet!)
- No RSA, no NIST curves; no certificates, no TLS, no SSH
- No unauthenticated encryption - so, no AES-CBC or plain AES-CTR
- X-Wing is still a draft (version 11, here): it may change, before it's an RFC
- Post-quantum signatures are large, and making one takes some 80 KB of stack
- Encryption works on a whole message in memory: no streaming (cut it in pieces: each with a nonce of its own)
- Argon2id runs its lanes one after the other, without threads - and there's no secret or additional data
- `pk_decrypt` checks the tag first, then decrypts: so, it reads everything twice
- With MSVC, no ARM instructions: plain C, there

> [!IMPORTANT]
> For anything else, have a look at the [open issues](https://github.com/pocket-libs/pocket-crypto/issues) - or open a new one!

---

### License

MIT License
Copyright (c) 2026 Yanis Zafirópulos

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to
deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
IN THE SOFTWARE.
