#!/usr/bin/env python3
"""The constants in pocketcrypto.h, computed: MD5's, SHA-2's, SHA-3's, CRC-32's, multiples of
Ed25519's base point & ML-KEM's and ML-DSA's roots of unity.

    python3 tools/gen_tables.py
"""
import math, os

HEADER = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'pocketcrypto.h')

def table(kind, name, items, per_line):
    out = 'static const %s %s = {\n' % (kind, name)
    for i in range(0, len(items), per_line):
        out += '    ' + ','.join(items[i:i + per_line]) + ',\n'
    return out + '};\n'

def primes(n):
    found = []
    c = 2
    while len(found) < n:
        if all(c % p for p in found): found.append(c)
        c += 1
    return found

def root(n, k):             # floor(n ^ (1/k)), exactly
    lo, hi = 0, 1 << (n.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n: lo = mid
        else: hi = mid - 1
    return lo

def fraction(p, k, bits):   # the first bits of the fractional part of p's k-th root
    return root(p << (k * bits), k) & ((1 << bits) - 1)

out = table('uint32_t', 'pk_md5_k[64]', ['0x%08x' % int(abs(math.sin(i + 1)) * 2 ** 32) for i in range(64)], 8)
out += table('uint64_t', 'pk_sha512_k[80]', ['0x%016xu' % fraction(p, 3, 64) + 'll' for p in primes(80)], 4)
out += table('uint32_t', 'pk_sha256_k[64]', ['0x%08x' % (fraction(p, 3, 64) >> 32) for p in primes(64)], 8)
out += table('uint64_t', 'pk_sha512_start[8]', ['0x%016xull' % fraction(p, 2, 64) for p in primes(8)], 4)
out += table('uint64_t', 'pk_sha384_start[8]', ['0x%016xull' % fraction(p, 2, 64) for p in primes(16)[8:]], 4)

# (SHA-512/256's: SHA-512 itself, on its own name - with a different start)
def sha512_block(h, block):
    M = 2 ** 64 - 1
    ror = lambda x, n: (x >> n | x << (64 - n)) & M
    K = [fraction(p, 3, 64) for p in primes(80)]
    w = [int.from_bytes(block[8 * i:8 * i + 8], 'big') for i in range(16)]
    for i in range(16, 80):
        s0 = ror(w[i - 15], 1) ^ ror(w[i - 15], 8) ^ w[i - 15] >> 7
        s1 = ror(w[i - 2], 19) ^ ror(w[i - 2], 61) ^ w[i - 2] >> 6
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M)
    a, b, c, d, e, f, g, x = h
    for i in range(80):
        t = x + (ror(e, 14) ^ ror(e, 18) ^ ror(e, 41)) + (e & f ^ ~e & g) + K[i] + w[i]
        u = (ror(a, 28) ^ ror(a, 34) ^ ror(a, 39)) + (a & b ^ a & c ^ b & c)
        a, b, c, d, e, f, g, x = (t + u) & M, a, b, c, (d + t) & M, e, f, g
    return [(p + q) & M for p, q in zip(h, (a, b, c, d, e, f, g, x))]
name = b'SHA-512/256'
start = [fraction(p, 2, 64) ^ 0xa5a5a5a5a5a5a5a5 for p in primes(8)]
start = sha512_block(start, name + b'\x80' + bytes(116 - len(name) - 1 + 8) + (8 * len(name)).to_bytes(4, 'big'))
out += table('uint64_t', 'pk_sha512_256_start[8]', ['0x%016xull' % x for x in start], 4)

# SHA-3: iota's, from its shift register
def bit(t):
    r = 1
    for _ in range(t % 255):
        r <<= 1
        if r & 0x100: r ^= 0x171
    return r & 1
out += table('uint64_t', 'pk_keccak_k[24]',
             ['0x%016xull' % sum(bit(j + 7 * i) << ((1 << j) - 1) for j in range(7)) for i in range(24)], 4)

# CRC-32: 8 bytes at a time
crc = [[0] * 256 for _ in range(8)]
for i in range(256):
    c = i
    for _ in range(8): c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
    crc[0][i] = c
for t in range(1, 8):
    for i in range(256): crc[t][i] = (crc[t - 1][i] >> 8) ^ crc[0][crc[t - 1][i] & 255]
out += 'static const uint32_t pk_crc_table[8][256] = {\n'
for t in crc:
    out += '  {\n'
    for i in range(0, 256, 12): out += '    ' + ','.join('0x%x' % x for x in t[i:i + 12]) + ',\n'
    out += '  },\n'
out += '};\n'

# Ed25519
P = 2 ** 255 - 19
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)
def x_of(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P: x = x * I % P
    assert (x * x - x2) % P == 0
    return P - x if x & 1 != sign else x
def add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P)
def limbs(v): return '{' + ','.join('0x%xull' % (v >> (51 * i) & (2 ** 51 - 1)) for i in range(5)) + '}'
def entry(p): return '{%s,%s,%s}' % (limbs((p[1] + p[0]) % P), limbs((p[1] - p[0]) % P), limbs(2 * D * p[0] * p[1] % P))
BY = 4 * pow(5, P - 2, P) % P
B = (x_of(BY, 0), BY)
out += 'static const uint64_t pk_fe_d[5] = %s, pk_fe_d2[5] = %s, pk_fe_i[5] = %s;\n' % (limbs(D), limbs(2 * D % P), limbs(I))
out += '/* 1 to 8 times 16^(16 j) B (y + x, y - x, 2dxy) */\nstatic const uint64_t pk_ge_base[4][8][3][5] = {\n'
q = B
for j in range(4):
    out += '  {\n'
    r = q
    for k in range(8):
        out += '    ' + entry(r) + ',\n'
        r = add(r, q)
    out += '  },\n'
    for _ in range(64): q = add(q, q)
out += '};\n/* 1, 3, 5... 15 times B */\nstatic const uint64_t pk_ge_odd[8][3][5] = {\n'
r, twice = B, add(B, B)
for k in range(8):
    out += '    ' + entry(r) + ',\n'
    r = add(r, twice)
out += '};\n'

# ML-KEM & ML-DSA: the powers of a root of unity, in bit-reversed order (times 2^16 or 2^32, between -q/2 & q/2)
def zetas(q, root, bits, r):
    all = [pow(root, int(format(i, '0%db' % bits)[::-1], 2), q) * r % q for i in range(1 << bits)]
    return [str(x - q if x > q // 2 else x) for x in all]
out += table('int16_t', 'pk_kem_zetas[128]', zetas(3329, 17, 7, 2 ** 16), 16)
out += table('int32_t', 'pk_dsa_zetas[256]', zetas(8380417, 1753, 8, 2 ** 32), 12)

text = open(HEADER, encoding='utf-8').read()
start = text.index('/* >>> generated')
start = text.index('\n', start) + 1
end = text.index('/* <<< generated */')
open(HEADER, 'w', encoding='utf-8').write(text[:start] + out + text[end:])
print('%d bytes of tables' % len(out))
