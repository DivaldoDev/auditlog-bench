#!/usr/bin/env python3
"""Ed25519 em Python puro — implementação de referência do RFC 8032, Apêndice A.

Existe como FALLBACK. Quando `cryptography` está disponível, é ela que assina e
verifica (ver signing.py), porque uma verificação em Python puro custa milissegundos
e t_att mediria o interpretador em vez do mecanismo. O fallback garante que o
artefato roda em uma máquina sem dependência externa nenhuma — reprodutibilidade
vale mais que velocidade em quem só quer conferir o resultado.

Qual backend produziu cada número fica registrado no meta.json da rodada; sem
isso, comparar t_att entre execuções não faria sentido.

Código deliberadamente próximo do texto do RFC: este não é lugar para
originalidade. Não otimizar.
"""

import hashlib

p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493

# d = -121665/121666 (mod p)
d = -121665 * pow(121666, p - 2, p) % p
modp_sqrt_m1 = pow(2, (p - 1) // 4, p)


def sha512(s):
    return hashlib.sha512(s).digest()


def inv(x):
    return pow(x, p - 2, p)


# Coordenadas estendidas (X, Y, Z, T) com X*Y = Z*T.
def point_add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def point_mul(s, P):
    Q = (0, 1, 1, 0)                      # elemento neutro
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q


def point_equal(P, Q):
    # Comparação projetiva: normalizar por Z seria um inverso modular a mais.
    if (P[0] * Q[2] - Q[0] * P[2]) % p != 0:
        return False
    return (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * inv(d * y * y + 1) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if x * x % p != x2:
        x = x * modp_sqrt_m1 % p
    if x * x % p != x2:
        return None                       # y não está na curva
    if (x & 1) != sign:
        x = p - x
    return x


g_y = 4 * inv(5) % p
g_x = recover_x(g_y, 0)
G = (g_x, g_y, 1, g_x * g_y % p)


def point_compress(P):
    zinv = inv(P[2])
    x = P[0] * zinv % p
    y = P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def point_decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def secret_expand(secret):
    if len(secret) != 32:
        raise ValueError("chave privada Ed25519 tem 32 bytes")
    h = sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8                   # clamping do RFC 8032
    a |= 1 << 254
    return a, h[32:]


def secret_to_public(secret):
    a, _ = secret_expand(secret)
    return point_compress(point_mul(a, G))


def sign(secret, msg):
    a, prefix = secret_expand(secret)
    A = point_compress(point_mul(a, G))
    r = int.from_bytes(sha512(prefix + msg), "little") % q
    Rs = point_compress(point_mul(r, G))
    h = int.from_bytes(sha512(Rs + A + msg), "little") % q
    s = (r + h * a) % q
    return Rs + int.to_bytes(s, 32, "little")


def verify(public, msg, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    A = point_decompress(public)
    R = point_decompress(signature[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= q:                            # assinatura não-canônica: rejeitar
        return False
    h = int.from_bytes(sha512(signature[:32] + public + msg), "little") % q
    return point_equal(point_mul(s, G), point_add(R, point_mul(h, A)))
