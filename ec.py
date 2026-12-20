"""secp256k1 elliptic-curve arithmetic written from scratch (affine coordinates).
NOT constant-time: fine for a course demo, never for production."""
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141   # group order
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
# curve: y^2 = x^3 + 7 over GF(P).  The point at infinity (identity) is None.

def inv(a, m=P): return pow(a, -1, m)

def on_curve(pt):
    if pt is None: return True
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - x * x * x - 7) % P == 0

def neg(pt): return None if pt is None else (pt[0], (-pt[1]) % P)

def add(p, q):
    if p is None: return q
    if q is None: return p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2:
        if (y1 + y2) % P == 0: return None          # p + (-p) = infinity
        lam = 3 * x1 * x1 * inv(2 * y1) % P          # doubling
    else:
        lam = (y2 - y1) * inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)

def mul(k, pt=G):
    """Double-and-add scalar multiplication."""
    k %= N
    acc, addend = None, pt
    while k:
        if k & 1: acc = add(acc, addend)
        addend = add(addend, addend)
        k >>= 1
    return acc

def point_bytes(pt): return pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
