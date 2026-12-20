"""Schnorr non-interactive zero-knowledge proof of knowledge of x where Y = x*G
(Fiat-Shamir transform of Schnorr identification; cf. RFC 8235)."""
import hashlib
from ec import G, N, mul, add, on_curve, point_bytes, inv

def _enc(*parts):  # unambiguous length-prefixed encoding
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)

def h_scalar(*parts):
    return int.from_bytes(hashlib.sha256(b"ZKP-Pass/v1" + _enc(*parts)).digest(), "big") % N

def challenge(Y, R, ctx):
    """Fiat-Shamir challenge. ctx binds the proof to a session (nonce, user, server id)."""
    return h_scalar(point_bytes(G), point_bytes(Y), point_bytes(R), ctx)

def det_nonce(x, ctx):
    """Deterministic nonce (RFC 6979 spirit): a function of secret AND context, so it can
    never repeat across different contexts and needs no good RNG at proving time."""
    return h_scalar(b"nonce", x.to_bytes(32, "big"), ctx) or 1

def prove(x, ctx, Y=None, k=None):
    Y = Y or mul(x)
    k = det_nonce(x, ctx) if k is None else k       # explicit k exists only for the attack demo
    R = mul(k)
    s = (k + challenge(Y, R, ctx) * x) % N
    return (R, s)

def verify(Y, ctx, proof):
    R, s = proof
    if Y is None or not on_curve(Y) or R is None or not on_curve(R): return False  # reject invalid points
    if not (1 <= s < N): return False
    c = challenge(Y, R, ctx)
    return mul(s) == add(R, mul(c, Y))              # s*G == R + c*Y

PROOF_BYTES = 33 + 32   # compressed point R + scalar s
