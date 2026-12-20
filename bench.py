"""Latency, proof size, and attacker guessing cost against three credential stores."""
import time, hashlib, os
import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
import ec, schnorr, auth

def t(f, n=5):
    a = time.perf_counter()
    for _ in range(n): f()
    return (time.perf_counter() - a) / n

x = auth.derive_secret("pw", b"s" * 16); Y = ec.mul(x); ctx = b"ctx"; pr = schnorr.prove(x, ctx, Y)
salt = os.urandom(16)
r = {"scalar mult (ms)": t(lambda: ec.mul(x)) * 1e3,
     "prove (ms)": t(lambda: schnorr.prove(x, ctx, Y)) * 1e3,
     "verify (ms)": t(lambda: schnorr.verify(Y, ctx, pr)) * 1e3,
     "scrypt KDF (ms)": t(lambda: auth.derive_secret("pw", salt)) * 1e3,
     "PBKDF2-600k (ms)": t(lambda: hashlib.pbkdf2_hmac("sha256", b"pw", salt, 600_000), 2) * 1e3}
for k, v in r.items(): print(f"{k:<20}{v:>10.2f}")
print(f"proof size: {schnorr.PROOF_BYTES} bytes (R compressed 33 + s 32)")

# attacker view: guesses per second against each leaked database format
g = {"Salted SHA-256": 1 / t(lambda: hashlib.sha256(salt + b"pw").digest(), 20000),
     "PBKDF2-600k": 1 / (r["PBKDF2-600k (ms)"] / 1e3),
     "ZKP-Pass (scrypt + EC mult)": 1 / ((r["scrypt KDF (ms)"] + r["scalar mult (ms)"]) / 1e3)}
print("\nAttacker offline guesses/second on a stolen database (this machine, pure Python):")
for k, v in g.items(): print(f"  {k:<30}{v:>14,.1f}")
plt.figure(figsize=(6, 3.5)); plt.bar(g.keys(), g.values()); plt.yscale("log")
plt.ylabel("attacker guesses / s (log)"); plt.xticks(rotation=12, fontsize=8); plt.tight_layout(); plt.savefig("bench.png", dpi=150)
