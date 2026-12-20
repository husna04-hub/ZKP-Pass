"""scrypt cost sweep: key-derivation time and attacker guesses/second for N = 2^14 ... 2^17."""
import hashlib, time, ec

def t(f, n=3):
    a = time.perf_counter()
    for _ in range(n): f()
    return (time.perf_counter() - a) / n

mult = t(lambda: ec.mul(ec.N // 3))
print(f"{'n':>8}{'memory MiB':>12}{'KDF ms':>10}{'guesses/s':>12}")
for e in (14, 15, 16, 17):
    kdf = t(lambda: hashlib.scrypt(b"pw", salt=b"s" * 16, n=2**e, r=8, p=1, dklen=32, maxmem=2**29))
    print(f"{'2^' + str(e):>8}{1024 * 2**e / 2**20:>12.0f}{kdf * 1e3:>10.1f}{1 / (kdf + mult):>12.1f}")
