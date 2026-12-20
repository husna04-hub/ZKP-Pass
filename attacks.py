"""Attack demonstrations. Run: python attacks.py"""
import os, time
from ec import N, mul, inv
import schnorr, auth

def replay_attack():
    s = auth.Server(); salt, Y = auth.client_register("alice", "correct horse"); s.register("alice", salt, Y)
    salt, nonce = s.challenge("alice")
    proof = auth.client_proof("alice", "correct horse", salt, nonce, s.server_id)
    return s.login("alice", nonce, proof), s.login("alice", nonce, proof)   # (genuine, replayed)

def relay_attack(bind):
    """Phishing relay: victim believes the server is 'evil.example'; attacker forwards the
    real server's challenge to the victim and the victim's proof back to the real server."""
    s = auth.Server("bank.example", bind=bind); salt, Y = auth.client_register("alice", "pw123456"); s.register("alice", salt, Y)
    salt, nonce = s.challenge("alice")                                       # attacker relays this to victim
    proof = auth.client_proof("alice", "pw123456", salt, nonce, "evil.example", bind)
    return s.login("alice", nonce, proof)                                    # True = attacker got in

def nonce_reuse_attack():
    """If a prover ever reuses nonce k with two different challenges, the secret falls out:
    s1-s2 = (c1-c2)*x  =>  x = (s1-s2)/(c1-c2) mod n."""
    x = auth.derive_secret("hunter2", b"0" * 16); Y = mul(x); k = 123456789
    (R, s1), (_, s2) = schnorr.prove(x, b"ctx-1", Y, k), schnorr.prove(x, b"ctx-2", Y, k)
    c1, c2 = schnorr.challenge(Y, R, b"ctx-1"), schnorr.challenge(Y, R, b"ctx-2")
    return (s1 - s2) * inv(c1 - c2, N) % N == x

def deterministic_nonce_safe():
    """Same inputs => same proof (no fresh randomness needed); different ctx => different nonce."""
    x = auth.derive_secret("hunter2", b"0" * 16); Y = mul(x)
    return schnorr.prove(x, b"a", Y) == schnorr.prove(x, b"a", Y) and \
           schnorr.prove(x, b"a", Y)[0] != schnorr.prove(x, b"b", Y)[0]

def offline_guess(Y, salt, dictionary):
    """Attacker with a stolen database entry guesses passwords offline."""
    for pw in dictionary:
        if mul(auth.derive_secret(pw, salt)) == Y: return pw

if __name__ == "__main__":
    print("Replay: genuine login / replayed proof ->", replay_attack())
    print("Relay attack succeeds WITHOUT server-id binding:", relay_attack(False))
    print("Relay attack succeeds WITH server-id binding   :", relay_attack(True))
    print("Nonce reuse recovers secret key:", nonce_reuse_attack(), "| deterministic nonce safe:", deterministic_nonce_safe())
    salt, Y = auth.client_register("bob", "sunshine1")
    t = time.perf_counter(); found = offline_guess(Y, salt, ["123456", "password", "qwerty", "sunshine1"])
    print(f"Offline guessing a WEAK password from the leaked Y: found {found!r} in {time.perf_counter()-t:.2f}s")
