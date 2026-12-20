import os, random
import pytest
from cryptography.hazmat.primitives.asymmetric import ec as cec
import ec, schnorr, auth, attacks

def test_known_vectors():                      # published secp256k1 multiples of G
    assert ec.mul(2)[0] == 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
    assert ec.mul(3)[0] == 0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9

def test_group_order_gives_infinity(): assert ec.mul(ec.N) is None

def test_matches_cryptography_library():       # independent cross-check on random scalars
    for _ in range(15):
        k = random.randrange(1, ec.N)
        n = cec.derive_private_key(k, cec.SECP256K1()).public_key().public_numbers()
        assert ec.mul(k) == (n.x, n.y)

def test_add_properties():
    a, b = random.randrange(1, ec.N), random.randrange(1, ec.N)
    assert ec.add(ec.mul(a), ec.mul(b)) == ec.mul(a + b)
    assert ec.add(ec.mul(a), ec.neg(ec.mul(a))) is None
    assert ec.on_curve(ec.mul(a))

def setup(pw="correct horse"):
    s = auth.Server(); salt, Y = auth.client_register("alice", pw); s.register("alice", salt, Y); return s

def login(s, pw="correct horse"):
    salt, nonce = s.challenge("alice")
    return nonce, auth.client_proof("alice", pw, salt, nonce, s.server_id)

def test_correct_password_logs_in():
    s = setup(); nonce, p = login(s); assert s.login("alice", nonce, p)

def test_wrong_password_rejected():
    s = setup(); nonce, p = login(s, "wrong"); assert not s.login("alice", nonce, p)

def test_unknown_user_rejected():
    s = setup(); salt, nonce = s.challenge("mallory"); assert not s.login("mallory", nonce, ((1, 1), 1))

def test_replay_rejected(): assert attacks.replay_attack() == (True, False)

def test_proof_for_other_nonce_rejected():
    s = setup(); _, p = login(s); _, nonce2 = s.challenge("alice"); assert not s.login("alice", nonce2, p)

def test_tampered_proof_rejected():
    s = setup(); nonce, (R, sc) = login(s); assert not s.login("alice", nonce, (R, (sc + 1) % ec.N))

def test_invalid_point_rejected():
    assert not schnorr.verify((1, 2), b"x", (ec.G, 5))        # (1,2) is not on the curve

def test_relay_attack_needs_binding():
    assert attacks.relay_attack(False) is True                 # vulnerable without binding
    assert attacks.relay_attack(True) is False                 # blocked with server-id binding

def test_nonce_reuse_leaks_key(): assert attacks.nonce_reuse_attack()
def test_deterministic_nonce_is_safe(): assert attacks.deterministic_nonce_safe()

def test_stored_value_is_not_password_equivalent():
    s = setup(); salt, Y = s.users["alice"]
    nonce = os.urandom(16)                                      # attacker holds only (salt, Y)
    assert not s.login("alice", nonce, ((ec.G), 1))
