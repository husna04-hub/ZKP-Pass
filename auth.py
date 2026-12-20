"""Password login using a Schnorr proof. The server stores only (username, salt, Y=x*G)."""
import os, hmac, hashlib
from ec import N, mul
import schnorr

def derive_secret(password: str, salt: bytes) -> int:
    """Slow, memory-hard KDF: the only thing slowing an attacker who steals Y and guesses offline."""
    d = hashlib.scrypt(password.encode(), salt=salt, n=2**16, r=8, p=1, dklen=32, maxmem=2**28)
    return int.from_bytes(d, "big") % (N - 1) + 1

def make_ctx(nonce: bytes, username: str, server_id: str, bind: bool = True) -> bytes:
    parts = [nonce, username.encode()] + ([server_id.encode()] if bind else [])
    return schnorr._enc(*parts)

# ---------------- client side ----------------
def client_register(username, password):
    salt = os.urandom(16)
    return salt, mul(derive_secret(password, salt))          # password never leaves the client

def client_proof(username, password, salt, nonce, server_id, bind=True):
    x = derive_secret(password, salt)
    return schnorr.prove(x, make_ctx(nonce, username, server_id, bind))

# ---------------- server side ----------------
class Server:
    def __init__(self, server_id="bank.example", bind=True):
        self.server_id, self.bind = server_id, bind
        self.users, self.pending = {}, {}
        self._fake_key = os.urandom(32)

    def register(self, username, salt, Y): self.users[username] = (salt, Y)

    def challenge(self, username):
        """Returns (salt, one-time nonce). Unknown users get a stable fake salt (no user enumeration)."""
        salt = self.users[username][0] if username in self.users else \
            hmac.new(self._fake_key, username.encode(), "sha256").digest()[:16]
        nonce = os.urandom(16)
        self.pending[nonce] = username
        return salt, nonce

    def login(self, username, nonce, proof):
        if self.pending.pop(nonce, None) != username: return False   # unknown/used nonce => replay blocked
        if username not in self.users: return False
        ctx = make_ctx(nonce, username, self.server_id, self.bind)
        return schnorr.verify(self.users[username][1], ctx, proof)
