import os, time, hashlib, hmac
import streamlit as st, pandas as pd
import ec, schnorr, auth, attacks

st.set_page_config(page_title="ZKP-Pass", layout="wide")
st.title("ZKP-Pass: Zero-Knowledge Password Authentication")
page = st.sidebar.radio("Page", ["Register & Login", "Proof walkthrough", "Breach comparison", "Attack lab"])
st.sidebar.caption("Schnorr NIZK over secp256k1 (written from scratch) + scrypt KDF. Educational: not constant-time.")

def pt(p): return "(" + f"{p[0]:064x}"[:14] + "…, " + f"{p[1]:064x}"[:14] + "…)"
def sc(n): return f"{n:064x}"[:20] + "…"

if "server" not in st.session_state: st.session_state.server = auth.Server()
server = st.session_state.server

# ---------------------------------------------------------------- page 1
if page == "Register & Login":
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Register")
        with st.form("reg_form"):
            u = st.text_input("Username", key="r_u"); p = st.text_input("Password", type="password", key="r_p")
            go_reg = st.form_submit_button("Register")
        if go_reg:
            if not (u and p): st.warning("Enter both a username and a password.")
            elif u in server.users: st.error("User already exists")
            else:
                with st.spinner("Deriving key (scrypt)…"):
                    salt, Y = auth.client_register(u, p)
                server.register(u, salt, Y); st.success("Registered. Only the salt and public key Y went to the server.")
    with c2:
        st.subheader("Log in")
        with st.form("login_form"):
            u2 = st.text_input("Username", key="l_u"); p2 = st.text_input("Password", type="password", key="l_p")
            go_login = st.form_submit_button("Log in")
        if go_login:
            if not (u2 and p2): st.warning("Enter both a username and a password.")
            else:
                with st.spinner("Proving knowledge of the password…"):
                    salt, nonce = server.challenge(u2)
                    proof = auth.client_proof(u2, p2, salt, nonce, server.server_id)
                    ok = server.login(u2, nonce, proof)
                st.session_state.last = (u2, nonce, proof)
                (st.success if ok else st.error)("Login accepted" if ok else "Login rejected")
                with st.expander("What crossed the network", expanded=True):
                    st.write(f"username: `{u2}`   |   server nonce: `{nonce.hex()}`")
                    st.write(f"proof: R = `{pt(proof[0])}`, s = `{sc(proof[1])}`  (≈{schnorr.PROOF_BYTES} bytes)")
                    st.write("The password, its hash and the secret key x are never sent.")
        if "last" in st.session_state and st.button("Attacker replays the captured proof"):
            lu, ln, lp = st.session_state.last
            ok = server.login(lu, ln, lp)
            (st.error if ok else st.success)("Replay ACCEPTED (bad!)" if ok else "Replay rejected: the one-time nonce was already used")
    st.subheader("What the server database contains")
    if server.users:
        st.dataframe(pd.DataFrame([{"username": k, "salt": v[0].hex(), "public key Y": pt(v[1])} for k, v in server.users.items()]),
                     hide_index=True, width="stretch")
    else:
        st.caption("No users registered yet.")

# ---------------------------------------------------------------- page 2
elif page == "Proof walkthrough":
    st.write("One full Schnorr round, step by step. Everything marked *private* stays on the prover's side.")
    pw = st.text_input("Demo password", "correct horse"); tamper = st.checkbox("Tamper with the response s")
    if st.button("Run proof round"):
        x = auth.derive_secret(pw, b"demo-salt-16byte"); Y = ec.mul(x); nonce = os.urandom(16)
        ctx = auth.make_ctx(nonce, "alice", server.server_id)
        R, s = schnorr.prove(x, ctx, Y); k = schnorr.det_nonce(x, ctx); c = schnorr.challenge(Y, R, ctx)
        if tamper: s = (s + 1) % ec.N
        lhs, rhs = ec.mul(s), ec.add(R, ec.mul(c, Y))
        st.markdown("**1. Setup.** Secret x = scrypt(password) *(private)*; public key Y = x·G stored on the server.")
        st.code(f"x (private) = {sc(x)}\nY           = {pt(Y)}")
        st.markdown("**2. Verifier sends a fresh nonce.** The session context binds nonce, username and server id.")
        st.code(f"nonce = {nonce.hex()}")
        st.markdown("**3. Commitment.** Prover picks a nonce k *(private)* and sends R = k·G.")
        st.code(f"k (private) = {sc(k)}\nR           = {pt(R)}")
        st.markdown("**4. Challenge (Fiat-Shamir).** c = H(G, Y, R, context): the hash plays the verifier's random challenge.")
        st.code(f"c = {sc(c)}")
        st.markdown("**5. Response.** s = k + c·x mod n. Because k is random, s alone reveals nothing about x.")
        st.code(f"s = {sc(s)}")
        st.markdown("**6. Verification.** Check s·G == R + c·Y (true exactly when the prover knew x).")
        st.code(f"s·G       = {pt(lhs)}\nR + c·Y   = {pt(rhs)}")
        (st.success if lhs == rhs else st.error)("Equal: proof ACCEPTED" if lhs == rhs else "Not equal: proof REJECTED")
        st.info("The verifier saw only Y, R, c, s. It never saw x or k.")

# ---------------------------------------------------------------- page 3
elif page == "Breach comparison":
    @st.cache_resource
    def stores():
        demo = {"alice": "correct horse battery staple", "bob": "sunshine1"}
        sha, zkp, mac = {}, {}, {}
        for u, pw in demo.items():
            salt = os.urandom(16)
            sha[u] = (salt, hashlib.sha256(salt + pw.encode()).hexdigest())
            zkp[u] = (salt, ec.mul(auth.derive_secret(pw, salt)))
            mac[u] = auth.derive_secret(pw, salt).to_bytes(32, "big")     # shared-secret (HMAC challenge-response) style
        return sha, zkp, mac
    sha, zkp, mac = stores()
    st.write("Three ways a server might store credentials. An attacker has just dumped each database.")
    a, b, c = st.columns(3)
    a.markdown("**Salted SHA-256**"); a.dataframe(pd.DataFrame([{"user": u, "salt": s.hex()[:8] + "…", "hash": h[:16] + "…"} for u, (s, h) in sha.items()]), hide_index=True)
    b.markdown("**HMAC shared secret**"); b.dataframe(pd.DataFrame([{"user": u, "key": k.hex()[:16] + "…"} for u, k in mac.items()]), hide_index=True)
    c.markdown("**ZKP-Pass (public key)**"); c.dataframe(pd.DataFrame([{"user": u, "Y": pt(Y)} for u, (s, Y) in zkp.items()]), hide_index=True)
    words = ["123456", "password", "qwerty", "letmein", "sunshine1", "iloveyou", "admin123", "welcome1"]
    if st.button("Run attacker (8-word dictionary)"):
        rows = []
        with st.spinner("Attacking…"):
            for name, check in [("Salted SHA-256", lambda u, g: hashlib.sha256(sha[u][0] + g.encode()).hexdigest() == sha[u][1]),
                                ("ZKP-Pass", lambda u, g: ec.mul(auth.derive_secret(g, zkp[u][0])) == zkp[u][1])]:
                for u in ("alice", "bob"):
                    t0, found, n = time.perf_counter(), None, 0
                    for g in words:
                        n += 1
                        if check(u, g): found = g; break
                    rows.append({"store": name, "user": u, "result": f"cracked: {found}" if found else "not in dictionary",
                                 "guesses": n, "seconds": round(time.perf_counter() - t0, 3)})
        for u in ("alice", "bob"):
            nonce = os.urandom(16); resp = hmac.new(mac[u], nonce, "sha256").digest()
            ok = hmac.compare_digest(resp, hmac.new(mac[u], nonce, "sha256").digest())
            rows.append({"store": "HMAC shared secret", "user": u, "result": "LOGS IN IMMEDIATELY with the stolen key" if ok else "-", "guesses": 0, "seconds": 0})
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        st.info("Honest takeaway: a weak password (bob) still falls to offline guessing against ZKP-Pass; zero knowledge does not fix weak passwords. "
                "What differs: (1) each guess costs scrypt + an EC multiplication, far more than one SHA-256; "
                "(2) the leaked Y cannot be used to log in, unlike a stolen shared secret; (3) strong passwords (alice) survive.")

# ---------------------------------------------------------------- page 4
else:
    st.write("Run each attack against the real protocol code.")
    if st.button("1. Replay a captured proof"):
        g, r = attacks.replay_attack(); st.write(f"Genuine login accepted: **{g}**, replayed proof accepted: **{r}**")
        (st.success if (g and not r) else st.error)("Replay blocked by the one-time server nonce")
    if st.button("2. Phishing relay (evil.example relays to bank.example)"):
        with st.spinner("Running both variants…"):
            w, b = attacks.relay_attack(False), attacks.relay_attack(True)
        st.error(f"WITHOUT server-id in the challenge hash: attacker logged in = {w}")
        st.success(f"WITH server-id binding: attacker logged in = {b}")
    if st.button("3. Nonce reuse leaks the secret key"):
        ok = attacks.nonce_reuse_attack()
        st.error(f"Secret key recovered from two proofs sharing k: {ok}")
        st.latex(r"x = (s_1 - s_2)\,(c_1 - c_2)^{-1} \bmod n")
        st.success(f"Countermeasure: deterministic nonce k = H(x, context). Safe: {attacks.deterministic_nonce_safe()}")
    if st.button("4. Forge a proof knowing only the public key"):
        Y = ec.mul(auth.derive_secret("hunter2", b"0" * 16))
        ok = schnorr.verify(Y, b"ctx", (ec.mul(7), 7))
        (st.error if ok else st.success)("Forgery ACCEPTED" if ok else "Forged proof rejected: without x the check s·G = R + c·Y fails")
