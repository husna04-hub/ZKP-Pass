# ZKP-Pass
Zero-Knowledge Password Authentication and Credential Leak Defense System
ZKP-Pass: Zero-Knowledge Password Authentication and Credential Leak Defense System
A password-login demonstrator in which the user proves knowledge of a password-derived secret with a Schnorr non-interactive zero-knowledge proof (Fiat-Shamir) over secp256k1. The password, its hash and the secret key are never sent; the server stores only (username, salt, Y = x*G). The elliptic-curve arithmetic and the Schnorr proof are written from scratch.
What it demonstrates
Schnorr NIZK login with a one-time server nonce (replay blocked) and a challenge hash bound to username and server id (phishing relay blocked).
Deterministic nonce k = H(x, ctx); the nonce-reuse attack that leaks the key, and why the countermeasure works.
scrypt key derivation (N = 2^16) and a measured cost/security trade-off against an offline attacker.
What an attacker gets from a leaked salted-SHA-256 database, a shared-secret (HMAC) database and a ZKP public-key database.
Honest limit: zero knowledge protects the login exchange, not weak passwords. A stolen public key still allows offline guessing; scrypt only raises the cost per guess.
Files
File
Purpose
ec.py
secp256k1 arithmetic from scratch (add, double, double-and-add, curve check)
schnorr.py
Fiat-Shamir challenge, deterministic nonce, prove / verify
auth.py
scrypt key derivation, session context, client registration/proof, server with one-time nonces
attacks.py
replay, relay, nonce-reuse, deterministic-nonce and offline-guessing demonstrations
app.py
Streamlit application (Register & Login, Proof walkthrough, Breach comparison, Attack lab)
test_zkp.py
15 automated tests
bench.py, sweep.py
latency / guessing-rate benchmark and scrypt-cost sweep
requirements.txt
Python dependencies

Requirements
Python 3.10 or newer (tested with Python 3.14.5 on Windows 11). About 128 MiB of free memory is needed for the highest scrypt setting.
How to run
From the project folder:
pip install -r requirements.txt
pytest -v                 # expect: 15 passed
python attacks.py         # prints the attack results
python bench.py           # timing table; writes bench.png
python sweep.py           # scrypt cost sweep (N = 2^14 ... 2^17)
streamlit run app.py      # opens the web app at http://localhost:8501
If pip is not found, use python -m pip install -r requirements.txt.
How to test and what to expect
pytest -v runs 15 tests: curve vectors, agreement with the cryptography library on random scalars, correct login, wrong password, unknown user, replay, tampered proof, off-curve point, relay with/without binding, nonce reuse, deterministic nonce.
python attacks.py prints: replay (True, False); relay True without server-id binding and False with it; nonce reuse recovers the key True; offline guessing finds the weak password sunshine1.
In the app: register a user, log in (accepted), log in with a wrong password (rejected), then click "Attacker replays the captured proof" (rejected). Use the other pages for the walkthrough, breach comparison and attack lab.
Results (from my machine: i5-1035G1, 12 GB RAM, Python 3.14.5)
Pure-Python timings vary between runs; use the ratios, not the absolute numbers. Proof size: 65 bytes. Prove about 11 ms, verify about 19 ms, scrypt (N = 2^16) about 313 ms. Attacker guesses/second on a stolen database: salted SHA-256 about 804,505; PBKDF2-600k 2.3; ZKP-Pass 3.1.
Limitations
Not constant-time; affine coordinates and pure Python; client and server run in one process with in-memory storage (no TLS, rate limiting or lockout); no key agreement or session management after login; one machine, one benchmark environment.
References, libraries and tools
C. P. Schnorr, "Efficient signature generation by smart cards," J. Cryptology, 1991.
A. Fiat and A. Shamir, "How to prove yourself," CRYPTO '86, 1987.
RFC 8235 (Schnorr NIZK), RFC 9807 (OPAQUE), RFC 7914 (scrypt), RFC 8018 (PBKDF2), RFC 6979 (deterministic nonces), RFC 2945 (SRP).
SEC 2: Recommended Elliptic Curve Domain Parameters (secp256k1).
Libraries: Python standard library (hashlib, hmac, os), cryptography (tests only), pytest, streamlit, pandas, matplotlib.
Datasets: none used.
AI tools: Claude (Anthropic) was used to discuss project options, draft code structure, experiments, the application, the report and the slides. I ran, tested and reproduced everything on my own machine. (Edit this line so it states exactly what you did.)
