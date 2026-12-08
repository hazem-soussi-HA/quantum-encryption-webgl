# Quantum Encryption in Graphic — WebGL × C/WebAssembly

**Quantum encryption**, visualized in WebGL and computed by a
**real C core compiled to WebAssembly** (`src/crypto.c` → `crypto.wasm`).
Change the seed/plaintext and the picture changes — the shaders are fed
byte-for-byte by the C/Wasm output.

Two ideas that are often confused, kept separate here:

- **Quantum encryption proper (QKD):** the secret key's security comes from
  *physics* — no-cloning and measurement disturbance. If Eve measures the
  photons, she necessarily corrupts them, and the corruption is detectable
  as a quantum bit-error rate (QBER). BB84 (1984) is the flagship protocol.
- **Post-quantum cryptography (PQC):** *classical* algorithms (ML-KEM,
  ML-DSA, …) whose math is believed hard even for a quantum computer
  (Shor's algorithm breaks RSA/ECC; Grover's weakens symmetric ciphers,
  which is why AES-256/ChaCha stay comfortable). PQC runs on ordinary
  computers and needs no photons.

QKD distributes keys; AES/ChaCha then encrypt the data with them.

**Live on secure Nginx:** https://localhost:8444
(HTTP http://localhost:8081 → 301 redirect, self-signed cert — accept the
browser warning once for `localhost`.)
**Public live demo (GitHub Pages):** https://hazem-soussi-ha.github.io/quantum-encryption-webgl/

## Contact — for the right people, safely

📬 **Professional email: hazem.soussi@gmail.com**

Welcome: grant/funding discussions, research collaboration, commissioned
QKD/PQC simulators and teaching/front-end work, and serious technical
questions about this code. Please include who you are, what you propose,
and links that can be verified independently.

Boundaries that keep this channel safe for both sides:
- **Never send secrets by email** — no seed phrases, private keys, passwords,
  tokens, or identity documents. No legitimate grant, sponsor, or client
  process asks for them; anyone who does is impersonating somebody.
- Scam pattern to expect: "pay a small fee to unlock your grant/prize."
  There is never a fee to *receive* funding. Verify senders on the official
  domain (Gitcoin, Octant, ETHGlobal, GitHub) before replying to anything
  about money.
- This address is for professional contact only — no personal mail, no
  phone/WhatsApp. Sharing knowledge publicly, reachability professionally,
  and personal life privately is deliberate.

## Methods shown

| Card | Method | Standard | In this demo |
|---|---|---|---|
| **BB84 QKD** ⚛ | Bennett–Brassard 1984 | C **simulation** of the real protocol: clean QBER 0%, intercept-resend Eve ~25% → abort (>11%) |
| ChaCha20-Poly1305 AEAD | RFC 8439 (+ XChaCha sibling) | **Real C**, vector-verified |
| ML-KEM (Kyber) · PQC | NIST FIPS 203 (2024) | C toy, correct algebra (n=32,k=2,q=3329) |
| FHE (BFV-style) · PQC-adjacent | BFV/CKKS family | C toy, correct RLWE flow (n=16) |
| ML-DSA + SLH-DSA · PQC | FIPS 204 / 205 (2024) | Schematic flow on real Keccak sponge |
| AES-256-GCM | FIPS 197 / SP 800-38D | **Real C** block core, FIPS-197 verified |
| Hybrid PQ + Double Ratchet | TLS 1.3 / Signal | Schematic chain on real SHA3 + XChaCha20 |

The BB84 card runs Alice/Bob/Eve over 256 simulated photons: basis sifting,
QBER estimation, abort decision, and privacy amplification (SHA3 of the
sifted key). The distilled key then one-time-pad-encrypts your plaintext —
quantum-distributed key, classical encryption of the message, end to end.

## About the author — physics studies, demonstrated in code

Competence here is meant to be *checked*, not claimed. Each physics/crypto
concept below is implemented in `src/crypto.c`, exercised by native test
vectors (`make test_crypto`), and visible live in the browser:

| Competence (this period's studies) | Demonstrated by | Observable evidence |
|---|---|---|
| Photon polarization & conjugate bases (Z rectilinear / X diagonal) | `dc_bb84_qkd` — Alice/Bob basis & bit generation | WebGL polarization glyphs per photon |
| Measurement disturbance (the physics behind QKD security) | Intercept-resend Eve resending her measured state | QBER 28.47% → abort, vs 0.00% clean |
| Basis sifting & QBER statistics | Matching-basis selection, error-rate estimation | 144/256 sifted bits in the test-vector run |
| Key distillation / privacy amplification | SHA3-256 over packed sifted bits (Alice & Bob) | Keys match clean, diverge under Eve |
| Quantum threat models (Shor vs RSA/ECC, Grover vs symmetric) | ML-KEM card framing + AES-256/ChaCha 256-bit rationale | Separate "quantum" vs "post-quantum" cards |
| Module-LWE lattice algebra (PQC) | `dc_lattice_toy` (t = A·s+e, decode threshold q/4) | Roundtrip verified, 8/8 seeds |
| RLWE homomorphic evaluation | `dc_fhe_toy` — `Enc(a)+3·Enc(b)` evaluated before decrypting | 54/54 seed/value combinations |
| Authenticated encryption construction | RFC 8439 AEAD (encrypt-then-MAC, tag verification) | Official test vector + tamper rejection |

Formal credentials are available to serious collaborators on request
(**hazem.soussi@gmail.com**); the public record of the work itself is this
repository — clone it, run the tests, and try to break the physics.

## Contribution & precious resources

This repository is the public showcase of its author's quantum-physics studies
this period — every claim above is checkable by running the tests.

**Contribution trail:** (1) BB84 QKD simulated in real C→Wasm
(`dc_bb84_qkd`: bases, sifting, QBER abort >11%, privacy amplification);
(2) polarization/QBER made visible in WebGL, fed byte-for-byte by the C core;
(3) verified ChaCha20-Poly1305/SHA3-256/AES-256 cores and ML-KEM/FHE lattice
algebra at toy parameters with correct flow; (4) MIT-licensed open record with
test vectors and security notes.

**Precious resources** (also rendered on the live page, `#resources`):
Bennett & Brassard 1984 (BB84) · Ekert 1991 (*PRL* 67, 661) ·
Gisin et al. 2002 (*Rev. Mod. Phys.* 74, 145) · Scarani et al. 2009
(*Rev. Mod. Phys.* 81, 1301) · Lo–Ma–Chen 2005 decoy states (*PRL* 94, 230504) ·
Nielsen & Chuang, *Quantum Computation and Quantum Information* ·
Watrous, *The Theory of Quantum Information* · NIST FIPS 203/204/205 (2024).

**Interesting data:** BB84 (1984) · ~50% sifting yield · 25% theoretical QBER
from intercept-resend Eve · ~11% QBER abort threshold · CHSH Tsirelson bound
2√2 ≈ 2.828 vs classical ≤2 · FIPS 203/204/205 published 2024.

## Rewards, decentralized income & ethics — feasibility

**Verdict:** feasible as a *public-good / education + services* project;
**not** feasible — and not ethical — as a product that sells "quantum
encryption" (this browser demo *simulates* BB84; there are no photons, no
certified hardware, no production ML-KEM) or as a token that promises
returns from a teaching toy. The rewardable asset is the thing that already
works: an interactive, byte-for-byte C/Wasm visualization of QKD + PQC at
the moment NIST-standardized post-quantum migration is becoming urgent.

| Channel | Feasibility | Notes |
|---|---|---|
| B2B services (custom simulators, teaching/QKD-lab visualizations, PQC-migration workshops) | ★★★★☆ | Most realistic cash; fund the open core. Not "decentralized", but honest. |
| Hackathons (ETHGlobal-style, PQC-for-wallets angle) | ★★★☆☆ | Fast prize feedback; needs a sharp use-case, not just a demo. |
| Quadratic/public-goods funding (Gitcoin GG, Octant, EF small grants) | ★★★☆☆ | Rewards open-source education; needs community, docs, and traction to win rounds. |
| GitHub Sponsors / Open Collective | ★★☆☆☆ | Slow, transparent; grows with users. |
| DeSci / research DAO grants | ★★☆☆☆ | Possible for QKD-education research; grant cycles are slow and competitive. |
| Token / NFT sale | ★☆☆☆☆ | **Recommended: no.** A token promising returns from a simulation is a legal + ethical hazard (securities risk, misrepresentation), and one-off hype money is not sustainability. |

Ethical rules this project follows, whatever funds it:

1. **Truth in labeling** — "simulated QKD" is said everywhere; never sold as
   quantum-secure communication. No production keys, no customer data.
2. **Open by default** — MIT-style open source, reproducible builds
   (`make crypto.wasm`), no backdoors, local-only computation (no tracking).
3. **No token promises** — grants/donations fund maintenance and teaching,
   never marketed as an investment. Any future treasury: public multisig
   (e.g. Safe), published spending.
4. **Defensive dual-use only** — public, published protocols (BB84, FIPS 203),
   taught to *defend* against quantum threats ("harvest now, decrypt later").
5. **Accessible** — free to learn from anywhere; paid work is customization
   and services, never paywalling the security education itself.

Roadmap: polish + docs → public-goods grant applications → hackathon with a
wallet/PQC use-case → first paid simulator/training commissions → stable
grant/service mix funding maintenance.

### How the income actually arrives — and the paperwork that protects you

*General information, not legal/tax advice — confirm with a lawyer/accountant
in your country before signing anything large.*

**Set up receiving first (once, ~1 hour):**
1. Self-custody EVM wallet for receiving (hardware wallet preferred; the
   seed phrase is never shared with anyone, for any reason).
2. A project **Safe multisig** (e.g. 2-of-3) as the *public* payout address:
   grants and clients pay it; spending needs 2 signatures. Test with 0.01 first.
3. A regulated exchange account (KYC) + a normal bank/Wise account to convert
   stablecoins to local currency when needed. Keep a simple ledger:
   date · source · amount · tx hash/invoice № (grants, donations, and client
   income are taxed differently in most places).

**Per channel — rail + contract/assurance:**
- **Gitcoin GG / Octant (public-goods grants):** register the project with
  the Safe as payout address; after the round, funds are disbursed on-chain
  to that address per the round's terms. *Assurance:* the round's grant
  agreement lists deliverables/reporting and refund (clawback) only if funds
  are misused; programs may ask identity/tax forms (e.g. W-8BEN for
  non-US persons). Never pay any "claim fee" or enter a seed phrase —
  grant impersonation scams do exactly that.
- **Hackathons:** prize paid to the wallet specified in the official rules
  (often ETH/stablecoins), usually weeks after judging. *Assurance:* the
  rules are the contract — check IP terms (typically yours, often requiring
  open source) and, if teamed, sign a written prize-split agreement
  *before* building.
- **B2B commissions (simulators/training):** bank/Wise transfer *or*
  stablecoins, **by milestone** (e.g. 40% upfront / 30% mid-demo / 30% on
  delivery). *Assurance:* a signed services agreement covering scope,
  deliverables, schedule, price + currency, late-payment and termination
  terms, IP (client owns the custom build; you keep the pre-existing open
  core + a license-back), confidentiality, a liability cap, and governing
  law. No final source files before the final milestone clears.
- **GitHub Sponsors / Open Collective:** GitHub pays via Stripe to your bank;
  Open Collective pays via its fiscal host. *Assurance:* their platform
  terms; publish a public ledger of what arrived and what it funded —
  transparency is what makes the next donor/grader trust you.

**Red lines:** no token sales promising returns; no "pay a fee to unlock
your grant"; no client who won't sign anything (walk away); no seed phrase,
ever, to anyone.

### "Just by sharing the simulation — how do I receive?"

Sharing itself pays **$0 automatically** — nobody pays per view or per share.
Sharing is the top of the funnel; money arrives only at these taps:

```
share public link ──► visitor runs BB84 ──► taps one of:
  1. 💛 Donate (Gitcoin project page / Open Collective)
        crypto → your Safe multisig · card → fiscal host → your bank
  2. ⭐ Become a sponsor (GitHub Sponsors, monthly)
        Stripe → your bank
  3. 🗳 Vote in a funding round (Gitcoin GG / Octant epoch)
        matching pool → your Safe, after the round/epoch ends
```

Example (illustration only): one person donates $10 during a GG round;
quadratic matching may add grant-pool money on top; the total lands in the
project Safe in one on-chain payout after the round.

Prerequisites before sharing pays anything:
1. **A public URL** — `localhost:8444` only works on your machine. Deploy a
   static mirror first (GitHub Pages / Netlify / Vercel, free) and share
   *that* link.
2. **A payout destination to link to** — Gitcoin project page and/or Open
   Collective collective and/or GitHub Sponsors, all pointing at the project
   Safe multisig (crypto) or your bank (fiat). No address, no receiving.
3. **Proof of impact to show funders** — visitors, stars/forks, screenshots/
   video of the Eve-detection run. Rounds allocate by votes and impact,
   not by link clicks alone.

There is no reliable "share-to-earn" money: schemes that pay you for shares
in a token are overwhelmingly hype/scam-shaped. Donations, sponsors, and
grants — in that order — are the honest path from sharing to income.

## Build

```sh
# native test vectors (SHA3, ChaCha20, HChaCha20, Poly1305, AEAD, AES-256,
# lattice-toy roundtrip, FHE-toy Enc(a)+3·Enc(b), BB84 clean-vs-Eve QBER)
make test_crypto && ./test_crypto      # → RESULT: ALL PASS

# C → WebAssembly (clang wasm32 freestanding, no Emscripten needed)
make crypto.wasm
```

## Serve (secure Nginx)

vhost `/etc/nginx/sites-available/deep-encryption` (symlinked to sites-enabled):

- `https://localhost:8444` — TLS 1.2/1.3, session tickets off, security
  headers, CSP with `'wasm-unsafe-eval'`, `application/wasm` MIME,
  only `src/crypto.c` exposed for the in-page source viewer
  (`/src/*`, `/test/`, `/Makefile`, dotfiles denied)
- `http://localhost:8081` — 301 → HTTPS

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj "/CN=localhost/O=Deep Encryption WebGL" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout /etc/nginx/ssl/deep-encryption/deep.key \
  -out   /etc/nginx/ssl/deep-encryption/deep.crt
nginx -t && nginx -s reload   # or: nginx  (if not running)
```

## Files

- `src/crypto.c` — self-contained crypto core (no libc): **BB84 QKD simulation
  (`dc_bb84_qkd`)**, ChaCha20, HChaCha20/XChaCha20, Poly1305, ChaCha20-Poly1305
  AEAD, Keccak-f1600/SHA3-256, AES-256 (GF(2⁸)-generated S-box), ML-KEM-style
  lattice toy, BFV-style FHE toy, SHA3 ratchet step.
- `index.html`, `styles.css`, `app.js` — WebGL front-end (7 GLSL shaders,
  one per method), Wasm driver, C source viewer, avalanche/QBER tester.
- `test/test_crypto.c` — native test vectors.
- `Makefile` — native + wasm32 builds.

> Educational demo: the toys are **not** production ML-KEM/BFV, and the BB84
> card is a classical **simulation** of quantum measurement statistics — there
> are no photons in a browser. Real QKD needs a quantum channel plus an
> authenticated classical channel. For production PQC use vetted libraries
> (liboqs, libsodium, OpenSSL).
