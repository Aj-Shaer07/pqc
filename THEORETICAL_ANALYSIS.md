# Theoretical & Formal Security Analysis — PQC Dual-Threshold Drone Swarm

**Companion Artifacts:**
- ProVerif Symbolic Model 1 (Runtime, Rekey & Epoch-2): [`pqc-drone-swarm/formal/pqc_swarm.pv`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/pqc_swarm.pv)
- ProVerif Symbolic Model 2 (Bootstrap, Signed Registry & 2-of-3 GS Quorum): [`pqc-drone-swarm/formal/pqc_swarm_bootstrap_quorum.pv`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/pqc_swarm_bootstrap_quorum.pv)
- Reproducible Numerical Verifier: [`pqc-drone-swarm/formal/verify_theory.py`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/verify_theory.py)
- Empirical Baseline Data: [`workstation_test/baseline_comparison_xeon.json`](file:///home/aj-shaer/Desktop/pqc/workstation_test/baseline_comparison_xeon.json), [`workstation_test/benchmark_results_full _100.csv`](file:///home/aj-shaer/Desktop/pqc/workstation_test/benchmark_results_full%20_100.csv)

All symbols follow the canonical notation in [`PROJECT_STATE.md`](file:///home/aj-shaer/Desktop/pqc/PROJECT_STATE.md): fleet size $n$, approval threshold $k_a$, Shamir reconstruction threshold $k_s$ ($2 \le k_s \le k_a \le n$), multi-operator GS threshold $m \le n_{\text{gs}}$, statistical sample size $N$, finite field $\mathbb{F}_p$ with $p = 2^{521}-1$, replay window $W$ ($W = \pm 5.0\text{ s}$ default in `DroneNode`, $30.0\text{ s}$ configurable in Docker daemons), and packet loss rate $p_{\text{loss}}$.

---

## 1. Formal System Model & Adversarial Capabilities

### 1.1 Principals & Cryptographic State
- **Ground Station ($\text{GS}$):** Holds Falcon-512 signing key $sk_{\text{GS}}$ (or operator set $\{(id_j, sk_j)\}_{j=1}^{n_{\text{gs}}}$), epoch mission key $K_{\text{mission}} \in \{0,1\}^{256}$, active mesh key $K_{\text{mesh}} \in \{0,1\}^{256}$, and pairwise link keys $\{K_{\text{link},i}\}_{i=1}^{n}$.
- **Drone Node ($D_i$, $i \in \{1,\dots,n\}$):** Holds Falcon-512 keypair $(sk_i, pk_i)$, Shamir share $(x_i, y_i) = (x_i, f(x_i))$ with $1 \le x_i < p$, pinned $pk_{\text{GS}}$ (and operator keys $\{pk_j\}$), peer registry $\mathcal{R}$, expected share commitments $\{H_j\}$, pairwise link key $K_{\text{link},i}$, active mesh key $K_{\text{mesh}}$, geofence policy $\mathcal{G}_i$, and bounded replay cache $\mathcal{C}_i$ ($M_{\max} = 4096$).

### 1.2 Threat Models Considered
1. **Dolev-Yao Network Adversary ($\mathcal{A}_{\text{DY}}$):** Full active control over MQTT topics (`swarm/commands`, `swarm/approvals`, `swarm/shares`, `swarm/registry`): eavesdropping, dropping, delaying, replaying, modifying, and injecting arbitrary messages. Cannot invert ideal cryptographic primitives without keys.
2. **Quantum Polynomial-Time Adversary ($\mathcal{A}_{\text{Q}}$):** Access to Shor's and Grover's algorithms and quantum sieving (BKZ-2.0 with Laarhoven's quantum Core-SVP exponent $0.265\beta$).
3. **Canetti-Krawczyk / Captured Node Adversary ($\mathcal{A}_{\text{CK}}$):** Adaptively compromises $c$ drones, extracting long-term keys $(sk_i, K_{\text{link},i})$, Shamir share $(x_i, y_i)$, and ephemeral RAM state ($K_{\text{mesh}}$). We explicitly distinguish **offline share compromise** ($K_{\text{mesh}}$ unknown) from **active pre-revocation insider compromise** ($K_{\text{mesh}}$ known) in §5.4 and §8.
4. **Byzantine Insider ($\mathcal{A}_{\text{Byz}}$):** Compromised registered drone(s) sending forged/corrupted share coordinates $(x_i, y'_i)$ with valid outer Falcon-512 signatures and valid Poly1305 tags.
5. **Compromised / Rogue Ground Station Operator ($\mathcal{A}_{\text{GS}}$):** Holds fewer than $m$ operator keys (sub-quorum), or attempts to dispatch validly signed commands violating $\mathcal{G}_i$ (safety policy violation).

---

## 2. Formal Asymptotic & Concrete Complexity Analysis

Let $d = 512$ be the Falcon-512 ring degree ($N_{\text{ring}} = d = 512$), $b_p = \lceil \log_2 p \rceil = 521$ bits be the Shamir field word size, $L_{\text{cmd}}, L_{\text{app}}, L_{\text{shr}}$ be serialized JSON wire sizes, and $M_{\max} = 4096$ be the replay cache cap.

### 2.1 Computational Complexity (Per Node & Per Round)

| Protocol Operation | Implementation Path | Asymptotic Complexity (Time) | Space Complexity | Dominant Cost Driver |
| :--- | :--- | :--- | :--- | :--- |
| **Falcon-512 KeyGen** | `FalconSigner.keygen()` (`NTRUGen`) | $O(d \log d)$ avg; polynomial restarts | $O(d)$ | NTRU polynomial solving + FFT Gram-Schmidt tree |
| **Falcon-512 Sign** | `FalconSigner.sign()` (`ffSampling`) | $O(d \log d)$ per attempt | $O(d)$ | Fast Fourier sampling over $\mathbb{Z}[x]/(x^d+1)$ |
| **Falcon-512 Verify** | `FalconSigner.verify()` (NTT) | $O(d \log d)$ | $O(d)$ | Single NTT product + $\ell_2$-norm check $\|(s_1,s_2)\|^2 \le \lfloor\beta^2\rfloor$ |
| **SSS Share Generation** | `generate_shares()` (Horner's rule) | $O(n \cdot k_s)$ field ops in $\mathbb{F}_p$ | $O(n + k_s)$ | $n$ evaluations of degree-$(k_s-1)$ polynomial |
| **Lagrange Reconstruction** | `reconstruct_secret()` | $O(k_s^2 + k_s \log p)$ field ops | $O(k_s)$ | Nested product + modular inverse `pow(den, -1, p)` |
| **Replacement Share** | `generate_replacement_share()` | $O(k_s^2 + k_s \log p)$ field ops | $O(k_s)$ | Single Lagrange eval at $x = n_{\text{new}}$ (zero active rekey) |
| **Share Commitment Check** | `verify_share_commitment()` | $O(1)$ (`SHA-256` + `compare_digest`) | $O(n)$ registry | Constant-time 256-bit digest lookup |
| **AEAD Encrypt / Decrypt** | `ChaCha20Poly1305` (RFC 8439) | $O(\lvert M \rvert)$ | $O(\lvert M \rvert)$ | 20-round quarter-round + Poly1305 mod $2^{130}-5$ |
| **Anti-Replay Lookup** | `AntiReplayFilter` | $O(1)$ avg; $O(M_{\max} \log M_{\max})$ on cap evict | $O(M_{\max})$ | Hash table + rare sorted eviction |
| **Single-Drone Round CPU** | `DroneNode` (early quorum exit) | $O((m + k_a + k_s) d \log d + k_s^2)$ | $O(n + k_s + M_{\max})$ | Verifies $m$ GS + $\le k_a$ approvals + $\le k_s$ shares + Lagrange |
| **Swarm-Wide Round CPU** | All $n$ drones in parallel | $O(n(m + k_a + k_s) d \log d + n k_s^2)$ total; critical path divides by $n$ | $O(n^2)$ total | Parallel companion processors eliminate $n$ factor on latency |
| **Revocation + Mesh Rekey** | `create_revocation_notice()` | $O(m d \log d + n \lvert K_{\text{mesh}} \rvert)$ at GS; $O(m d \log d)$ at drone | $O(n)$ envelopes | Pairwise `ChaCha20-Poly1305` rekey envelopes |
| **Byzantine Subset Retry** | `execute_command()` (`itertools.combinations`) | $O(\min(A_{\max}, \binom{\lvert S \rvert}{k_s}) \cdot k_s^2)$, $A_{\max}=64$ | $O(\lvert S \rvert)$ | Only triggered if unverified bad shares bypass commitments |

> [!NOTE]
> **Latency scaling note:** Using `reconstruct_secret()` with `pow(den, -1, p)` per Lagrange term performs $k_s$ extended-Euclidean inversions ($O(k_s \log p)$ bit ops via Python GMP-like bigint arithmetic) instead of Montgomery batch inversion (1 inversion + $3(k_s-1)$ mults). Empirically at $n = 50, k_s = 20$, reconstruction takes only `0.319–1.278 ms` across hardware tiers (`COMPARISON.md`), so Lagrange inversion is negligible relative to RF propagation jitter (`15–105 ms`).

### 2.2 Communication Complexity (Bytes & Messages Per Round)

| Protocol Phase | Message Count | Asymptotic Wire Size (Bytes) | Concrete Size (Falcon-512 C, $n=50$) |
| :--- | :---: | :---: | :--- |
| **Wave 1: GS Command Dispatch** | $n$ (fan-out) | $O(n \cdot (m \lvert\sigma\rvert + \lvert\text{ct}\rvert))$ | $50 \times 1{,}678 = 83{,}900\text{ B}$ ($m=1$) |
| **Wave 2: Approval Gossip** | $r(n-1) \le n(n-1)$ | $O(n^2 \cdot \lvert\sigma\rvert)$ | $\approx 47.5 \times 49 \times 1{,}421 = 3.31\text{ MB}$ |
| **Wave 3: Share Gossip** | $s(n-1) \le n(n-1)$ | $O(n^2 \cdot (\lvert\sigma\rvert + b_p))$ | $\approx 47.5 \times 49 \times 1{,}880 = 4.38\text{ MB}$ |
| **Total Per Round (Expected)** | $n + (r+s)(n-1)$ | $O(n m \lvert\sigma\rvert + n^2 (\lvert\sigma\rvert + b_p))$ | **$7{,}584.9\text{ KiB}$** (formula) vs. **$7{,}797.1\text{ KiB}$** (actual, $+2.7\%$)* |
| **Registry / Provisioning** | $n$ (broadcast bundle) | $O(n \cdot (\lvert pk\rvert + b_p + \lvert H\rvert) + m\lvert\sigma\rvert)$ | Linear in $n$; executed once at boot/join |
| **Revocation + Rekey** | $n$ (broadcast bundle) | $O(n \cdot \lvert K_{\text{mesh}}\rvert + m\lvert\sigma\rvert)$ | Linear in $n$ (`rekey_envelopes` per surviving drone) |

*\*Exact expected formula verified in `verify_theory.py` against `workstation_test/baseline_comparison_xeon.json` ($p_{\text{loss}}=0.05$, $k_a=35, k_s=20$, Balanced):*
$$E[B_{\text{wire}}] = n \cdot L_{\text{cmd}} + n(1 - p_{\text{loss}})(n - 1)(L_{\text{app}} + L_{\text{shr}})$$
The $+2.3\%$ to $+3.7\%$ gap across all 5 schemes reflects the slight upward selection bias of successful rounds (rounds with $r > n(1-p_{\text{loss}})$).

**Concrete Scheme Comparison (`n=50`, `Balanced`, `p_loss=0.05`, Xeon 100-run):**

| Scheme | $L_{\text{cmd}}$ (B) | $L_{\text{app}}$ (B) | $L_{\text{shr}}$ (B) | Actual Wire (KiB) | $E[B_{\text{wire}}]$ (KiB) | Worst-case $p=0$ (KiB) | Fits 1,500 B Wi-Fi MTU? |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `Ed25519 (C)` | 497 | 239 | 700 | 2,241.0 | 2,158.6 | 2,270.9 | Yes |
| `ECDSA-P256 (C)` | 511 | 253 | 714 | 2,306.8 | 2,222.9 | 2,338.6 | Yes |
| `RSA-2048 (C)` | 881 | 623 | 1,083 | 4,052.2 | 3,920.7 | 4,124.8 | Yes |
| **`Falcon-512 (C)`** | **1,678** | **1,421** | **1,880** | **7,797.1** | **7,584.9** | **7,979.8** | **Approvals Yes** (Shares: 2 frames) |
| `ML-DSA-44 (C)` | 5,209 | 4,951 | 5,412 | 24,504.3 | 23,808.9 | 25,048.6 | No (4 frames/approval) |

---

## 3. Analytical Dual-Threshold Survival Probability Model

Let $q = 1 - p_{\text{loss}}$ be the per-link RF delivery probability across independent i.i.d. links, matching `src/pqc_swarm/sim/in_memory_sim.py`. Define the upper binomial tail:
$$T(m, k, p_{\text{loss}}) = \Pr[\mathrm{Bin}(m, 1 - p_{\text{loss}}) \ge k] = \sum_{i=k}^{m} \binom{m}{i} q^i p_{\text{loss}}^{m-i}$$

In the 3-wave decentralized protocol:
1. **Wave 1 (Command Reception):** $R \sim \mathrm{Bin}(n, q)$ drones receive and verify the GS command. Each adds its own self-approval.
2. **Wave 2 (Approval Gossip):** Conditional on $R = r \ge k_a$, each of the $r$ approving drones receives peer approvals from $r-1$ others with probability $q$ each, satisfying $1 + \mathrm{Bin}(r-1, q) \ge k_a$ with probability $p_{\text{auth}}(r) = T(r-1, k_a - 1, p_{\text{loss}})$. Under the mean-field approximation (treating $S$ approving-and-releasing drones as independent), $S \mid R=r \sim \mathrm{Bin}(r, p_{\text{auth}}(r))$.
3. **Wave 3 (Share Gossip & Execution):** Conditional on $S = s \ge k_s$, each releasing drone holds its own share and succeeds if it receives $\ge k_s - 1$ of the remaining $s-1$ shares, with probability $p_{\text{exec}}(s) = T(s-1, k_s - 1, p_{\text{loss}})$. The round succeeds iff $\ge k_s$ drones execute:
$$P_{\text{round}}(n, k_a, k_s, p_{\text{loss}}) \approx \sum_{r=k_a}^{n} \binom{n}{r} q^r p_{\text{loss}}^{n-r} \sum_{s=k_s}^{r} \binom{r}{s} p_{\text{auth}}(r)^s (1 - p_{\text{auth}}(r))^{r-s} \, T\!\big(s, k_s, 1 - p_{\text{exec}}(s)\big)$$

### Empirical Validation Against 100 Configurations (`10,000` Xeon Rounds)
Executed via `verify_theory.py` against `workstation_test/benchmark_results_full _100.csv`:

| Profile ($k_a/n,\; k_s/n$) | $p_{\text{loss}}=0.00$ (Emp / Ana) | $0.05$ | $0.10$ | $0.15$ | $0.20$ |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **High-Availability (`0.60, 0.30`)** | `100.0% / 100.0%` | `100.0% / 100.0%` | `100.0% / 99.9%` | `99.0% / 98.4%` | `87.2% / 85.7%` |
| **Balanced (`0.70, 0.40`)** | `100.0% / 100.0%` | `100.0% / 99.9%` | `98.2% / 97.8%` | `78.6% / 74.6%` | `34.6% / 26.3%` |
| **Strict (`0.80, 0.50`)** | `100.0% / 100.0%` | `99.2% / 98.6%` | `68.6% / 65.4%` | `15.4% / 14.4%` | `2.6% / 3.0%` |
| **Legacy Baseline (`0.70, 0.70`)** | `100.0% / 100.0%` | `99.8% / 99.1%` | `89.0% / 80.7%` | `38.6% / 22.3%` | `3.6% / 2.7%` |

- **Overall MAE across all 100 configs:** **`2.76` percentage points** (exact $0.00\text{ pp}$ at $p_{\text{loss}}=0$).
- **Why the slight conservative under-prediction at the cliff** (`Legacy`, $p_{\text{loss}}=0.15$, max single-config error `23.54 pp`): Wave 2 uses positive degree correlation — nodes that receive fewer approvals drop out *together* when $r$ is small, whereas the remaining approving nodes have strictly higher conditional overlap than the i.i.d. mean-field binomial assumes.
- **Architectural Corollary (Decoupling Gain):** Setting $k_s < k_a$ introduces a $k_a - k_s$ share-survival margin, explaining mathematically why High-Availability maintains `85.7%` analytic / `87.2%` empirical survival at $p_{\text{loss}}=0.20$ while Legacy ($k_a = k_s$) collapses to `2.7%` / `3.6%`.

---

## 4. BAN Logic Formal Verification

We formalize authentication, freshness, and authority using Burrows–Abadi–Needham (BAN) belief logic.

### 4.1 Notation & Inference Rules
- $P \mid\equiv X$: $P$ believes $X$.
- $P \triangleleft X$: $P$ sees $X$.
- $P \mid\sim X$: $P$ once said $X$.
- $P \mid\Rightarrow X$: $P$ has jurisdiction over $X$.
- $\#(X)$: $X$ is fresh (never sent in a prior epoch/window).
- $\xrightarrow{K} P$: $K$ is $P$'s public verification key; $P \xleftrightarrow{K} Q$: $K$ is a shared secret key.
- $\{X\}_{K^{-1}}$: Falcon-512 signature under $P$'s private key; $\{X\}_K$: `ChaCha20-Poly1305` AEAD ciphertext under $K$.

Standard rules used:
- **R1 (Message Meaning — Asymmetric):** $\dfrac{P \mid\equiv \xrightarrow{K} Q,\; P \triangleleft \{X\}_{K^{-1}}}{P \mid\equiv Q \mid\sim X}$
- **R2 (Message Meaning — Symmetric):** $\dfrac{P \mid\equiv P \xleftrightarrow{K} Q,\; P \triangleleft \{X\}_K}{P \mid\equiv Q \mid\sim X}$
- **R3 (Nonce Verification):** $\dfrac{P \mid\equiv \#(X),\; P \mid\equiv Q \mid\sim X}{P \mid\equiv Q \mid\equiv X}$
- **R4 (Jurisdiction):** $\dfrac{P \mid\equiv Q \mid\Rightarrow X,\; P \mid\equiv Q \mid\equiv X}{P \mid\equiv X}$
- **R5 (Freshness Propagation):** $\dfrac{P \mid\equiv \#(X)}{P \mid\equiv \#(X, Y)}$
- **R6 (Belief Conjunction):** $\dfrac{P \mid\equiv Q \mid\equiv (X, Y)}{P \mid\equiv Q \mid\equiv X}$

### 4.2 Protocol Idealization (One Round + Revocation)
- **M1 (`swarm/commands`):** $\text{GS} \to D_i: \; \{\text{cid}, t_c, n_c, \text{aad}, \{\text{cmd}\}_{K_{\text{mission}}}\}_{sk_{\text{GS}}}$ (or signed by $m$ distinct operator keys $\{sk_{o_j}\}_{j=1}^{m}$).
- **M2 (`swarm/approvals`):** $D_j \to D_i: \; \{\text{cid}, D_j, t_a, H(\text{cmd})\}_{sk_j}$ (binds `command_digest_hex`).
- **M3 (`swarm/shares`):** $D_j \to D_i: \; \{\text{cid}, D_j, t_s, n_s, \{x_j, y_j\}_{K_{\text{mesh}}}\}_{sk_j}$.
- **M4 (`swarm/registry` — Revocation & Rekey):** $\text{GS} \to D_i: \; \{D_{\text{rev}}, \text{reason}, t_r, n_r, \{K'_{\text{mesh}}, D_{\text{rev}}\}_{K_{\text{link},i}}\}_{sk_{\text{GS}}}$.

### 4.3 Initial Assumptions
- **A1 (Pinned GS Key):** $\forall i,\; D_i \mid\equiv \xrightarrow{pk_{\text{GS}}} \text{GS}$ (established via `verify_gs_key_proof()` using pre-shared `provision_secret`).
- **A2 (Trusted Peer Keys):** $\forall i,j \notin \mathcal{L}_{\text{rev}},\; D_i \mid\equiv \xrightarrow{pk_j} D_j$ (installed via Falcon-512 signed `peer_registry`).
- **A3 (Pairwise Link Keys):** $\forall i,\; D_i \mid\equiv D_i \xleftrightarrow{K_{\text{link},i}} \text{GS}$.
- **A4 (Freshness & Bounded Clock Skew):** Each node trusts its local clock within $W$ and `AntiReplayFilter` rejects duplicate identifiers within $2W$; thus $D_i \mid\equiv \#(t_c, n_c)$, $D_i \mid\equiv \#(t_a)$, $D_i \mid\equiv \#(t_s, n_s)$, and $D_i \mid\equiv \#(t_r, n_r)$.
- **A5 (Jurisdiction):** $D_i \mid\equiv \text{GS} \mid\Rightarrow \text{cmd}$ (subject to local geofence $\mathcal{G}_i$ and $m$-of-$n_{\text{gs}}$ quorum), $D_i \mid\equiv D_j \mid\Rightarrow \text{approve}(\text{cid})$, $D_i \mid\equiv D_j \mid\Rightarrow (x_j, y_j)$ (subject to SHA-256 commitment $H_j$), and $D_i \mid\equiv \text{GS} \mid\Rightarrow (\text{revoke}(D_{\text{rev}}), K'_{\text{mesh}})$.

### 4.4 Formal Derivations

**Goal G1 — Command Origin Authentication & Freshness:**
1. $D_i \triangleleft \text{M1}$.
2. By **A1**, **R1**: $D_i \mid\equiv \text{GS} \mid\sim (\text{cid}, t_c, n_c, \text{aad}, \{\text{cmd}\}_{K_{\text{mission}}})$.
3. By **A4**, **R5**: $D_i \mid\equiv \#(\text{cid}, t_c, n_c, \text{aad}, \{\text{cmd}\}_{K_{\text{mission}}})$.
4. By **R3**: $D_i \mid\equiv \text{GS} \mid\equiv (\text{cid}, t_c, n_c, \text{aad}, \{\text{cmd}\}_{K_{\text{mission}}})$.
5. By **R6**, **A5**, **R4** (and passing local geofence check $\mathcal{G}_i$): **$D_i \mid\equiv \text{cmd}$** (for $m$-of-$n_{\text{gs}}$, Step 2 holds over $m$ distinct pinned operators $o_1,\dots,o_m$). $\square$

**Goal G2 — Peer Approval Authenticity & Quorum Belief ($k_a$):**
1. For each unrevoked peer $D_j \in Q_a$ ($\lvert Q_a \rvert \ge k_a$), $D_i \triangleleft \text{M2}$.
2. By **A2**, **R1**: $D_i \mid\equiv D_j \mid\sim (\text{cid}, D_j, t_a, H(\text{cmd}))$.
3. By **A4**, **R5**, **R3**: $D_i \mid\equiv D_j \mid\equiv (\text{cid}, D_j, t_a, H(\text{cmd}))$.
4. By **A5**, **R4** (and constant-time match of $H(\text{cmd})$ against `known_commands[cid].digest()`): **$D_i \mid\equiv \text{approve}_j(\text{cmd})$**. $\square$

**Goal G3 — Share Origin, Integrity & Confidentiality Belief:**
1. $D_i \triangleleft \text{M3}$. By **A2**, **R1**, **A4**, **R5**, **R3**: $D_i \mid\equiv D_j \mid\equiv (\text{cid}, D_j, t_s, n_s, \{x_j, y_j\}_{K_{\text{mesh}}})$.
2. Decrypting under $K_{\text{mesh}}$ with bound AAD `SHARE:cid:Dj:ts` confirms ciphertext integrity (`InvalidTag` otherwise) and verifying `hash_commit(Dj, xj, yj) == Hj` establishes that $(x_j, y_j)$ matches the trusted-dealer polynomial share issued to $D_j$. $\square$

**Goal G4 — Authenticated Revocation & Pairwise Rekey Belief:**
1. $D_i \triangleleft \text{M4}$. By **A1**, **R1**, **A4**, **R5**, **R3**: $D_i \mid\equiv \text{GS} \mid\equiv (D_{\text{rev}}, t_r, n_r, \{K'_{\text{mesh}}, D_{\text{rev}}\}_{K_{\text{link},i}})$.
2. By **A3**, **R2**, **R5**, **R3** on the inner envelope (with bound AAD `REKEY:Drev:nr`): $D_i \mid\equiv \text{GS} \mid\equiv K'_{\text{mesh}}$.
3. By **A5**, **R4**: **$D_i \mid\equiv \text{revoke}(D_{\text{rev}}) \;\land\; D_i \mid\equiv D_i \xleftrightarrow{K'_{\text{mesh}}} \text{GS}$**. $\square$

> **BAN Logic Scope Note:** BAN logic does *not* reason about secrecy, group-key exposure, or dishonest principals. Those properties are treated via the ProVerif symbolic model (§5) and information-theoretic proofs (§6–§7).

---

## 5. Symbolic Protocol Models (ProVerif 2.05 Applied $\pi$-Calculus)

To achieve full end-to-end coverage with fast, deterministic termination (`~8 s` total across all 4 scenarios, zero timeouts), verification is modularized into two complementary ProVerif 2.05 models:
- **Model 1 — [`pqc_swarm.pv`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/pqc_swarm.pv) (`3.77 s`):** Runtime consensus, offline `d3` compromise (`c=1<k_s`), digest-bound approvals, revocation + pairwise `K_mesh_new` rekeying, and full Epoch-2 execution on both `d1` and `d2` (with explicit epoch tags `e1`, `e2`).
- **Model 2 — [`pqc_swarm_bootstrap_quorum.pv`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/pqc_swarm_bootstrap_quorum.pv) (`0.12 s`):** HMAC-SHA256 bootstrap key proofs (`gs_key_proof`, `gs_operators_proof`), authenticated peer joins (`join_proof`), Falcon-512 signed registry bundles, and distinct **2-of-3 multi-operator GS quorum** (with `op3` compromised) enforced on both mission commands and revocation notices.

> [!NOTE]
> **Automated Verification Complete (ProVerif 2.05):** Executed locally using `ProVerif 2.05` (user-local `opam` switch `pqc-proverif`, OCaml `4.14.2`, symlinked at `~/.local/bin/proverif`). Across both default models: **20/20 security queries `true`**, **7/7 reachability sanity checks reachable (`false`)**, and both negative/sensitivity tests flipped exactly the expected queries to **`false`**.

### 5.1 Symbolic Equational Theory & Abstraction
- **Signatures:** `checksign(sign(m, sk), m, pk(sk)) = true` (EUF-CMA idealization of Falcon-512).
- **AEAD:** `aead_dec(aead_enc(m, k, n, ad), k, n, ad) = m` (IND-CCA2 / INT-CTXT idealization of ChaCha20-Poly1305 with strict AAD binding).
- **HMAC-SHA256:** `check_hmac(hmac(m, k), m, k) = true` (PRF/MAC idealization of bootstrap proofs).
- **2-of-3 Multi-Operator Quorum:** `check_2of3(oa, sa, ob, sb, m, p1, p2, p3) = true` defined strictly over the 6 *distinct* ordered operator pairs — no rule exists for duplicate-operator replay (`oa = ob`).
- **Threshold SSS ($k_s=2, n=3$):** Private constructor `make_share(K_mission, poly_r, x_i)` and a single symmetric destructor `reconstruct(s_a, s_b) = K_mission` for any pair of *distinct* indices $(x_1, x_2), (x_1, x_3), (x_2, x_3)$.

### 5.2 Model 1 Results — Runtime, Rekeying & Full Epoch-2 (`pqc_swarm.pv`)

| Query | Security Property | Default (Offline $c=1<k_s$) | Active Insider (`out(c_reg, K_mesh)`) |
| :--- | :--- | :---: | :---: |
| **Q1a** | `not attacker(K_mission[])` | **`true`** (Secret) | **`false`** (Attack trace found) |
| **Q1b** | `not attacker(mission_payload[])` | **`true`** (Secret) | **`false`** (Attack trace found) |
| **Q2a** | `not attacker(K_prov[])` | **`true`** (Secret) | **`true`** (Secret) |
| **Q2b** | `not attacker(K_mesh_new[])` | **`true`** (Secret) | **`true`** (Secret) |
| **Q2c** | `not attacker(K_mission_post[])` | **`true`** (Secret) | **`true`** (Secret) |
| **Q2d** | `not attacker(post_rev_payload[])` | **`true`** (Secret) | **`true`** (Secret) |
| **Q3a** | `event(DroneVerifiedGS) ==> event(GSDispatched)` | **`true`** | **`true`** |
| **Q3b** | `inj-event(DroneVerifiedGS) ==> inj-event(GSDispatchedTo)` | **`true`** | **`true`** |
| **Q4a** | `event(PeerVerifiedApproval(..., d1, ...)) ==> event(DroneApproved(d1, ...))` | **`true`** | **`true`** |
| **Q4b** | `event(PeerVerifiedApproval(..., d2, ...)) ==> event(DroneApproved(d2, ...))` | **`true`** | **`true`** |
| **Q5a** | `event(DroneAcceptedRevocation) ==> event(GSRevoked)` | **`true`** | **`true`** |
| **Q5b** | `inj-event(DroneAcceptedRevocation) ==> inj-event(GSRevokedFor)` | **`true`** | **`true`** |
| **Q6a–d** | Reachability (`Epoch1(d1)`, `Revocation`, `Epoch2(d1)`, `Epoch2(d2)`) | **4/4 Reachable (`false`)** | **4/4 Reachable (`false`)** |

### 5.3 Model 2 Results — Bootstrap, Signed Registry & 2-of-3 Quorum (`pqc_swarm_bootstrap_quorum.pv`)

| Query | Security Property | Default (`op3` compromised) | Negative (`op2 + op3` leaked) |
| :--- | :--- | :---: | :---: |
| **B1** | `not attacker(K_prov[])` | **`true`** (Secret) | **`true`** (Secret) |
| **B2a** | `event(DronePinnedGS) ==> event(GSAnnouncedKey)` | **`true`** | **`true`** |
| **B2b** | `event(DronePinnedOps) ==> event(GSAnnouncedOps)` | **`true`** | **`true`** |
| **B3a/b** | `event(GSAcceptedJoin(d1/d2)) ==> event(DroneJoined(d1/d2))` | **`true` / `true`** | **`true` / `true`** |
| **B4** | `event(DroneAcceptedRegistry) ==> event(GSRegisteredBundle)` | **`true`** | **`true`** |
| **B5a** | `event(DroneAccepted2of3Cmd) ==> event(GSDispatched2of3)` | **`true`** | **`false`** (Expected break) |
| **B5b** | `event(DroneAccepted2of3Rev) ==> event(GSRevoked2of3)` | **`true`** | **`false`** (Expected break) |
| **B6a–c** | Reachability (`Registry`, `2of3Cmd`, `2of3Rev`) | **3/3 Reachable (`false`)** | **3/3 Reachable (`false`)** |

> **Scope note on Q3b/Q5b:** `DroneEpoch1` and `DroneEpoch2` each model one active acceptance cycle per drone instance (abstracting `AntiReplayFilter` uniqueness), while `GroundStation` is replicated (`!GroundStation`). When drones were replicated without a replay table, ProVerif returned `false` on `inj-event` — confirming the necessity of `AntiReplayFilter`.

### 5.3 Anti-Replay Invariance & Clock-Skew Liveness Bound
For every message class `CMD`, `APP`, `SHARE`, `REVOKE`, `REG`, `AntiReplayFilter` guarantees **both safety (zero duplicate acceptance) and liveness (no false drops of honest packets)** under:
1. **Safety — Bounded Clock Skew:** $\lvert t_{\text{node}} - t_{\text{sender}} \rvert \le W$,
2. **Safety — Eviction Bound:** unique accepted authenticated messages per $2W$ window $\le M_{\max} = 4096$,
3. **Safety — Post-Verify Commitment:** `record_seen()` is called strictly *after* signature verification, preventing unauthenticated flood packets from poisoning valid nonces.
4. **Liveness — End-to-End Arrival Bound:** An honest message sent at sender clock $t_{\text{sender}}$ and arriving after one-way propagation + queuing delay $\Delta T_{\text{net}} \ge 0$ passes `|t_node - t_sender| <= W` iff:
   $$\lvert t_{\text{node}} - t_{\text{sender}} \rvert_{\text{skew}} + \Delta T_{\text{net}} \le W$$
   (equivalently, $\lvert \Delta t_{\text{clk}} \rvert \le W - \Delta T_{\text{net}}$). This directly justifies choosing **$W = 5.0\text{ s}$** in in-memory simulation ($\Delta T_{\text{net}} \le 0.1\text{ s}$, NTP-tight clocks) versus **$W = 30.0\text{ s}$** in throttled multi-container Docker daemons (absorbing CPU CFS queuing spikes of $1.6\text{–}5.8\text{ s}$ at $n = 50$ while sharing kernel `CLOCK_REALTIME`).

If (1) holds, any replay received at $t > t_{\text{msg}} + W$ is rejected by the timestamp guard even *after* TTL cache eviction at $2W$, giving unbounded temporal anti-replay invariance against stale captures.

### 5.4 Forward Secrecy (PFS) Characterization — Honest Distinction
Formally modeling `pqc_swarm.pv` reveals **three distinct secrecy tiers** (avoiding overclaiming continuous PFS):
- **Active-Session / Post-Revocation Backward Secrecy (Holds):** Rotating $K_{\text{mesh}} \to K'_{\text{mesh}}$ via pairwise `rekey_envelopes` prevents a newly revoked node from decrypting any *subsequent* share broadcasts.
- **Epoch-Bounded Forward Secrecy (Holds across epochs):** Only when $\text{GS}$ rotates $K_{\text{mission}}$ with a fresh polynomial $f'(x)$ and nodes zeroize prior shares (as on `trigger_failsafe_rtl()`) are previous epochs protected from later $\ge k_s$ share capture.
- **No Full Continuous PFS within an Epoch (Caveat):** Because $K_{\text{link},i}$ is a static symmetric pre-shared key (no ephemeral KEM such as ML-KEM-768/Kyber ratchet) and $K_{\text{mission}}$ shares are reused across commands inside one epoch, an adversary who records traffic *and later* compromises $K_{\text{link},i}$ (or $\ge k_s$ shares in the same epoch) can retroactively decrypt recorded envelopes/commands from that epoch.

---

## 6. Post-Quantum Cryptographic & Hardness Analysis

### 6.1 Falcon-512 & Falcon-1024 Core-SVP Hardness (BKZ-2.0)
Reproduced directly via the repository's parameter estimator [`falcon_py/scripts/parameters.py`](file:///home/aj-shaer/Desktop/pqc/falcon_py/scripts/parameters.py) using the standard `[BDGL16]` classical ($0.292\beta$) and `[Laa16]` quantum ($0.265\beta$) Core-SVP cost models and `[Duc18]` dimensions-for-free optimization:

| Parameter / Metric | Falcon-512 (Deployed) | Falcon-1024 (Upgrade Option) |
| :--- | :---: | :---: |
| Ring & Modulus | $\mathbb{Z}[x]/(x^{512}+1),\; q=12289$ | $\mathbb{Z}[x]/(x^{1024}+1),\; q=12289$ |
| Gram-Schmidt Norm $\text{gs\_norm}$ | $129.70$ | $129.70$ |
| Gaussian Std Dev $\sigma$ | $165.74$ | $168.39$ |
| Max Norm Bound $\lfloor\beta\rfloor$ | $5{,}833$ | $8{,}382$ |
| Max Queries ($q_{\text{sign}}$) | $2^{64}$ | $2^{64}$ |
| Signature Size (Max / Native C Mean) | `666 B` / `655.04 B` | `1,280 B` |
| **Key Recovery BKZ Blocksize $\beta$ (opt)** | **`458` (`418`)** | `936` (`869`) |
| **Key Recovery Core-SVP Classical (opt)** | **`133` bits (`122` bits)** | `273` bits (`253` bits) |
| **Key Recovery Core-SVP Quantum (opt)** | **`121` bits (`110` bits)** | `248` bits (`230` bits) |
| **EF-CMA Forgery BKZ Blocksize $\beta$ (opt)** | **`411` (`374`)** | `952` (`884`) |
| **EF-CMA Forgery Core-SVP Classical (opt)** | **`120` bits (`109` bits)** | `277` bits (`258` bits) |
| **EF-CMA Forgery Core-SVP Quantum (opt)** | **`108` bits (`99` bits)** | `252` bits (`234` bits) |

> **NIST Security Level Note:** Falcon-512 meets **NIST Category 1** (comparable to breaking AES-128 exhaustively under NIST's concrete gate/depth metrics, accounting for non-Core-SVP polynomial overheads neglected in raw $0.265\beta$ exponents). Note also the **concrete gap** vs. classical baselines in `baseline_comparison_xeon.json`: `Ed25519`, `ECDSA-P256`, and `RSA-2048` all collapse to **`0` quantum bits** under Shor's algorithm.

### 6.2 Quantum Bit-Security of Supporting Primitives

| Primitive | Deployed Parameter | Classical Security | Quantum Security (Grover / BHT) | Role in Protocol |
| :--- | :--- | :---: | :---: | :--- |
| **Falcon-512** | $d=512, q=12289$ | 120–133 Core-SVP (NIST L1) | 99–121 Core-SVP (NIST L1) | Signatures (`cmd`, `app`, `share`, `revoke`, `reg`) |
| **ChaCha20-Poly1305** | 256-bit key, 96-bit nonce | 256-bit confidentiality; 128-bit MAC | **128-bit** (Grover $2^{256/2}$) | Mission, mesh-share & pairwise envelope AEAD |
| **Shamir SSS** | $\mathbb{F}_p,\; p=2^{521}-1$, $256$-bit $S$ | **Unconditional (Info-Theoretic)** | **Unconditional (Info-Theoretic)** | Threshold secrecy for $c < k_s$ offline shares |
| **SHA-256** | 256-bit digest | 128-bit collision / 256-bit preimage | ~85–128-bit collision (BHT/CNS) / 128-bit preimage | Message digest & trusted-dealer share commitments |
| **HMAC-SHA256** | 256-bit `provision_secret` | 256-bit PRF / key derivation | **128-bit** (Grover) | `derive_drone_link_key`, `gs_key_proof`, `join_proof` |

> **Subtlety on Share Commitments:** `compute_share_commitment()` hashes `SHARE_COMMIT:drone_id:x:y` with *no random salt* (`sss.py`). Because $y \in \mathbb{F}_{2^{521}-1}$ carries 521 bits of entropy (when $f$ has random high-degree coefficients), brute-forcing $H_j$ to recover $y$ costs $\approx 2^{256}$ quantum Grover queries — safe even though deterministic! Adding a 128-bit salt would further match textbook hiding commitments if secrets ever had low entropy.

### 6.3 Computational Security Reduction Sketch (Bridging Symbolic & Standard Models)
While ProVerif (§5) proves structural protocol safety under idealized Dolev-Yao primitives, standard hybrid game reductions bound the advantage of any quantum polynomial-time (QPT) adversary $\mathcal{A}$ against the concrete primitives deployed in the PoC (with $n$ active drones, $n_{\text{gs}}$ operators, and at most $q_s$ signing/verification sessions):

1. **Command, Approval & Revocation Unforgeability (EUF-CMA + CR + PRF):** Suppose $\mathcal{A}$ causes an honest drone to accept a forged command (with $< m$ compromised operators), a forged approval for an honest drone, a forged registry bundle, or a forged revocation notice without first querying the honest signer. By a standard union bound over honest signing keys ($1$ GS primary + $n_{\text{gs}} - m + 1$ uncompromised operators + $n$ honest drones) and bootstrap secret `provision_secret`:
   $$\mathrm{Adv}^{\text{Forge}}_{\Pi}(\mathcal{A}) \le (n + n_{\text{gs}} + 1)\,\mathrm{Adv}^{\text{EUF-CMA}}_{\text{Falcon-512}}(\mathcal{B}_1) + \mathrm{Adv}^{\text{CR}}_{\text{SHA-256}}(\mathcal{B}_2) + \mathrm{Adv}^{\text{PRF}}_{\text{HMAC-SHA256}}(\mathcal{B}_3)$$
   where any hash collision on `canonical_signing_bytes()` (or `command_digest_hex`) breaks $\mathrm{CR}_{\text{SHA-256}}$, any forged `gs_key_proof`/`join_proof` breaks $\mathrm{PRF}_{\text{HMAC-SHA256}}$, and otherwise a forged signature breaks $\mathrm{EUF\text{-}CMA}_{\text{Falcon-512}}$ (Core-SVP hardness in §6.1).

2. **External Wire & Post-Revocation Confidentiality (IND-CCA2 + PRF + SSS):** Suppose $\mathcal{A}$ has no active $K_{\text{mesh}}$ (external eavesdropper or offline $c < k_s$ compromise) and distinguishes two equal-length mission payloads, or compromises a revoked node (`K_mesh`, `sk_rev`, `K_link,rev`) and distinguishes two post-revocation `K_mesh_new` / Epoch-2 payloads. Replacing (i) `HMAC-SHA256`-derived `K_link,i` with independent uniform 256-bit keys, (ii) `ChaCha20-Poly1305` ciphertexts under `K_mesh` / `K_mesh_new` / `K_link,i` with random strings, and (iii) applying unconditional Shamir independence for $c < k_s$ offline shares (Theorem 1, §7.1):
   $$\mathrm{Adv}^{\text{Conf}}_{\Pi}(\mathcal{A}) \le \mathrm{Adv}^{\text{PRF}}_{\text{HMAC-SHA256}}(\mathcal{B}_4) + (n + 2)\,\mathrm{Adv}^{\text{IND-CCA2}}_{\text{ChaCha20-Poly1305}}(\mathcal{B}_5) + \frac{1}{p - 1}$$
   where the $\frac{1}{p-1} \approx 2^{-521}$ term captures the statistical gap from sampling the leading Shamir coefficient $a_{k_s-1} \in \mathbb{F}_p^*$ instead of $\mathbb{F}_p$.

3. **Byzantine Share Integrity (Trusted-Dealer Commitments):** Against an insider submitting $y'_i \ne y_i$ that passes `verify_share_commitment()`, reduction to second-preimage resistance gives $\mathrm{Adv}^{\text{Byz}}_{\Pi}(\mathcal{A}) \le n\,\mathrm{Adv}^{\text{2ndPre}}_{\text{SHA-256}}(\mathcal{B}_6)$.

Since each primitive term is negligible under NIST Category 1 quantum hardness (§6.1–§6.2), both $\mathrm{Adv}^{\text{Forge}}_{\Pi}(\mathcal{A})$ and $\mathrm{Adv}^{\text{Conf}}_{\Pi}(\mathcal{A})$ remain negligible against QPT adversaries.

---

## 7. Collusion, Byzantine Fault Tolerance, Drop-Out & Split-Brain Analysis

### 7.1 Theorem 1 — Information-Theoretic Collusion Resilience ($c < k_s$)
**Statement:** Let $f(x) = S + \sum_{j=1}^{k_s-1} a_j x^j \in \mathbb{F}_p[x]$ with $p = 2^{521}-1$, $a_1,\dots,a_{k_s-2} \xleftarrow{\$} \mathbb{F}_p$, and $a_{k_s-1} \xleftarrow{\$} \mathbb{F}_p^*$ (note `sss.py` line 77 samples $a_{k_s-1} \in [1, p-1]$). Given any $c \le k_s - 1$ distinct offline shares $\{(x_i, y_i)\}_{i=1}^{c}$ (with $x_i \ge 1$) and no knowledge of $K_{\text{mesh}}$:
1. For *any* candidate secret $S^* \in \mathbb{F}_p$, adding the point $(0, S^*)$ gives $c + 1 \le k_s$ distinct $x$-coordinates.
2. When $c = k_s - 1$, by Lagrange interpolation there exists a **unique** polynomial $f_{S^*}(x)$ of degree $\le k_s - 1$ passing through $(0, S^*)$ and all $c$ observed shares. *(Exact degree $k_s - 1$ excludes at most the single $S^*$ making the leading coefficient $a_{k_s-1} = 0$, changing probability by $\frac{1}{p-1} \approx 2^{-521}$, which is negligible.)*
3. Therefore, every valid 256-bit key $S^* \in [0, 2^{256}-1]$ is essentially equally likely:
$$\Pr[S = S^* \mid \{(x_i, y_i)\}_{i=1}^{c}] \le \frac{1}{2^{256}}$$
(and $\frac{1}{p-1} \approx 2^{-521}$ over the full field $\mathbb{F}_p$), giving **unconditional post-quantum confidentiality against $c < k_s$ offline colluders**. $\square$

*(See §5.4 and §8.2 for the active `K_mesh` group-key caveat.)*

### 7.2 Byzantine Share Corruption & Subset-Retry Combinatorics
1. **With Trusted-Dealer Commitments Enabled (Default Runtime):** Every share $(x_i, y_i)$ is pinned via $H_i = \text{SHA-256}(\text{SHARE\_COMMIT}:D_i:x_i:y_i)$ inside the Falcon-512 signed registry bundle. Any corrupted share $y'_i \ne y_i$ is dropped at `receive_share()` ingress in **$O(1)$** prior to entering `collected_shares`. A Byzantine node cannot forge a second coordinate with the same $H_i$ without breaking SHA-256 second-preimage resistance ($\approx 2^{128}$ quantum ops).
2. **Without Commitments (`max_attempts = 64` Fallback Analysis):** If commitments are absent/bypassed, `execute_command()` iterates `itertools.combinations(all_shares, ks)` capped at `max_attempts = 64` (`drone.py:561`). Because `itertools.combinations` enumerates **lexicographically**, if a corrupted share sits at index `0` (e.g., earliest arriving or self-share), all $\binom{\lvert S \rvert - 1}{k_s - 1}$ subsets containing index `0` fail before index `0` is ever excluded:

| Scale $(n, k_a, k_s)$ | $\lvert S \rvert = k_s + 1$: Total / Idx-0 Wait | $\lvert S \rvert = k_s + 2$: Total / Idx-0 Wait | Full $\binom{k_a}{k_s}$ |
| :---: | :---: | :---: | ---: |
| `(5, 3, 3)` | `4` / `3` ✅ PASS | `10` / `6` ✅ PASS | `1` |
| `(10, 7, 4)` | `5` / `4` ✅ PASS | `15` / `10` ✅ PASS | `35` |
| `(20, 14, 8)` | `9` / `8` ✅ PASS | `45` / `36` ✅ PASS | `3,003` |
| `(30, 21, 12)` | `13` / `12` ✅ PASS | `91` / **`78` ❌ MISS** | `293,930` |
| `(50, 35, 20)` | `21` / `20` ✅ PASS | `231` / **`210` ❌ MISS** | `3.25e9` |

*(For $b \ge 1$ Byzantine shares and commitments bypassed, randomized subset sampling or Berlekamp–Welch / Reed–Solomon syndrome decoding is strictly preferable to lexicographic `itertools.combinations`.)*

### 7.3 Drop-Out, Quorum Collapse & Split-Brain Partition Safety
**Theorem 2 — Split-Brain Execution Impossibility:** Suppose a network partition splits $n$ registered active drones into $m_{\text{part}}$ mutually isolated components $P_1, \dots, P_{m_{\text{part}}}$ with $\sum_{\ell=1}^{m_{\text{part}}} \lvert P_\ell \rvert = n$.
1. **Mutual Exclusion (Safety):** Whenever $k_a > n / 2$ (satisfied by **all four** repository profiles: `0.60n`, `0.70n`, `0.80n`, and Legacy `0.70n`), at most **one** partition can satisfy $\lvert P_\ell \rvert \ge k_a$. No two disjoint partitions can simultaneously authorize or execute conflicting commands.
2. **Fail-Safe Abort & RTL:** Any partition with $\lvert P_\ell \rvert < \max(k_a, k_s)$ (equivalently, dropping $d_{\text{auth}} = n - k_a + 1$ nodes breaks authorization; dropping $d_{\text{rec}} = n - k_s + 1$ breaks reconstruction) triggers `check_quorum_collapse()` $\to$ `trigger_failsafe_rtl()`, zeroizing `(0, 0)`, `mesh_key = None`, and `link_key = None` after heartbeat timeout (`15.0 s`).
3. **Asymmetric Partition Boundary:** In our decoupled design ($k_s < k_a$), if a node collects $\ge k_a$ approvals across transient links and then drops below $k_s$ active peers, `can_execute()` stays false until `ks` valid shares arrive or RTL triggers.

---

## 8. Code-Level Audit Findings & Hardening Recommendations

Formal inspection of the implementation surfaced **4 concrete, actionable findings** (ordered by severity) that strengthen both the paper's threat-model rigor and future implementation revisions:

1. **Shared `K_mesh` Broadcast Key vs. Pre-Revocation Insider Secrecy (`drone.py:374`, `run_drone_node.py`):**
   - *Finding:* Because `K_mesh` is shared across all active drones to decrypt `swarm/shares`, an external eavesdropper learns $0$ shares, **but** a single captured active insider (`c = 1 < ks`) observing one live broadcast round with `K_mesh` can decrypt peers' shares and reconstruct `K_mission` prior to revocation.
   - *Mitigation:* Pairwise share encryption under ephemeral per-pair keys (for small $n$), rotating `K_mission` per command/epoch, or replacing Shamir broadcast reconstruction with non-interactive threshold decryption (e.g., threshold lattice KEM / additive blinding).

2. **`ApprovalMessage` Binding — ✅ FIXED (`messages.py:102–137`, `drone.py:278–355`):**
   - *Finding:* Previously signed only `(command_id, drone_id, timestamp)` without binding the command hash.
   - *Fix applied:* Added `command_digest_hex` to `ApprovalMessage` (`canonical_signing_bytes()`, `to_dict()`, `from_dict()`), populated automatically from `known_commands[command_id].digest().hex()` in `create_approval()`, and verified in constant time inside `process_peer_approval()` (verified by `test_approval_command_digest_binding_prevents_equivocation`). Updated `tag_app` in `pqc_swarm.pv` accordingly.

3. **Ground Station `_verify_revocation_notice()` Multi-Operator Fallback — ✅ FIXED (`run_ground_station.py:144–152`):**
   - *Finding:* Previously fell back to checking a single signature if `gs_signatures` was absent while `min_gs_signatures > 1`.
   - *Fix applied:* Added an explicit `if gs_trust_registry.min_gs_signatures > 1: return False, ...` rejection guard matching `DroneNode._verify_gs_authorization()`.

4. **Lexicographic `max_attempts = 64` Limit (`drone.py:561`):**
   - *Finding:* If SHA-256 commitments are omitted/bypassed and $\lvert S \rvert \ge k_s + 2$ with a corrupted share at index `0`, `itertools.combinations` misses valid clean subsets at $n \ge 30$ (Table in §7.2).
   - *Mitigation:* Keep commitments mandatory in production, and replace lexicographic iteration with randomized subset sampling (or Reed–Solomon / Berlekamp–Welch decoding).

---

## 9. Reproducing the Numerical Proofs

```bash
./venv/bin/python3 pqc-drone-swarm/formal/verify_theory.py
# Once ProVerif >= 2.04 is installed:
proverif pqc-drone-swarm/formal/pqc_swarm.pv
```
