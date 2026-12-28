# Theoretical & Formal Security Analysis — PQC Dual-Threshold Drone Swarm

**Companion Files:**
- ProVerif Model 1 (Runtime Consensus, Rekeying & Epoch 2): [`pqc-drone-swarm/formal/pqc_swarm.pv`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/pqc_swarm.pv)
- ProVerif Model 2 (Bootstrap, Signed Registry & 2-of-3 GS Quorum): [`pqc-drone-swarm/formal/pqc_swarm_bootstrap_quorum.pv`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/pqc_swarm_bootstrap_quorum.pv)
- Numerical Verification Script: [`pqc-drone-swarm/formal/verify_theory.py`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/verify_theory.py)
- Benchmark Data: [`workstation_test/baseline_comparison_xeon.json`](file:///home/aj-shaer/Desktop/pqc/workstation_test/baseline_comparison_xeon.json), [`workstation_test/benchmark_results_full _100.csv`](file:///home/aj-shaer/Desktop/pqc/workstation_test/benchmark_results_full%20_100.csv)

Notation matches [`PROJECT_STATE.md`](file:///home/aj-shaer/Desktop/pqc/PROJECT_STATE.md): fleet size $n$, approval threshold $k_a$, Shamir reconstruction threshold $k_s$ ($2 \le k_s \le k_a \le n$), multi-operator Ground Station threshold $m \le n_{\text{gs}}$, benchmark sample size $N$, finite field $\mathbb{F}_p$ with $p = 2^{521}-1$, replay window $W$ ($\pm 5.0\text{ s}$ default in `DroneNode`; configurable to $30.0\text{ s}$ in Docker), and packet loss rate $p_{\text{loss}}$.

---

## 1. System Model & Threat Models

### 1.1 Who Holds What Keys
- **Ground Station ($\text{GS}$):** Holds its Falcon-512 signing key $sk_{\text{GS}}$ (or a set of operator keys $\lbrace(id_j, sk_j)\rbrace_{j=1}^{n_{\text{gs}}}$), the current mission key $K_{\text{mission}} \in \lbrace 0,1\rbrace^{256}$, the active mesh key $K_{\text{mesh}} \in \lbrace 0,1\rbrace^{256}$, and a separate link key $K_{\text{link},i}$ for each drone.
- **Each Drone ($D_i$, $i \in \lbrace 1,\dots,n\rbrace$):** Holds its own Falcon-512 keypair $(sk_i, pk_i)$, its Shamir share $(x_i, y_i) = (x_i, f(x_i))$ with $1 \le x_i < p$, the pinned Ground Station key $pk_{\text{GS}}$ (and operator keys $\lbrace pk_j\rbrace$), the trusted peer list $\mathcal{R}$, expected share hashes $\lbrace H_j\rbrace$, its pairwise link key $K_{\text{link},i}$, the shared mesh key $K_{\text{mesh}}$, its geofence rules $\mathcal{G}_i$, and a bounded replay cache $\mathcal{C}_i$ ($M_{\max} = 4096$).

### 1.2 Attackers We Analyze
1. **Network Attacker — Dolev-Yao ($\mathcal{A}_{\text{DY}}$):** Controls all MQTT topics (`swarm/commands`, `swarm/approvals`, `swarm/shares`, `swarm/registry`). It can read, drop, delay, replay, alter, and inject any message, but cannot break strong cryptography without the right key.
2. **Quantum Attacker ($\mathcal{A}_{\text{Q}}$):** Can run Shor's algorithm, Grover's algorithm, and quantum lattice sieving (BKZ-2.0 with the standard quantum Core-SVP exponent $0.265\beta$).
3. **Captured Drone Attacker — Canetti-Krawczyk ($\mathcal{A}_{\text{CK}}$):** Steals $c$ drones and reads everything in their memory: $(sk_i, K_{\text{link},i})$, share $(x_i, y_i)$, and active `K_mesh`. We treat two cases separately: **offline share theft** (`K_mesh` not used to eavesdrop live traffic) and **active unrevoked insider** (`K_mesh` used to decrypt live shares before revocation). See §5.5 and §8.1.
4. **Cheating Insider Drone ($\mathcal{A}_{\text{Byz}}$):** A valid, registered drone that deliberately sends a fake or corrupted share $(x_i, y'_i)$ wrapped in a valid signature and valid encryption tag.
5. **Rogue Ground Station Operator ($\mathcal{A}_{\text{GS}}$):** Holds fewer than $m$ operator keys, or sends a validly signed command that breaks a drone's local geofence rules $\mathcal{G}_i$.

---

## 2. Speed, Memory & Bandwidth Scaling

Here $d = 512$ is the Falcon-512 ring size, $b_p = \lceil \log_2 p \rceil = 521$ bits is the size of one Shamir field element, $L_{\text{cmd}}, L_{\text{app}}, L_{\text{shr}}$ are the JSON packet sizes in bytes, and $M_{\max} = 4096$ is the replay cache cap.

### 2.1 Computation & Memory Cost

| Operation | Where It Lives | Time Complexity | Memory | What Drives the Cost |
| :--- | :--- | :--- | :--- | :--- |
| **Falcon-512 KeyGen** | `FalconSigner.keygen()` | $O(d \log d)$ avg | $O(d)$ | Solving the NTRU lattice equation + FFT tree |
| **Falcon-512 Sign** | `FalconSigner.sign()` | $O(d \log d)$ per try | $O(d)$ | Fast Fourier Gaussian sampling |
| **Falcon-512 Verify** | `FalconSigner.verify()` | $O(d \log d)$ | $O(d)$ | One NTT multiply + norm check $\lVert(s_1,s_2)\rVert^2 \le \lfloor\beta^2\rfloor$ |
| **Share Generation** | `generate_shares()` (Horner's rule) | $O(n \cdot k_s)$ field ops | $O(n + k_s)$ | Evaluating a degree-$(k_s-1)$ polynomial $n$ times |
| **Key Reconstruction** | `reconstruct_secret()` (Lagrange) | $O(k_s^2 + k_s \log p)$ field ops | $O(k_s)$ | Lagrange products + modular inverse `pow(den, -1, p)` |
| **Replacement Share** | `generate_replacement_share()` | $O(k_s^2 + k_s \log p)$ field ops | $O(k_s)$ | Evaluating the polynomial at one new index $n_{\text{new}}$ |
| **Share Hash Check** | `verify_share_commitment()` | $O(1)$ | $O(n)$ table | Constant-time `SHA-256` lookup |
| **AEAD Encrypt / Decrypt** | `ChaCha20Poly1305` (RFC 8439) | $O(\lvert M \rvert)$ | $O(\lvert M \rvert)$ | Scales linearly with message length |
| **Anti-Replay Check** | `AntiReplayFilter` | $O(1)$ avg; $O(M_{\max} \log M_{\max})$ on prune | $O(M_{\max})$ | Dictionary lookup + rare eviction when full |
| **One Drone Per Round** | `DroneNode` (stops early at quorum) | $O((m + k_a + k_s) d \log d + k_s^2)$ | $O(n + k_s + M_{\max})$ | Checks $m$ GS sigs + up to $k_a$ approvals + $k_s$ shares |
| **Whole Swarm Per Round** | All $n$ drones in parallel | $O(n(m + k_a + k_s) d \log d + n k_s^2)$ total | $O(n^2)$ total | Each drone runs on its own CPU, so latency stays flat in $n$ |
| **Revoke + Rekey** | `create_revocation_notice()` | $O(m d \log d + n \lvert K_{\text{mesh}} \rvert)$ at GS | $O(n)$ envelopes | One encrypted `K_mesh_new` envelope per surviving drone |
| **Bad-Share Retry** | `execute_command()` | $O(\min(A_{\max}, \binom{\lvert S \rvert}{k_s}) \cdot k_s^2)$, $A_{\max}=64$ | $O(\lvert S \rvert)$ | Only runs if hash checks are off or bypassed |

> [!NOTE]
> Even though `reconstruct_secret()` runs one modular inverse per Lagrange term instead of batch inversion, at $n = 50, k_s = 20$ reconstruction only takes `0.319–1.278 ms` across hardware tiers (`COMPARISON.md`). That is tiny compared to radio delay (`15–105 ms`).

### 2.2 Network Traffic (Messages & Bytes Per Round)

| Protocol Phase | Messages Sent | Growth Rate | Falcon-512 C Size at $n = 50$ |
| :--- | :---: | :---: | :--- |
| **Wave 1: GS Command** | $n$ | $O(n \cdot (m \lvert\sigma\rvert + \lvert\text{ct}\rvert))$ | 50 × 1,678 = 83,900 B ($m=1$) |
| **Wave 2: Approvals** | $r(n-1) \le n(n-1)$ | $O(n^2 \cdot \lvert\sigma\rvert)$ | ≈ 47.5 × 49 × 1,421 = 3.31 MB |
| **Wave 3: Shares** | $s(n-1) \le n(n-1)$ | $O(n^2 \cdot (\lvert\sigma\rvert + b_p))$ | ≈ 47.5 × 49 × 1,880 = 4.38 MB |
| **Total Per Round** | $n + (r+s)(n-1)$ | $O(n m \lvert\sigma\rvert + n^2 (\lvert\sigma\rvert + b_p))$ | **7,584.9 KiB** (formula) vs. **7,797.1 KiB** (measured) |
| **Registry / Boot** | $n$ (broadcast) | $O(n \cdot (\lvert pk\rvert + b_p + \lvert H\rvert) + m\lvert\sigma\rvert)$ | Linear in $n$; runs only once at startup or join |
| **Revoke + Rekey** | $n$ (broadcast) | $O(n \cdot \lvert K_{\text{mesh}}\rvert + m\lvert\sigma\rvert)$ | Linear in $n$ (one rekey envelope per survivor) |

Expected traffic formula checked by `verify_theory.py` against `baseline_comparison_xeon.json` ($p_{\text{loss}} = 0.05$, $k_a = 35, k_s = 20$, Balanced):

$$E[B_{\text{wire}}] = n \cdot L_{\text{cmd}} + n(1 - p_{\text{loss}})(n - 1)(L_{\text{app}} + L_{\text{shr}})$$

Measured traffic is about 2.3% to 3.7% higher across all five schemes simply because successful rounds tend to have slightly more drones receiving the initial command.

**Baseline Comparison at $n = 50$, Balanced Profile, 5% Packet Loss (Xeon 100-run):**

| Scheme | $L_{\text{cmd}}$ (B) | $L_{\text{app}}$ (B) | $L_{\text{shr}}$ (B) | Actual Wire (KiB) | Formula (KiB) | Worst Case $p=0$ (KiB) | Fits 1,500 B Wi-Fi MTU? |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `Ed25519 (C)` | 497 | 239 | 700 | 2,241.0 | 2,158.6 | 2,270.9 | Yes |
| `ECDSA-P256 (C)` | 511 | 253 | 714 | 2,306.8 | 2,222.9 | 2,338.6 | Yes |
| `RSA-2048 (C)` | 881 | 623 | 1,083 | 4,052.2 | 3,920.7 | 4,124.8 | Yes |
| **`Falcon-512 (C)`** | **1,678** | **1,421** | **1,880** | **7,797.1** | **7,584.9** | **7,979.8** | **Approvals Yes** (Shares: 2 frames) |
| `ML-DSA-44 (C)` | 5,209 | 4,951 | 5,412 | 24,504.3 | 23,808.9 | 25,048.6 | No (4 frames/approval) |

---

## 3. Packet-Loss Survival Probability Formula

Let $q = 1 - p_{\text{loss}}$ be the chance a single link delivers a packet (matching `in_memory_sim.py`). Let $T(m, k, p_{\text{loss}})$ be the binomial probability that at least $k$ out of $m$ deliveries succeed:

$$T(m, k, p_{\text{loss}}) = \Pr[\mathrm{Bin}(m, 1 - p_{\text{loss}}) \ge k] = \sum_{i=k}^{m} \binom{m}{i} q^i p_{\text{loss}}^{m-i}$$

Following the three message waves in a round:
1. **Wave 1 (Command):** $R \sim \mathrm{Bin}(n, q)$ drones receive the command and approve it themselves.
2. **Wave 2 (Approvals):** Given $r \ge k_a$ approving drones, each one reaches $k_a$ approvals with probability $p_{\text{auth}}(r) = T(r-1, k_a - 1, p_{\text{loss}})$. Treating drones as independent gives $S \mid R=r \sim \mathrm{Bin}(r, p_{\text{auth}}(r))$ drones that release a share.
3. **Wave 3 (Shares):** Given $s \ge k_s$ releasing drones, each one already has its own share and succeeds if at least $k_s - 1$ other shares arrive, which happens with probability $p_{\text{exec}}(s) = T(s-1, k_s - 1, p_{\text{loss}})$. The round succeeds if at least $k_s$ drones execute:

$$P_{\text{round}}(n, k_a, k_s, p_{\text{loss}}) \approx \sum_{r=k_a}^{n} \binom{n}{r} q^r p_{\text{loss}}^{n-r} \sum_{s=k_s}^{r} \binom{r}{s} p_{\text{auth}}(r)^s (1 - p_{\text{auth}}(r))^{r-s} \, T\!\big(s, k_s, 1 - p_{\text{exec}}(s)\big)$$

### Comparison Against 100 Benchmark Configs (10,000 Xeon Rounds)

| Profile ($k_a/n$, $k_s/n$) | 0% Loss (Emp / Ana) | 5% Loss | 10% Loss | 15% Loss | 20% Loss |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **High-Availability (`0.60, 0.30`)** | `100.0% / 100.0%` | `100.0% / 100.0%` | `100.0% / 99.9%` | `99.0% / 98.4%` | `87.2% / 85.7%` |
| **Balanced (`0.70, 0.40`)** | `100.0% / 100.0%` | `100.0% / 99.9%` | `98.2% / 97.8%` | `78.6% / 74.6%` | `34.6% / 26.3%` |
| **Strict (`0.80, 0.50`)** | `100.0% / 100.0%` | `99.2% / 98.6%` | `68.6% / 65.4%` | `15.4% / 14.4%` | `2.6% / 3.0%` |
| **Legacy Baseline (`0.70, 0.70`)** | `100.0% / 100.0%` | `99.8% / 99.1%` | `89.0% / 80.7%` | `38.6% / 22.3%` | `3.6% / 2.7%` |

- **Average error across all 100 configs:** **2.76 percentage points** (exact `0.00 pp` at 0% loss).
- **Why the formula is slightly pessimistic near the drop-off cliff:** The formula treats every drone's approvals as independent coin flips, whereas in a real round drones share the same pool of `r` senders.
- **Why decoupling works:** Keeping $k_s < k_a$ leaves extra approving drones to cover dropped shares. That is why High-Availability keeps **87.2%** success (formula: **85.7%**) at 20% packet loss while Legacy ($k_a = k_s$) collapses to **3.6%** (formula: **2.7%**).

---

## 4. BAN Logic Authentication Proof

BAN logic is a classic step-by-step logic used to check whether a receiver can prove a message is **genuine**, **fresh**, and **authorized**.

### 4.1 Symbols & Rules Used
- $P \models X$: $P$ believes $X$.
- $P \triangleleft X$: $P$ received $X$.
- $P \mid\sim X$: $P$ once sent $X$.
- $P \mid\Rightarrow X$: $P$ has authority over $X$.
- $\operatorname{fresh}(X)$: $X$ is fresh (not a replay).
- $\stackrel{K}{\longrightarrow} P$: $K$ is $P$'s public key; $P \stackrel{K}{\longleftrightarrow} Q$: $K$ is a secret key shared by $P$ and $Q$.
- $\lbrace X \rbrace_{K^{-1}}$: signed with $K^{-1}$; $\lbrace X \rbrace_K$: encrypted and authenticated with $K$.

Standard rules:
- **R1 (Signature Meaning):** $\dfrac{P \models \stackrel{K}{\longrightarrow} Q, \quad P \triangleleft \lbrace X \rbrace_{K^{-1}}}{P \models Q \mid\sim X}$
- **R2 (Shared-Key Meaning):** $\dfrac{P \models P \stackrel{K}{\longleftrightarrow} Q, \quad P \triangleleft \lbrace X \rbrace_K}{P \models Q \mid\sim X}$
- **R3 (Freshness Check):** $\dfrac{P \models \operatorname{fresh}(X), \quad P \models Q \mid\sim X}{P \models Q \models X}$
- **R4 (Authority):** $\dfrac{P \models Q \mid\Rightarrow X, \quad P \models Q \models X}{P \models X}$
- **R5 (Freshness Spreads to Whole Message):** $\dfrac{P \models \operatorname{fresh}(X)}{P \models \operatorname{fresh}(X, Y)}$
- **R6 (Splitting a Belief):** $\dfrac{P \models Q \models (X, Y)}{P \models Q \models X}$

### 4.2 Simplified Protocol Messages

- **M1 (`swarm/commands`):**

$$\text{GS} \to D_i: \quad \lbrace \text{cid}, t_c, n_c, \text{aad}, \lbrace \text{cmd} \rbrace_{K_{\text{mission}}} \rbrace_{sk_{\text{GS}}}$$

  (or signed by $m$ distinct operator keys $\lbrace sk_{o_j} \rbrace_{j=1}^{m}$).

- **M2 (`swarm/approvals`):**

$$D_j \to D_i: \quad \lbrace \text{cid}, D_j, t_a, H(\text{cmd}) \rbrace_{sk_j}$$

  (includes `command_digest_hex`).

- **M3 (`swarm/shares`):**

$$D_j \to D_i: \quad \lbrace \text{cid}, D_j, t_s, n_s, \lbrace x_j, y_j \rbrace_{K_{\text{mesh}}} \rbrace_{sk_j}$$

- **M4 (`swarm/registry` — Revoke & Rekey):**

$$\text{GS} \to D_i: \quad \lbrace D_{\text{rev}}, \text{reason}, t_r, n_r, \lbrace K'_{\text{mesh}}, D_{\text{rev}} \rbrace_{K_{\text{link},i}} \rbrace_{sk_{\text{GS}}}$$

### 4.3 Starting Assumptions
- **A1:** Every drone holds the real, pinned GS public key (checked via `gs_key_proof`).
- **A2:** Every drone holds valid, unrevoked peer public keys (from the signed `peer_registry`).
- **A3:** Each drone shares its own secret link key $K_{\text{link},i}$ with the GS.
- **A4:** Each drone trusts its clock (within window $W$) and `AntiReplayFilter` so timestamps and nonces are fresh.
- **A5:** Each drone accepts GS authority over commands (within geofence $\mathcal{G}_i$ and $m$-of-$n_{\text{gs}}$) and revocations/rekeys, and accepts peer authority over their own approvals and committed shares.

### 4.4 What the Proof Derives
- **G1 — Authentic, fresh commands:** From **M1**, **A1**, **R1**, **A4**, **R5**, **R3**, **R6**, **A5**, and **R4** (plus the local geofence check), Drone $D_i$ believes the command genuinely came from the GS (or $m$ distinct operators) and is fresh. $\square$
- **G2 — Authentic peer approvals tied to the exact command:** For each unrevoked peer $D_j \in Q_a$ ($\lvert Q_a \rvert \ge k_a$), from **M2**, **A2**, **R1**, **A4**, **R5**, **R3**, **A5**, and **R4**, plus checking $H(\text{cmd})$ against `known_commands[cid].digest()`, Drone $D_i$ believes $D_j$ approved that exact command. $\square$
- **G3 — Authentic, uncorrupted shares:** From **M3**, **A2**, **R1**, **A4**, **R5**, and **R3**, Drone $D_i$ believes $D_j$ sent the encrypted share freshly. Decrypting with `K_mesh` (AAD-checked) and matching `hash_commit(Dj, xj, yj) == Hj` confirms it is the exact share issued by the GS. $\square$
- **G4 — Authentic revocation and new mesh key:** From **M4**, **A1**, **R1**, **A4**, **R5**, and **R3**, Drone $D_i$ believes the GS issued the revocation freshly. Decrypting the inner envelope with $K_{\text{link},i}$ (**A3**, **R2**, **R5**, **R3**) and applying **A5**, **R4** proves the new key $K'_{\text{mesh}}$ is genuine. $\square$

> **What BAN logic cannot check:** BAN logic does *not* prove secrecy or catch stolen group keys. Those are proved automatically with **ProVerif 2.05** (§5) and the cryptographic/threshold analysis (§6–§7).

---

## 5. Automated Formal Verification (ProVerif 2.05)

To check every phase quickly with zero timeouts (~8 seconds total across all four runs), the protocol is split into two ProVerif 2.05 models:
- **Model 1 — [`pqc_swarm.pv`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/pqc_swarm.pv) (`3.77 s`):** Tests runtime consensus, offline capture of `d3` (`c=1<k_s`), digest-bound approvals, revocation + pairwise `K_mesh_new` rotation, and full Epoch-2 execution on both `d1` and `d2` (using `e1`/`e2` epoch tags).
- **Model 2 — [`pqc_swarm_bootstrap_quorum.pv`](file:///home/aj-shaer/Desktop/pqc/pqc-drone-swarm/formal/pqc_swarm_bootstrap_quorum.pv) (`0.12 s`):** Tests `K_prov` secrecy, HMAC-SHA256 key proofs (`gs_key_proof`, `gs_operators_proof`), authenticated joins (`join_proof`), Falcon-512 signed registry bundles, and **2-of-3 multi-operator GS quorum** (with `op3` compromised) on both commands and revocations.

> [!NOTE]
> **Verified with ProVerif 2.05** (installed locally via `opam` switch `pqc-proverif`, OCaml `4.14.2`, at `~/.local/bin/proverif`). Across both default models: **20/20 security checks passed (`true`)**, **7/7 reachability checks confirmed normal runs work (`false`)**, and both negative tests flipped exactly the expected checks to `false`.

### 5.1 How Primitives Are Modeled
- **Signatures:** `checksign(sign(m, sk), m, pk(sk)) = true` (unforgeable Falcon-512).
- **AEAD:** `aead_dec(aead_enc(m, k, n, ad), k, n, ad) = m` (`ChaCha20-Poly1305` with strict AAD check).
- **HMAC-SHA256:** `check_hmac(hmac(m, k), m, k) = true` (bootstrap proofs).
- **2-of-3 Operators:** `check_2of3(oa, sa, ob, sb, m, p1, p2, p3) = true` only accepts the 6 *distinct* operator pairs — sending the same operator twice is impossible.
- **Shamir SSS ($k_s=2, n=3$):** `reconstruct(s_a, s_b) = K_mission` only succeeds on two *different* share indices $(x_1, x_2), (x_1, x_3), (x_2, x_3)$.

### 5.2 Model 1 Results — Runtime, Rekeying & Epoch 2 (`pqc_swarm.pv`)

| Check | What It Tests | Default (Offline $c=1<k_s$) | Insider Test (`K_mesh` leaked) |
| :--- | :--- | :---: | :---: |
| **Q1a** | `not attacker(K_mission[])` | **`true`** (Secret) | **`false`** (Attack found) |
| **Q1b** | `not attacker(mission_payload[])` | **`true`** (Secret) | **`false`** (Attack found) |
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
| **Q6a–d** | Normal runs reach Epoch 1, Revocation, and Epoch 2 on `d1` & `d2` | **4/4 Reachable (`false`)** | **4/4 Reachable (`false`)** |

### 5.3 Model 2 Results — Bootstrap, Registry & 2-of-3 Quorum (`pqc_swarm_bootstrap_quorum.pv`)

| Check | What It Tests | Default (`op3` stolen) | Negative Test (`op2 + op3` stolen) |
| :--- | :--- | :---: | :---: |
| **B1** | `not attacker(K_prov[])` | **`true`** (Secret) | **`true`** (Secret) |
| **B2a** | `event(DronePinnedGS) ==> event(GSAnnouncedKey)` | **`true`** | **`true`** |
| **B2b** | `event(DronePinnedOps) ==> event(GSAnnouncedOps)` | **`true`** | **`true`** |
| **B3a/b** | `event(GSAcceptedJoin(d1/d2)) ==> event(DroneJoined(d1/d2))` | **`true` / `true`** | **`true` / `true`** |
| **B4** | `event(DroneAcceptedRegistry) ==> event(GSRegisteredBundle)` | **`true`** | **`true`** |
| **B5a** | `event(DroneAccepted2of3Cmd) ==> event(GSDispatched2of3)` | **`true`** | **`false`** (Expected break) |
| **B5b** | `event(DroneAccepted2of3Rev) ==> event(GSRevoked2of3)` | **`true`** | **`false`** (Expected break) |
| **B6a–c** | Normal runs reach Registry, 2-of-3 Cmd, and 2-of-3 Revoke | **3/3 Reachable (`false`)** | **3/3 Reachable (`false`)** |

> **Scope note:** In Model 1, each drone phase accepts one command cycle (representing `AntiReplayFilter`), while `GroundStation` runs unboundedly (`!GroundStation`). When we removed that single-cycle limit without a replay table, ProVerif flagged `inj-event` as `false` — confirming that `AntiReplayFilter` is genuinely required.

### 5.4 Replay Protection & Clock-Skew Rule
`AntiReplayFilter` prevents replays **and** avoids dropping real messages when:
1. **Clock sync (safety):** $\lvert t_{\text{node}} - t_{\text{sender}} \rvert \le W$.
2. **Cache cap (safety):** Fewer than $M_{\max} = 4096$ valid accepted messages arrive in any $2W$ window.
3. **Verify before recording (safety):** `record_seen()` only runs *after* signature verification passes, so junk packets can't fill up the cache or block real nonces.
4. **Arrival delay (liveness):** A real packet sent with clock gap $\lvert t_{\text{node}} - t_{\text{sender}} \rvert_{\text{skew}}$ and network delay $\Delta T_{\text{net}} \ge 0$ is accepted as long as:

$$\lvert t_{\text{node}} - t_{\text{sender}} \rvert_{\text{skew}} + \Delta T_{\text{net}} \le W$$

This explains why **$W = 5.0\text{ s}$** works in simulation (delay ≤ 0.1 s), while Docker uses **$W = 30.0\text{ s}$** to absorb CPU queuing spikes (1.6–5.8 s at $n = 50$).

Even after an entry expires from the cache at $2W$, any stale replay older than $W$ is still rejected by the timestamp check.

### 5.5 Forward Secrecy — What Holds and What Doesn't
- **After revocation (holds):** Rotating $K_{\text{mesh}} \to K'_{\text{mesh}}$ via pairwise `rekey_envelopes` locks a revoked drone out of all *future* share broadcasts.
- **Across mission epochs (holds):** Starting a new mission with a fresh $K_{\text{mission}}$ and fresh polynomial $f'(x)$ (and wiping old state on RTL) protects past epochs from later share capture.
- **Within one epoch (does NOT hold continuously):** Because `K_link,i` is a static shared key (no ephemeral KEM like ML-KEM-768) and `K_mission` shares are reused during a mission, someone who records traffic *and later* steals `K_link,i` (or $\ge k_s$ shares from that same epoch) could decrypt past messages from that epoch.

---

## 6. Post-Quantum Strength & Composed Security

The underlying proofs for Falcon/NIST and Shamir (1979) come from their original papers. This section checks **our chosen parameter sizes** and shows how they fit together in this protocol.

### 6.1 Falcon-512 & Falcon-1024 Lattice Hardness (Core-SVP)
Computed with [`falcon_py/scripts/parameters.py`](file:///home/aj-shaer/Desktop/pqc/falcon_py/scripts/parameters.py) using standard classical ($0.292\beta$, `[BDGL16]`), quantum ($0.265\beta$, `[Laa16]`), and `[Duc18]` dimensions-for-free estimates:

| Metric | Falcon-512 (Used) | Falcon-1024 (Upgrade Option) |
| :--- | :---: | :---: |
| Ring & Modulus | $\mathbb{Z}[x]/(x^{512}+1)$, $q=12289$ | $\mathbb{Z}[x]/(x^{1024}+1)$, $q=12289$ |
| Gram-Schmidt Norm `gs_norm` | 129.70 | 129.70 |
| Gaussian Std Dev $\sigma$ | 165.74 | 168.39 |
| Max Norm Bound $\lfloor\beta\rfloor$ | 5,833 | 8,382 |
| Max Signing Queries | $2^{64}$ | $2^{64}$ |
| Signature Size (Max / Native C Avg) | `666 B` / `655.04 B` | `1,280 B` |
| **Key Recovery BKZ Blocksize $\beta$ (opt)** | **`458` (`418`)** | `936` (`869`) |
| **Key Recovery Classical Core-SVP (opt)** | **`133` bits (`122` bits)** | `273` bits (`253` bits) |
| **Key Recovery Quantum Core-SVP (opt)** | **`121` bits (`110` bits)** | `248` bits (`230` bits) |
| **Forgery BKZ Blocksize $\beta$ (opt)** | **`411` (`374`)** | `952` (`884`) |
| **Forgery Classical Core-SVP (opt)** | **`120` bits (`109` bits)** | `277` bits (`258` bits) |
| **Forgery Quantum Core-SVP (opt)** | **`108` bits (`99` bits)** | `252` bits (`234` bits) |

Falcon-512 meets **NIST Category 1** (roughly comparable to AES-128). By contrast, classical baselines (`Ed25519`, `ECDSA-P256`, `RSA-2048`) drop to **`0` quantum bits** under Shor's algorithm.

### 6.2 Quantum Strength of All Supporting Algorithms

| Algorithm | Parameter Used | Classical Security | Quantum Security | Used For |
| :--- | :--- | :---: | :---: | :--- |
| **Falcon-512** | $d=512, q=12289$ | 120–133 Core-SVP (NIST L1) | 99–121 Core-SVP (NIST L1) | All signatures |
| **ChaCha20-Poly1305** | 256-bit key, 96-bit nonce | 256-bit enc; 128-bit MAC | **128-bit** (Grover $2^{256/2}$) | Command, share & rekey encryption |
| **Shamir SSS** | $\mathbb{F}_p$, $p=2^{521}-1$, 256-bit $S$ | Unconditional | Unconditional | Secret sharing ($c < k_s$ offline shares) |
| **SHA-256** | 256-bit hash | 128-bit collision / 256-bit preimage | ~85–128-bit collision / 128-bit preimage | Digests & share commitments |
| **HMAC-SHA256** | 256-bit `provision_secret` | 256-bit | **128-bit** (Grover) | Link keys & bootstrap proofs |

Note: `compute_share_commitment()` hashes `SHARE_COMMIT:drone_id:x:y` without a random salt. That is still safe because $y$ has 521 bits of entropy, so guessing it by brute force takes $\approx 2^{256}$ quantum steps.

### 6.3 Linking the Protocol Back to Real Crypto Hardness
ProVerif treats crypto as unbreakable black boxes. In real life, a simple reduction connects a break of our swarm protocol directly back to breaking the underlying algorithms (with $n$ drones and $n_{\text{gs}}$ operators):

1. **Forging messages (commands, approvals, registry, or revocations):** If an attacker tricks an honest drone into accepting a fake message (with fewer than $m$ stolen operator keys), they must have either forged a `Falcon-512` signature, found a `SHA-256` collision, or forged an `HMAC-SHA256` bootstrap proof:

$$\mathrm{Adv}^{\text{Forge}}_{\Pi}(\mathcal{A}) \le (n + n_{\text{gs}} + 1)\,\mathrm{Adv}^{\text{EUF-CMA}}_{\text{Falcon-512}}(\mathcal{B}_1) + \mathrm{Adv}^{\text{CR}}_{\text{SHA-256}}(\mathcal{B}_2) + \mathrm{Adv}^{\text{PRF}}_{\text{HMAC-SHA256}}(\mathcal{B}_3)$$

2. **Reading secret payloads (external eavesdropper, offline $c < k_s$ theft, or revoked node after rekey):** Breaking confidentiality requires breaking `HMAC-SHA256` (to guess link keys), breaking `ChaCha20-Poly1305` (to read encrypted messages), or beating Shamir's tiny $\frac{1}{p-1} \approx 2^{-521}$ gap from excluding a zero top coefficient:

$$\mathrm{Adv}^{\text{Conf}}_{\Pi}(\mathcal{A}) \le \mathrm{Adv}^{\text{PRF}}_{\text{HMAC-SHA256}}(\mathcal{B}_4) + (n + 2)\,\mathrm{Adv}^{\text{IND-CCA2}}_{\text{ChaCha20-Poly1305}}(\mathcal{B}_5) + \frac{1}{p - 1}$$

3. **Faking a committed share:** Submitting an altered share $y'_i \ne y_i$ that still matches its stored hash requires breaking `SHA-256` second-preimage resistance:

$$\mathrm{Adv}^{\text{Byz}}_{\Pi}(\mathcal{A}) \le n\,\mathrm{Adv}^{\text{2ndPre}}_{\text{SHA-256}}(\mathcal{B}_6)$$

Because each individual algorithm resists quantum attacks (§6.1–§6.2), the combined chance of breaking the swarm is negligible too.

---

## 7. Collusion, Cheating Shares, Drop-Outs & Split-Brain

### 7.1 Stealing Fewer Than $k_s$ Offline Shares
Let $f(x) = S + \sum_{j=1}^{k_s-1} a_j x^j \in \mathbb{F}_p[x]$ with $p = 2^{521}-1$, random middle coefficients $a_1,\dots,a_{k_s-2} \in \mathbb{F}_p$, and non-zero top coefficient $a_{k_s-1} \in [1, p-1]$ (`sss.py`). If an attacker steals $c \le k_s - 1$ offline shares (and does *not* listen to a live round with `K_mesh`):
1. Pairing any candidate key $S^* \in \mathbb{F}_p$ at $x = 0$ with the $c$ stolen shares defines $c + 1 \le k_s$ points.
2. When $c = k_s - 1$, Lagrange interpolation gives exactly one polynomial of degree $\le k_s - 1$ for every possible $S^*$ (excluding at most the single $S^*$ that forces $a_{k_s-1} = 0$, a $\frac{1}{p-1} \approx 2^{-521}$ difference).
3. So every valid 256-bit key stays essentially equally likely:

$$\Pr[S = S^* \mid \{(x_i, y_i)\}_{i=1}^{c}] \le \frac{1}{2^{256}}$$

*(Remember the active `K_mesh` insider caveat in §5.5 and §8.1.)*

### 7.2 Cheating Shares & Fallback Retry Limit
1. **Normal mode (`SHA-256` commitments ON):** Every share is hashed inside the signed registry bundle. Any tampered share is dropped immediately at `receive_share()` in $O(1)$ before reconstruction ever starts.
2. **Only if commitments are OFF / bypassed:** `execute_command()` tries `itertools.combinations(all_shares, ks)` up to `max_attempts = 64` (`drone.py:561`). Because combinations run in fixed order, a bad share sitting at slot `0` stays in the first $\binom{\lvert S \rvert - 1}{k_s - 1}$ tries before getting skipped:

| Scale $(n, k_a, k_s)$ | $\lvert S \rvert = k_s + 1$: Total / Slot-0 Wait | $\lvert S \rvert = k_s + 2$: Total / Slot-0 Wait | Full $\binom{k_a}{k_s}$ |
| :---: | :---: | :---: | ---: |
| `(5, 3, 3)` | `4` / `3` PASS | `10` / `6` PASS | `1` |
| `(10, 7, 4)` | `5` / `4` PASS | `15` / `10` PASS | `35` |
| `(20, 14, 8)` | `9` / `8` PASS | `45` / `36` PASS | `3,003` |
| `(30, 21, 12)` | `13` / `12` PASS | `91` / **`78` MISS** | `293,930` |
| `(50, 35, 20)` | `21` / `20` PASS | `231` / **`210` MISS** | `3.25e9` |

*(If a deployment ever runs without commitments, shuffled subsets or Berlekamp–Welch decoding avoids this.)*

### 7.3 Drop-Outs & Split-Brain Safety
If radio loss splits $n$ active drones into separate disconnected groups $P_1, \dots, P_{m_{\text{part}}}$ with $\sum_{\ell} \lvert P_\ell \rvert = n$:
1. **No split-brain:** Because every profile requires $k_a > n / 2$ (`0.60n`, `0.70n`, `0.80n`, and Legacy `0.70n`), **at most one** group can ever reach $k_a$ approvals. Two isolated groups can never execute conflicting commands at the same time.
2. **Safe abort / RTL:** Any group smaller than $\max(k_a, k_s)$ (meaning $n - k_a + 1$ drones dropped for approvals, or $n - k_s + 1$ dropped for shares) hits heartbeat timeout (`15.0 s`), runs `trigger_failsafe_rtl()`, and wipes its share `(0, 0)`, `mesh_key`, and `link_key`.
3. **Decoupled boundary:** With $k_s < k_a$, a drone that gets $k_a$ approvals but later drops below $k_s$ shares simply refuses to execute (`can_execute() == False`) until enough shares arrive or RTL triggers.

---

## 8. Issues Found During Formal Analysis

1. **Shared `K_mesh` allows a live unrevoked spy to read broadcast shares (`drone.py:374`, `run_drone_node.py`) — Documented for paper:**
   - Outsiders learn nothing, and revoked drones are locked out of future rounds via `K_mesh_new`. However, *one* captured drone that still holds the active `K_mesh` can decrypt peer shares during a live round before revocation (confirmed in ProVerif Model 1).
   - *Future work:* Non-interactive threshold decryption (drones broadcast masked partial decryptions instead of raw shares), or rotating keys more often to shrink the exposure window.

2. **`ApprovalMessage` did not bind the command hash — FIXED (`messages.py:102–137`, `drone.py:278–355`):**
   - Added `command_digest_hex` to `ApprovalMessage` so approvals lock onto the exact command content, preventing a hacked Ground Station from reusing the same `command_id` across two different payloads. Verified by `test_approval_command_digest_binding_prevents_equivocation`.

3. **Ground Station revocation checker fell back to 1 signature — FIXED (`run_ground_station.py:144–152`):**
   - When `min_gs_signatures > 1`, drones already rejected single-signature revocations, but the Ground Station script did not. Added the matching `if gs_trust_registry.min_gs_signatures > 1: return False, ...` check.

4. **Fallback retry cap (`max_attempts = 64`, `drone.py:561`) — Minor paper footnote:**
   - Does not affect normal operation (because `SHA-256` commitments block bad shares upfront). Worth a one-sentence footnote covering deployments that disable commitments at $n \ge 30$.

---

## 9. How to Re-Run the Proofs

```bash
./venv/bin/python3 pqc-drone-swarm/formal/verify_theory.py
~/.local/bin/proverif pqc-drone-swarm/formal/pqc_swarm.pv
~/.local/bin/proverif pqc-drone-swarm/formal/pqc_swarm_bootstrap_quorum.pv
```
