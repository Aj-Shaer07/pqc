# Post-Quantum Cryptographic Drone Swarm — Technical Journal Implementation

**Target Venues:** IEEE Transactions on Information Forensics and Security (TIFS) / IEEE Transactions on Dependable and Secure Computing (TDSC) / IEEE Internet of Things Journal  
**Repository:** `https://github.com/Aj-Shaer07/pqc.git`  
**Document Purpose:** Unified architectural and empirical specification of the implemented cryptographic engines, decentralized dual-threshold consensus protocol, containerized Docker testbed, adversarial defense batteries, and classical/PQC baseline evaluations.

---

## 1. System Overview & Problem Formulation

Unmanned Aerial Vehicle (UAV) swarms operating in tactical, surveillance, and disaster-response scenarios rely on low-latency wireless mesh communications. Existing threshold command-and-control protocols typically assume classical asymmetric primitives (RSA, ECDSA, ECDH) and centralized coordinators, creating two fundamental vulnerabilities:

1. **Quantum Threat (Shor's Algorithm):** Quantum computers break discrete-logarithm and integer-factorization problems in polynomial time, compromising classical Ground Station command signatures, peer approvals, and key exchanges.
2. **Single Point of Failure (Centralized Coordinators):** Centralized threshold engines can be jammed, physically targeted, or hijacked to paralyze swarm execution.

This architecture implements a **Decentralized Post-Quantum Cryptographic (PQC) Dual-Threshold $(k_a, k_s)$ Swarm Coordination Framework**, where each UAV acts as an autonomous, self-verifying peer node over an isolated MQTT mesh bus.

```mermaid
flowchart TD
    GS["Ground Station\n(Falcon-512 Signed Dispatch)"] -->|"swarm/commands"| Broker(("Eclipse Mosquitto\nMQTT Broker"))
    Broker -->|"swarm/commands"| D1["Drone Node 1\n(Local Threshold Engine)"]
    Broker -->|"swarm/commands"| D2["Drone Node 2\n(Local Threshold Engine)"]
    Broker -->|"swarm/commands"| D3["Drone Node n\n(Local Threshold Engine)"]
    
    D1 <-->|"swarm/approvals\n(Gossip Falcon Signatures)"| D2
    D2 <-->|"swarm/approvals\n(Gossip Falcon Signatures)"| D3
    D1 <-->|"swarm/approvals\n(Gossip Falcon Signatures)"| D3

    D1 -->|"swarm/shares\n(When Approvals >= ka)"| Broker
    D2 -->|"swarm/shares\n(When Approvals >= ka)"| Broker
    D3 -->|"swarm/shares\n(When Approvals >= ka)"| Broker
    
    Broker -->|"swarm/telemetry\n(Metrics & Security Alerts)"| GS
```

---

## 2. Cryptographic Primitives & Core Packaging

All core cryptographic modules reside in `pqc-drone-swarm/src/pqc_swarm/`.

### 2.1 Falcon-512 Digital Signature Subsystem
- **Hardness Basis:** Short Integer Solution (SIS) over NTRU lattices (NIST PQC standard, Category 1).
- **Role:** Unforgeable post-quantum origin authentication for Ground Station command/revocation notices and drone peer approvals/shares.
- **Wire & Compute Profile:** Public key $\approx 897\text{ bytes}$, signature $\approx 655\text{–}666\text{ bytes}$. Verified empirically in $0.038\text{–}0.050\text{ ms}$ (Native C `liboqs`) and $\sim 3.5\text{–}5.6\text{ ms}$ in the auditable pure-Python prototype (`falcon_py`).
- **Implementation:** `FalconSigner` (`src/pqc_swarm/crypto/falcon.py`) and drop-in native C / classical comparison adapters (`ECDSAP256Signer`, `Ed25519Signer`, `RSA2048Signer`, `NativePQCSigner` in `src/pqc_swarm/crypto/baselines.py`).

### 2.2 Hardened $(k_s, n)$ Shamir's Secret Sharing & Commitments
- **Finite Field Polynomial:** Encodes the 256-bit mission key $S = a_0$ as the constant term of a random degree-$(k_s - 1)$ polynomial over the Mersenne prime field $\mathbb{F}_p$ ($p = 2^{521} - 1$), with CSPRNG coefficients (`secrets.randbelow`):
  $$f(x) = S + \sum_{i=1}^{k_s - 1} a_i x^i \pmod p$$
- **Evaluation & Reconstruction:** Evaluates shares via Horner's rule ($O(k_s)$) and reconstructs $K_{\text{mission}} = f(0)$ via Lagrange interpolation with modular inverses computed by Fermat's Little Theorem ($\text{pow}(\text{den}, p - 2, p)$):
  $$S = \sum_{j=1}^{k_s} y_j \prod_{m \neq j} \frac{-x_m}{x_j - x_m} \pmod p$$
- **Peer Share Integrity Commitments (Trusted-Dealer) & Replacement Evaluation:** `compute_share_commitment()` binds `(drone_id, x, y)` using `SHA-256` against insider coordinate corruption under the Ground Station's trusted-dealer ($m$-of-$n_{\text{gs}}$ operator-governed) model rather than malicious-dealer polynomial VSS, while `generate_replacement_share()` interpolates $y_{\text{new}} = f(n_{\text{new}}) \pmod p$ for zero-rekey replacement onboarding (`src/pqc_swarm/crypto/sss.py`).

### 2.3 ChaCha20-Poly1305 AEAD & Pairwise Provisioning
- **Stream AEAD (RFC 8439):** Uses 256-bit keys and 96-bit nonces with Poly1305 tags to protect mission commands ($K_{\text{mission}}$ rotating per Ground Station mission epoch and per round in simulation), broadcast Shamir shares ($K_{\text{mesh}}$ rotating on node revocation for active-session forward secrecy; proactive $g(0)=0$ intra-epoch share refresh is out of scope), and pairwise Ground-Station-to-drone provisioning/rekey envelopes ($K_{\text{link}, i}$).
- **Associated Authenticated Data (AAD):** Cryptographically binds packet metadata (or signed flight waypoints on commands) before decryption; any tampering fails authentication (`InvalidTag`).
- **Bootstrap Authentication & Pairwise Key Helpers:** `derive_drone_link_key()`, `compute_gs_key_proof()`, and `verify_gs_key_proof()` provide constant-time HMAC-SHA256 key-proof pinning and isolated per-drone link keys; physical UAVs store independent pre-flashed $K_{\text{link}, i}$ keys offline (while Docker `--scale` derives them from `SWARM_PROVISION_SECRET` only for identical-container testbed cloning) (`src/pqc_swarm/crypto/aead.py`).

---

## 3. Decentralized Coordination & MQTT Mesh Architecture

The framework replaces centralized aggregators with autonomous local verification inside each `DroneNode` over an asynchronous MQTT transport (`SwarmMQTTTransport` in `src/pqc_swarm/networking/mqtt_client.py`).

### 3.1 Channel Security Matrix

| Topic Channel | Encrypted? | Cryptographic Mechanism | Payload & Security Role |
| :--- | :---: | :--- | :--- |
| **`swarm/commands`** | **YES** | **ChaCha20-Poly1305** ($K_{\text{mission}}$) + **Falcon-512** ($m$-of-$n_{\text{gs}}$) | Encrypted mission waypoints, 96-bit nonce, signed AAD safety manifest, and Ground Station operator signatures. |
| **`swarm/shares`** | **YES** | **ChaCha20-Poly1305** ($K_{\text{mesh}}$) + **Falcon-512** + **SHA-256 Commitment** | AEAD-encrypted `(x, y)` coordinates bound to command/sender AAD; zero plaintext share leakage + Byzantine corruption verification. |
| **`swarm/approvals`** | **NO** | **Falcon-512** + **`AntiReplayFilter`** | Unforgeable public consensus ballots authorizing share release once $\ge k_a$ distinct peers agree; avoids $O(n^2)$ redundant vote encryption. |
| **`swarm/registry`** | **Mixed** | **HMAC-SHA256 Key/Join Proofs** + **ChaCha20-Poly1305** ($K_{\text{link}, i}$) + **Falcon-512** | Pinned GS/operator key announcements (`gs_key_proof`), authenticated peer joins (`join_proof`), Falcon-512 signed cluster bundles (`peer_registry`, `share_commitments`, strict AEAD `encrypted_shares`), heartbeats, and verified `RevocationNotice` + `rekey_envelopes`. |
| **`swarm/telemetry`** | **NO** | Structured JSON | Execution confirmations, monotonic latency breakdowns, `SECURITY_ALERT`, and `FAILSAFE_ALERT` auditing. |

### 3.2 Operational Consensus & Hardening Pipeline
1. **Authenticated Registry & Provisioning:** Ground Station signs `swarm/registry` broadcasts (`sign_registry_bundle()`) with Falcon-512 + timestamp/nonce so drones reject unauthenticated `UNTRUSTED_REGISTRY_UPDATE` injections before accepting `peer_registry`, `share_commitments`, or AEAD-only `encrypted_shares` (zero plaintext `assigned_shares` fallback). Peer joins require `join_proof`, and the Ground Station daemon verifies Falcon-512 signatures on `RevocationNotice` before updating swarm membership.
2. **Ingress Dispatch & Pre-Vote Safety:** Ground Station signs `CommandMessage` with single or $m$-of-$n_{\text{gs}}$ operator Falcon-512 keys and binds waypoints into AAD. Each drone verifies freshness (`AntiReplayFilter`, $W = \pm 5.0\text{s}$), GS signature threshold (`_verify_gs_authorization`), and autonomous geofence bounds before voting.
3. **Approval Quorum ($k_a$):** Each approving drone broadcasts a signed `ApprovalMessage` on `swarm/approvals`. Once $\ge k_a$ unrevoked, distinct peer approvals verify, redundant surplus verifications exit early and the drone broadcasts its AEAD-encrypted share.
4. **Share Verification, Reconstruction ($k_s$) & Post-Decrypt Policy:** Each peer verifies freshness, sender trust (dropping revoked peers pre-verification), Falcon-512 signature, `ChaCha20-Poly1305` tag, prime-field bounds ($1 \le x < p$), one-share-per-peer quota, and trusted-dealer `SHA-256` share commitment. Once $k_s$ valid shares arrive, `execute_command()` reconstructs $K_{\text{mission}}$ (with bounded `itertools.combinations` fallback capped at `64` combinations when unverified surplus shares conflict), re-checks geofence bounds on the decrypted payload, and emits telemetry.
5. **System Hardening:** Enforces `MAX_WIRE_PAYLOAD_BYTES = 128 * 1024`, callback exception isolation, reentrant `threading.RLock` guards, bounded replay cache (`max_entries = 4096`), and strict nonce-recording after signature verification (anti-DoS poisoning).

---

## 4. Multi-Container Hardware Simulation (Docker)

To test real socket serialization, namespace isolation, and kernel CPU/RAM throttling without physical flight risk, the swarm deploys in Docker across `1` Eclipse Mosquitto broker container, `1` `pqc_ground_station` container, and $N$ throttled `pqc-drone-N` containers over the isolated `swarm-net` bridge (`docker-compose.yml`).

### 4.1 Linux Cgroup Resource Throttling & Tier Mapping
Using Linux Completely Fair Scheduler (CFS) quotas (`cpu.cfs_period_us = 100000`) and hard memory ceilings (`--memory`), the testbed emulates three embedded UAV companion classes:
- **Ultra-Constrained Tier (`128 MB / 0.25 CPU`):** Raspberry Pi Zero / micro-UAV co-processors.
- **Standard Drone Tier (`256 MB / 0.50 CPU`):** Raspberry Pi 4 / tactical quadrotor companion boards.
- **High-Capacity Leader Tier (`512 MB / 1.00 CPU`):** NVIDIA Jetson Nano / swarm leader nodes.

Python runtime RSS measurements confirm bounded linear scaling $\text{RSS}_{\text{peak}}(n) = M_{\text{base}} + 0.28n\text{ MB}$ ($\approx 44.9\text{–}56.1\text{ MB}$ on the 128 MB tier up to $n = 50$, preserving $> 56\%$ memory headroom with zero OOM kills).

### 4.2 Orchestration CLI (`docker_commands.sh` & `plot_comparison.py`)
- `build` / `test`: Builds `pqc-drone-swarm:latest` and runs the **33-test** `tests/test_swarm.py` suite inside an isolated container.
- `simulate` / `cluster-sweep`: Runs the `100`-config multi-scale sweep ($n \in \{10, 20, 30, 40, 50\}$, 4 profiles, 5 loss rates $0\%\text{–}20\%$), hardware sensitivity matrix, and Red-Team battery, exporting `benchmark_results.{csv,json}` and `cluster_benchmark_results.{csv,json}`.
- `up [N] [MEM] [CPUS]` / `attack [MODE] [DUR] [TARGET]` / `down` / `logs`: Controls live clusters and executes live Red-Team evaluations (`demo`, `eavesdrop`, `wrong-key`, `tamper`, `replay`, `rogue-gs`, `geofence`, `multi-sig`, `revoke`, `churn`, `byzantine-share`).
- `plot_comparison.py`: Generates all **21** publication figures in `paper/result/` (`18` latency/loss/crypto/hardware/adversary charts + `rogue_gs_and_safety_defense.png` + `classical_vs_pqc_signatures.png` + `aead_and_swarm_bandwidth_comparison.png`).

---

## 5. Decoupled Dual-Threshold Consensus & Telemetry Formulation

### 5.1 Decoupled Authorizations vs. Reconstruction Quorums ($k_a, k_s$)
Classical single-threshold schemes force $k_a = k_s = k$, coupling vote quorum strictness to wireless share survival. Our design decouples them:
$$2 \le k_s \le k_a \le n$$
Drones release shares only after $\ge k_a$ verified peer approvals, while any drone reconstructs $K_{\text{mission}}$ upon receiving $k_s$ valid shares. Because all $k_a$ approving nodes broadcast shares, the $k_a - k_s$ margin absorbs RF drops (`p_loss` up to $15\%\text{–}20\%$):
1. **Legacy Baseline:** $k_a = 0.70n, k_s = 0.70n$ (collapses to $0\%$ under $15\%\text{–}20\%$ loss).
2. **Dual-Threshold Balanced (Default):** $k_a = 0.70n, k_s = 0.40n$ ($30\%$ loss margin).
3. **Dual-Threshold High-Availability:** $k_a = 0.60n, k_s = 0.30n$ ($30\%$ loss margin, contested EW).
4. **Dual-Threshold Strict:** $k_a = 0.80n, k_s = 0.50n$ ($80\%$ supermajority).

### 5.2 Consensus Timing Model & Wire Accounting
- **In-Memory Distributed Critical Path:** Models independent UAV companion processors computing in parallel rather than serial single-host loops, plus $3$-wave stochastic RF jitter $\mathcal{U}(5\text{ ms}, 35\text{ ms})$ (`src/pqc_swarm/sim/in_memory_sim.py`):
  $$\Delta T_{\text{drone}}^{(i)} = \Delta t_{\text{GS-prop}}^{(i)} + T_{\text{verify-GS}}^{(i)} + \max_{j \in Q_a^{(i)}} (\Delta t_{\text{app-prop}}^{(i, j)} + T_{\text{verify-app}}^{(i, j)}) + \max_{m \in Q_s^{(i)}} (\Delta t_{\text{share-prop}}^{(i, m)}) + T_{\text{reconstruct}}^{(i)} + T_{\text{decrypt}}^{(i)}$$
- **Container Clock Coherence:** Docker containers share the Linux kernel `CLOCK_REALTIME` subsystem, eliminating NTP skew during live cluster consensus timing $\Delta T_{\text{container}} = (t_{\text{executed}} - t_{\text{dispatched}}) \times 1000\text{ ms}$.
- **Instrumentation:** All crypto timers use monotonic `time.perf_counter()`, computing Mean ($\mu$), Std ($\pm \sigma$), $95\%$ CI, Median, and IQR across $N = 10\text{–}100$ trials alongside exact serialized wire byte counts.

---

## 6. Repository Architecture Mapping

| Component | Source Files | Responsibility |
| :--- | :--- | :--- |
| **Falcon-512 & Native Baselines** | `src/pqc_swarm/crypto/falcon.py`, `src/pqc_swarm/crypto/baselines.py`, `build_native_pqc.sh`, `falcon_py/` | Pure-Python reference `FalconSigner`, native C `liboqs` (`Falcon-512`, `ML-DSA-44`), and OpenSSL C (`Ed25519`, `ECDSA-P256`, `RSA-2048`) adapters. |
| **Shamir SSS & Commitments** | `src/pqc_swarm/crypto/sss.py` | $\mathbb{F}_{2^{521}-1}$ secret sharing, Horner evaluation, Lagrange interpolation, `SHA-256` share commitments, and zero-rekey replacement shares. |
| **AEAD & Key Provisioning** | `src/pqc_swarm/crypto/aead.py` | `ChaCha20-Poly1305` mission/share/envelope encryption, pairwise `derive_drone_link_key`, and HMAC-SHA256 GS key proofs. |
| **Anti-Replay & Trust State** | `src/pqc_swarm/crypto/anti_replay.py`, `src/pqc_swarm/models/registry.py`, `src/pqc_swarm/models/messages.py` | Sliding-window nonce filter, thread-safe `TrustRegistry` (keys, operators, revocations, share commitments), and canonical message models. |
| **Drone & GS Nodes** | `src/pqc_swarm/nodes/{drone,ground_station}.py`, `run_drone_node.py`, `run_ground_station.py` | Autonomous threshold verification, geofencing, multi-sig auth, rekeying, RTL fail-safes, and live MQTT daemons. |
| **Sim, Baselines & Transport** | `src/pqc_swarm/sim/in_memory_sim.py`, `src/pqc_swarm/networking/mqtt_client.py`, `run_simulation.py`, `benchmark_baselines.py` | In-memory parallel consensus simulator, 128 KB-bounded MQTT client, 100-config sweep, and C/Python comparative benchmarking. |
| **Security & Test Harnesses** | `simulate_adversary.py`, `tests/test_swarm.py`, `docker-compose.yml`, `docker_commands.sh` | 8-battery standalone demo, 10 live Docker attack modes, 34 unit/integration tests, and cluster automation. |

---

## 7. Empirical Results & Security Evaluation

### 7.1 Hardware Constraint Sensitivity (`table2_hardware_sensitivity`)
*(Artifact: `paper/result/hardware_sensitivity_analysis.png`)*

1. **Analytical CPU Scaling (`n = 10..50`):** Consensus latency scales inversely with CPU quota ($\propto 1 / \text{CPU}$). On Laptop (`n = 50`), projected consensus runs **158.53 ms** (`Jetson`, 1.00 CPU), **317.07 ms** (`Pi 4`, 0.50 CPU), and **634.13 ms** (`Pi Zero`, 0.25 CPU); on `Xeon 100`-run base timings, **168.31 ms**, **336.61 ms**, and **673.23 ms** respectively, with Lagrange reconstruction $\le 1.44\text{ ms}$ across all tiers and peak RSS bounded at **44.9–72.4 MB**.
2. **Live Enforced Docker Cgroups (`n = 50`, Xeon):** Under physical Linux cgroups (`10/10` rounds = `100%` survival, zero OOM kills):
   - **Pi Zero (`128 MB / 0.25 CPU`):** `2,843.86 ± 40.96 ms` (`95% CI: [2,818.47, 2,869.25] ms`)
   - **Pi 4 (`256 MB / 0.50 CPU`):** `1,779.64 ± 31.05 ms` (`95% CI: [1,760.40, 1,798.88] ms`, **-37.4%**)
   - **Jetson (`512 MB / 1.00 CPU`):** `1,593.18 ± 18.12 ms` (`95% CI: [1,581.95, 1,604.41] ms`, **-10.5%** further, where shared Mosquitto queuing overtakes CPU throttling).

### 7.2 Complete Red-Team & Churn Security Battery (`7/7` Table-3 Vectors & `8/8` Batteries = `100.0%` Containment)
*(Artifacts: `paper/result/adversarial_resilience_analysis.png`, `paper/result/rogue_gs_and_safety_defense.png`)*

All **7 threat vectors** in `table3_adversary_resilience` (`70/70` injection trials across Laptop 10, Xeon 10, and Xeon 100) and all **8/8 standalone security & churn batteries** (`simulate_adversary.py --mode demo`, `48s`) achieved **100.0% containment with zero breaches**:

| Battery / Vector | Attack Mechanism Tested | Cryptographic Defense Layer | Empirical Containment |
| :--- | :--- | :--- | :---: |
| **1. Passive Wire Sniffing** | Eavesdropping & Shannon entropy analysis | `ChaCha20-Poly1305` ($K_{\text{mesh}}$) + SSS | **100%** (`10/10`; $0$ coords leaked, $H \approx 6.9\text{–}7.99$) |
| **2. Rogue Node (Wrong Key)** | Unauthorized node injecting wrong-key shares | Poly1305 AEAD tag verification (`InvalidTag`) | **100%** (`10/10`; ingress & egress dropped) |
| **3. MitM Ciphertext Tampering** | Bit-flipping in-flight wire ciphertexts | Falcon-512 signature + Poly1305 MAC | **100%** (`10/10`; dual-layer drop) |
| **4. Temporal Replay Attack** | Re-injecting valid historical signed packets | `AntiReplayFilter` ($W = \pm 5.0\text{s}$ + nonce set) | **100%** (`10/10`; duplicate rejected) |
| **5. Forged Ground Station Key** | Malicious GS signing with unpinned keypair | Pinned GS key + `verify_gs_key_proof` | **100%** (`10/10`; `0` peer approvals) |
| **6. Rogue GS Geofence Breach** | Validly signed out-of-bounds / out-of-radius command | Signed AAD + post-decrypt spatial/radius checks | **100%** (`10/10`; aborted at ingress & execution) |
| **7. Multi-Operator `m`-of-`n` Auth** | Sub-quorum, duplicate key replay, hybrid forgery, bit-flipped sig | Distinct pinned operator Falcon-512 quorum | **100%** (`10/10`; all `4` attack permutations blocked) |
| **8. Dynamic Churn, Rekey & RTL** | Node capture RAM extraction + attrition collapse | Signed `RevocationNotice`, pairwise `mesh_key` rekey, `f(6)`, `FAILSAFE_RTL` | **PASSED** (`DRONE_3` locked out; `DRONE_6` at `x=6`; RTL zeroized) |

### 7.3 Explaining the ~10x Simulation vs. Live Docker Latency Delta
*(Artifact: `paper/result/consensus_latency_decomposition.png`)*

Live multi-container Docker consensus (`5,150 ms` on Laptop / `1,725 ms` on Xeon at $n = 50$, `Balanced`) measures higher than the in-memory model (`578 ms` Laptop / `367 ms` Xeon) because **52 Linux container namespaces share one host kernel and one Mosquitto broker**, whereas physical drones run on independent microprocessors:

| Latency Component | In-Memory Sim ($n=50$) | Live Docker ($n=50$, Laptop Baseline) | Root Cause of Delta |
| :--- | :---: | :---: | :--- |
| **GS Sign & Reconstruction** | ~18.8 ms | ~18.8 ms | Identical math (`Falcon-512` sign + $\mathbb{F}_{2^{521}-1}$ SSS + AEAD). |
| **Drone Signature Verify** | ~4.3–8.9 ms | ~74.86 ms (up to CFS contention) | 50 containers contending simultaneously trigger Linux CFS context-switch throttling. |
| **GS Convergence Verification** | Modeled parallel | ~2,620.0 ms ($35 \times 74.86\text{ ms}$) | Ground Station sequentially verifies $k_a = 35$ approvals under saturated host CPU. |
| **Network & Socket Queuing** | ~505 ms (RF jitter model) | ~2,436–3,500 ms | 100 concurrent TCP packets (`approvals` + `shares`) serialize in Mosquitto's single-threaded event loop & `veth*` bridges. |

```mermaid
flowchart LR
    Sim["Physical / In-Memory Model (~367–578 ms)\n50 Dedicated Drone CPUs + Parallel RF Airspace"] -->|"+ Single-Host CFS Thrashing (52 Containers)"| CFS["8x–9x Verify Slowdown\n+ Sequential GS Verification"]
    CFS -->|"+ Single-Threaded Mosquitto TCP Serialization"| Docker["Live Docker Cluster (~1,725 ms Xeon / ~5,150 ms Laptop)\nProves Socket Correctness & 100% Protocol Integrity"]
```

- **Takeaway:** In-memory simulation reflects real parallel UAV scaling, while Docker proves end-to-end wire/socket correctness under adversarial stress. Scaling from Laptop (`8c/16t`) to Xeon (`18c/36t`) immediately cut Docker `n = 50` consensus by **3.0x** (`5,150 -> 1,725 ms`).

### 7.4 Primitive Micro-Profiling & RF Packet-Loss Resilience
*(Artifacts: `crypto_timing_breakdown_comparison.png`, `packet_loss_all_scales_grid.png`, `latency_vs_scale_all_loss_grid.png`)*

- **Loss Resilience (`100` rounds/config on Xeon):** Under `20%` packet loss across `n = 10..50`, **High-Availability** sustains **87.2%** (sim) / **90.6%** (live Docker) success, compared to **Legacy Baseline (`k_a = k_s`)** collapsing to **3.6%** (sim) / **3.4%** (Docker), validating the $k_a - k_s$ redundancy gap.
- **Native C vs Prototype Context:** On pure-Python `falcon_py`, single verify takes `5.59 ms` unthrottled on Xeon (`~23.9–34.9 ms` in throttled Docker); Section 7.7 proves native C (`liboqs`) cuts verification to `0.038–0.050 ms`.

### 7.5 Rogue Ground Station & Autonomous Swarm Safety Policy Defense
*(Artifact: `paper/result/rogue_gs_and_safety_defense.png`)*

1. **Autonomous Geofence & Radial Boundary:** Drones pin `[lat_min, lat_max]`, `[lon_min, lon_max]`, `alt_max_m`, and optional Haversine `max_radius_meters` around `(home_lat, home_lon)`. Both signed AAD inspection (pre-vote) and post-decrypt verification inside `execute_command()` block boundary/radius violations (`GEOFENCE_VIOLATION`).
2. **Multi-Operator $m$-of-$n_{\text{gs}}$ Combinations Evaluated:** `2-of-2` strict (`Commander + Safety`) and flexible `2-of-3` (`Commander + Tactical` when Safety is offline) authorize cleanly, while `1-of-3` sub-quorum, `[Commander, Commander]` duplicate key replay, `Commander + Rogue` hybrid forgery, and corrupted in-transit signatures are all **100% rejected**.
3. **Autopilot Frame Budget:** Under native C (`liboqs`), dual-operator Falcon-512 verification takes `< 0.10 ms` on x86 and projects to `0.156 ms` on Raspberry Pi CM4 (`< 1.6%` of a `10 ms` / `100 Hz` flight frame), leaving `> 98.4%` CPU headroom.

### 7.6 Dynamic Swarm Membership, Byzantine Defense & Live Churn Verification (Implemented & Live-Verified)

Implemented across the core package and container daemons:
1. **Multi-Operator Revocation & Post-Revocation Mesh Rekeying:** Using shared `_verify_gs_authorization()`, `RevocationNotice` enforces identical $m$-of-$n_{\text{gs}}$ operator quorums whenever `min_gs_signatures > 1`. Upon ejecting a captured node (`NODE_REVOKED`, `TrustRegistry.revoke_drone()`), `RevocationNotice.rekey_envelopes` distributes a fresh 256-bit $K'_{\text{mesh}}$ individually encrypted with `ChaCha20-Poly1305` under each surviving drone's unique pairwise link key ($K_{\text{link}, i}$), locking out extracted pre-capture $K_{\text{mesh}}$ / $K_{\text{link, revoked}}$ while dropping all revoked node packets pre-verification (`REVOKED_PEER_REJECTED`).
2. **Encrypted Boot Provisioning, Signed Registry, Byzantine Defense & Zero-Rekey Onboarding:** Registry bundles (`peer_registry`, `share_commitments`, strict AEAD-only `encrypted_shares`) are Falcon-512 signed (`sign_registry_bundle`), peer joins require `join_proof`, and `gs_key_proof` guards GS/operator key updates (`UNTRUSTED_REGISTRY_UPDATE` / `ROGUE_GS_KEY_OVERWRITE`). Trusted-dealer `SHA-256` share commitments (`compute_share_commitments`) block corrupted $y'$ at ingress (`BYZANTINE_SHARE_REJECTED`), backed by `64`-combination subset retry in `execute_command()`, while replacement drones onboard at fresh $x = n_{\text{new}}$ over $\mathbb{F}_{2^{521}-1}$ without resetting honest shares.
3. **Autonomous Quorum-Collapse RTL:** Heartbeat tracking (`HeartbeatMessage`, `active_peer_count()`) triggers `trigger_failsafe_rtl()`, zeroizing shares/keys and emitting `FAILSAFE_ALERT: QUORUM_COLLAPSE` when active nodes drop below $k_a$ or $k_s$.

#### Live 5-Container Docker Verification (`pqc-drone-1..5`, `ka = 3, ks = 3`) & Unit Suite (`34/34` Passed)

| Live Command | Onboarding & Crypto Setup | Revocation / Rekey (`NODE_REVOKED` / `MESH_KEY_ROTATED`) | Ingress Drops (`REVOKED_PEER` / `BYZANTINE_SHARE`) | RTL (`QUORUM_COLLAPSE`) |
| :--- | :---: | :---: | :---: | :---: |
| **`attack byzantine-share 15`** | **YES** (`DRONE_INSIDER_46ad`, `x=6` + `SHA-256` `53916a68...`) | — | **5 / 5** (`BYZANTINE_SHARE_REJECTED`) | — |
| **`attack revoke 15 DRONE_2`** | **YES** (`DRONE_REP_b502`, AEAD share, zero reset) | **5 / 5** revoked \| **4 / 4** rotated | **4 / 4 peers** (`REVOKED_PEER`) | **1** (`SELF_REVOKED`) |
| **`attack churn 15`** | **YES** (`DRONE_REP_7c6e`, AEAD share, zero reset) | **30** revoked \| **3** rotated | **4 / 4 peers** (`REVOKED_PEER`) | **21** (`active=2 < 3` on `cd6213cf`, `f14bd9b6`) |

### 7.7 Classical & Alternative PQC Baseline Comparison (Laptop vs. Xeon)
*(Sources: `baseline_comparison.{json,csv}` & `workstation_test/baseline_comparison_xeon.{json,csv}` via `benchmark_baselines.py`)*

Measured on identical hosts (`AMD Ryzen 7 7730U` with `10` swarm runs vs `Intel Xeon W-2295` with `100` swarm runs) using `liboqs` AVX2 C (`Falcon-512`, `ML-DSA-44`), OpenSSL C (`Ed25519`, `ECDSA-P256`, `RSA-2048`, `ChaCha20-Poly1305`, `AES-256-GCM`), and `falcon_py`:

| Signature Scheme | Keygen (ms, L / X) | Sign (ms, L / X) | Verify (ms, L / X) | PK + Sig (B) | `n=50` Crypto (ms, L / X) | `n=50` Consensus (ms, L / X) | `n=50` Wire (KiB, L / X) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Ed25519 (C)`** | 0.032 / 0.034 | 0.054 / 0.060 | 0.090 / 0.097 | 96.0 | 6.68 / 7.52 | 75.28 / 65.34 | 2,235.4 / 2,241.0 |
| **`ECDSA-P256 (C)`** | 0.025 / 0.029 | 0.051 / 0.044 | 0.071 / 0.071 | 136.0 | 5.78 / 6.35 | 60.21 / 62.82 | 2,307.4 / 2,306.8 |
| **`RSA-2048 (C)`** | 39.855 / 34.716 | 30.602 / 30.101 | 0.045 / 0.041 | 550.0 | 65.31 / 62.99 | 98.66 / 92.53 | 4,057.1 / 4,052.2 |
| **`Falcon-512 (Native C)`** | **5.008 / 6.329** | **0.178 / 0.246** | **0.038 / 0.050** | **1,552.3** | **3.79 / 4.62** | **71.87 / 64.70** | **7,814.7 / 7,797.1** |
| **`ML-DSA-44 (Native C)`** | 0.028 / 0.024 | 0.070 / 0.075 | 0.026 / 0.023 | 3,732.0 | 3.13 / 3.42 | 59.39 / 62.10 | 24,501.2 / 24,504.3 |
| **`Falcon-512 (falcon_py)`** | 2,548.57 / 2,830.65 | 17.844 / 20.300 | 3.527 / 4.860 | 1,562.0 | 243.98 / 288.10 | 283.08 / 323.80 | 7,972.7 / 7,926.9 |

- **Native C Verify Dominance:** Performing $\approx 56$ verifications vs. 1 signature per `n = 50` round gives `Falcon-512 (Native C)` lower per-round crypto compute (**`3.79 ms` Laptop / `4.62 ms` Xeon**) than all classical C baselines (`ECDSA-P256`, `Ed25519`, `RSA-2048`), cutting `falcon_py` crypto overhead by **`62.4x–64.4x`** so $> 92\%$ of consensus latency stays in RF jitter.
- **Mesh Bandwidth vs. `ML-DSA-44`:** `Falcon-512` saves **`68.1%–68.2%` aggregate mesh wire traffic** (`7,797.1` vs `24,504.3 KiB` on Xeon) and keeps peer approvals (`1,421 B`) within a single `1,500 B` Wi-Fi MTU (whereas `ML-DSA-44` approvals hit `4,951 B`).
- **AEAD Streaming (`64 B`–`4 KB`):** On `64–256 B` UAV payloads, `ChaCha20-Poly1305` (`2.48–2.55 us` Laptop; `1.07–2.78 us` Xeon) closely tracks hardware-accelerated `AES-256-GCM` (`2.33–2.38 us` Laptop; `1.11–1.90 us` Xeon) while eliminating AES-NI hardware requirements on constrained ARM companion computers.
