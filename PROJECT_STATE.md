# PQC Drone Swarm - Project State & Roadmap Tracker

Last Updated: 2026-10-17
Repository: `https://github.com/Aj-Shaer07/pqc.git`

---

## 📌 Canonical Notation & Parameter Standardization Reference

To ensure strict mathematical and architectural uniformity across all documentation, source code, and benchmarking modules, the following standard notation is enforced throughout this repository:

| Symbol / Parameter | Canonical Definition | Standard Values / Ranges | Documented Equivalents (Unified) |
| :--- | :--- | :--- | :--- |
| **$n$** | Active swarm fleet size (number of drone nodes) | <span style="white-space:nowrap">$n = \vert \text{Registered Drones} \vert \in [3, 50]$</span> | Lowercase $n$ strictly (never capital $N$) |
| **$k_a$** | Command authorization threshold (peer approvals) | <span style="white-space:nowrap">$k_s \le k_a \le n$</span> (e.g., $k_a \in \{3, 5, 7\}$) | Replaces generic $k$ for peer approval quorum |
| **$k_s$** | Secret reconstruction threshold (Shamir polynomial shares) | <span style="white-space:nowrap">$2 \le k_s \le k_a \le n$</span> (e.g., $k_s \in \{3, 5\}$) | Replaces generic $k$ for polynomial degree $(k_s - 1)$ |
| **$N$** | Statistical benchmark sample size (iterations/runs) | <span style="white-space:nowrap">$N \ge 100$ runs</span> ($N=10$ pilot) | Capital $N$ strictly reserved for sample size |
| **$K_{\text{mesh}}$** | Swarm Mesh Session Key (AEAD broadcast encryption) | 256-bit symmetric key (`secrets.token_bytes(32)`) | Mesh broadcast cipher key |
| **$K_{\text{mission}}$ ($S$)** | Master Mission Key ($S = f(0) \pmod p$) | 256-bit key embedded in $\mathbb{F}_p$ ($p = 2^{521} - 1$) | Mission payload cipher key |
| **$W$** | Temporal anti-replay sliding window | <span style="white-space:nowrap">$W = \pm 5.0\text{ s}$</span> ($2W = 10.0\text{ s}$ TTL cache) | Freshness window |
| **$p_{\text{loss}}$** | Simulated RF mesh packet loss probability | <span style="white-space:nowrap">$p_{\text{loss}} \in \{0.0, 0.05, 0.10, 0.15, 0.20\}$</span> (0%, 5%, 10%, 15%, 20%) | Loss probability |
| **$m$** (GS) | Multi-operator Ground Station signature threshold | $m \le n_{\text{gs}}$ (e.g., 2-of-3 GS operators) | Replaces legacy M-of-N notation |
| **RAM Quotas** | Container memory cgroup limit | `256m` (256 MB default); `128m`, `512m` evaluated | Standardized MB / cgroup syntax |
| **CPU Quotas** | Container CPU core throttling quota | `0.5` cores (default); `0.25`, `1.0` evaluated | Standardized core allocation |
| **Payload Ceiling** | MQTT wire frame byte ceiling (`MAX_WIRE_PAYLOAD_BYTES`) | $128\text{ KB}$ ($131{,}072\text{ bytes}$) | Wire ingress/publish DoS barrier |

---

## 📌 Phase 0: Code Modernization & Packaging (COMPLETED ✅)
- [x] Decompose monolithic script (`implementation.py`) into modular package `pqc_swarm`.
- [x] Cryptographic hardening:
  - [x] Migrate SSS to CSPRNG (`secrets.randbelow`) and Horner's polynomial rule over Mersenne prime field $\mathbb{F}_p$ ($p = 2^{521} - 1$).
  - [x] Implement ChaCha20-Poly1305 AEAD authenticated encryption wrapper for mission command payloads.
  - [x] Implement Falcon-512 post-quantum digital signature abstraction.
- [x] Make `tprest/falcon.py` an installable Python package via `pyproject.toml`.
- [x] Full top-level exports in `src/pqc_swarm/__init__.py`.
- [x] Automated unit test suite (`tests/test_swarm.py`) passing 100%.
- [x] CLI simulation benchmark runner (`run_simulation.py`) supporting $(k, n) \in \{(3,5), (5,10), (10,20), (25,50)\}$.
- [x] Root `README.md` with complete attribution and usage instructions.
- [x] Git repository initialization and commit history established on `main`.

---

## 🚀 Phase 1: Decentralized Coordination & Networking Layer (COMPLETED ✅)
- [x] **Elimination of Centralized Threshold Engine**:
  - [x] Threshold verification logic embedded independently inside every `DroneNode`.
  - [x] Drones maintain local peer approval tables and share caches without any central coordinator.
- [x] **P2P Gossip & MQTT Communication Layer**:
  - [x] `SwarmMQTTTransport` wrapper over `paho-mqtt` (`src/pqc_swarm/networking/mqtt_client.py`).
  - [x] Swarm topic routing:
    - `swarm/commands` (Ground Station broadcast)
    - `swarm/approvals` (Drone-to-drone peer gossip)
    - `swarm/shares` (Threshold key reconstruction)
    - `swarm/registry` (Dynamic trust & public key announcements)
    - `swarm/telemetry` (Execution acknowledgment & latency metrics)
  - [x] Autonomous Drone container daemon (`run_drone_node.py`).
  - [x] Ground Station command dispatcher daemon (`run_ground_station.py`).

---

## 🐳 Phase 2: Multi-Container Hardware Simulation via Docker (COMPLETED ✅)
- [x] **Base Docker Image (`Dockerfile`)**:
  - [x] Lightweight Debian Slim base (`python:3.14-slim` matching host architecture and `falcon_py`).
  - [x] Pre-compiled cryptographic dependencies (`pycryptodome`, `cryptography`, `numpy`, `paho-mqtt`).
  - [x] Multi-package editable installs (`falcon_py` + `pqc-drone-swarm`).
- [x] **Docker Compose Topology (`docker-compose.yml`)**:
  - [x] $1\times$ Eclipse Mosquitto MQTT broker (`pqc_mqtt_broker`).
  - [x] $1\times$ Ground Station container (`pqc_ground_station`, 512 MB RAM, 1.0 CPU).
  - [x] $n\times$ Autonomous Drone containers (`--scale drone=n`, 256 MB RAM, 0.5 CPU default).
  - [x] Isolated virtual bridge mesh network (`swarm-net`).
  - [x] Live code volume mounting (`./pqc-drone-swarm:/app/pqc-drone-swarm`) for rapid zero-downtime testing.
- [x] **Hardware Resource Constraints**:
  - [x] Dynamic RAM limits per container (`256m` [256 MB] default; `128m` [128 MB], `512m` [512 MB] evaluated).
  - [x] Dynamic CPU core throttling (`0.5` cores default; `0.25`, `1.0` cores evaluated).
- [x] **Interactive CLI Controller (`docker_commands.sh`)**:
  - [x] Standard operational commands: `build`, `test`, `sim-single`, `sim-all`, `up [n] [MEM] [CPUS]`, `down`, `logs`.
  - [x] Automatic container alias resolution for targeted attacks (`DRONE_2`, `drone-7`, `2`, `10` $\to$ Docker container hex IDs) with collision-proof regex matching.

---

## 🛡️ Phase 3: Protocol Hardening, Swarm Resilience & Empirical Profiling (IN PROGRESS 🟡)

### 3.1 Implemented & Hardened Protocol Subsystems (COMPLETED ✅)
- [x] **Exact Dynamic $(k, n)$ SSS Generation**:
  - [x] Eliminated static `shares_pool = 100` pre-generation limitation.
  - [x] Ground Station dynamically discovers active fleet size ($n = |\text{Registered Drones}|$) and computes exact $(k, n)$ polynomial evaluation points.
  - [x] Cluster-wide `peer_registry` broadcast eliminates untrusted peer rejections upon dynamic scaling.
- [x] **Intrusion Detection System (IDS) Decoupling**:
  - [x] Continuous cryptographic share validation: Removed premature early return on executed commands in `run_drone_node.py`. Every peer share (early, on-time, or late) undergoes Anti-Replay, Falcon-512 signature, and Poly1305 MAC tag verification.
  - [x] Single-execution enforcement: Local payload execution triggers strictly once upon satisfying threshold quorum, while subsequent malicious or tampered packets are flagged via `SECURITY_ALERT` telemetry.
- [x] **Replay Attack Defense**:
  - [x] Enforce timestamp freshness validity windows ($W = \pm 5.0\text{ s}$).
  - [x] Local nonce caching table to reject replayed commands and approvals with automatic TTL pruning ($2W = 10.0\text{ s}$).
- [x] **Broadcast Encryption**:
  - [x] Encrypt MQTT broadcast traffic (`swarm/shares`) via ChaCha20-Poly1305 AEAD under Swarm Mesh Session Key ($K_{\text{mesh}}$) to protect Shamir coordinates $(x, y)$ from passive eavesdropping.
  - [x] Zero-leakage wire serialization: Plaintext coordinates $(x, y)$ are omitted from network dictionaries when encrypted.
  - [x] AEAD authentication and anti-replay validation on received shares; rejection of tampered shares and unauthorized eavesdroppers without $K_{\text{mesh}}$.
- [x] **Distributed Security Alert Telemetry**:
  - [x] Real-time `SECURITY_ALERT` emission over `swarm/telemetry` for invalid signatures, AEAD MAC tag failures, replay duplicates, and untrusted peers.
  - [x] Ground Station telemetry harvester captures and logs live security alerts across the cluster.
- [x] **Anti-DoS Nonce Exhaustion Protection**:
  - [x] Strict decoupling of freshness checking (`check_freshness()`) from state commitment (`record_seen()`), ensuring unauthenticated packets cannot burn legitimate nonces.
- [x] **Comprehensive Cryptographic, Network & System Hardening**:
  - [x] **Cryptographic Hardening**:
    - [x] Enforced SSS coordinate bounds: $1 \le x < p$ and $0 \le y < p$.
    - [x] Strict $x=0$ rejection preventing trivial secret leakage ($f(0) = S = K_{\text{mission}}$).
    - [x] Duplicate $x$-coordinate detection during Lagrange interpolation to prevent division-by-zero modular inversion crashes.
    - [x] Enforced single-drone share quota (`share_contributors`) to prevent a single compromised peer from inflating shares to reach reconstruction threshold $k_s$.
    - [x] Strict AEAD parameter enforcement: 32-byte key, 12-byte nonce, and $\ge 16$-byte Poly1305 MAC tag validation.
  - [x] **Network Hardening**:
    - [x] Enforced 128 KB wire payload ceiling (`MAX_WIRE_PAYLOAD_BYTES = 131072`) on both publish and ingress handlers to protect throttled 256 MB RAM companion containers from memory exhaustion DoS.
    - [x] Exception isolation in MQTT message callback handlers, ensuring malformed packet injections cannot crash the client background network thread.
    - [x] Cryptographic client ID randomization (`secrets.token_hex(4)`) preventing broker connection collisions and involuntary client dropouts.
  - [x] **System Hardening**:
    - [x] Full thread safety via reentrant locks (`threading.RLock`) across `DroneNode`, `TrustRegistry`, and `AntiReplayFilter`.
    - [x] Bounded memory pruning (`max_entries = 4096`) under sliding window packet flood attacks.
    - [x] Clean SIGINT/SIGTERM process teardown and socket disposal.
  - [x] **Automated Hardening Verification**: Expanded automated test suite to 17/17 tests passing (100%) inside isolated Docker containers and local environments.
- [x] **Empirical Red-Team Adversarial Test Battery (`simulate_adversary.py`)**:
  - [x] **Wire Sniffing & Shannon Entropy Analysis**: Proves zero plaintext coordinate leakage and $H(X) \approx 6.88\text{--}7.99\text{ bits/byte}$ indistinguishability from random noise.
  - [x] **Rogue Node Isolation (Ingress & Egress)**: Evaluates both ingress decryption failure (`InvalidTag`) and egress live-swarm rejection of rogue share injections.
  - [x] **MitM Ciphertext Tampering**: Proves dual-layer rejection (Falcon-512 signature failure & Poly1305 MAC tag failure) with targeted node resolution (e.g. `DRONE_2` $\to$ 9/9 rejections across the swarm).
  - [x] **Temporal Replay Attack**: Demonstrates `AntiReplayFilter` state rejection of replayed authentic packets with valid signatures.
  - [x] **Unauthorized Ground Station Forgery**: Validates swarm-wide rejection (10/10 nodes) of commands signed by unpinned Falcon-512 keys.
  - [x] **Standalone Multi-Vector Battery**: In-memory test harness (`./docker_commands.sh attack demo`) passing 100%.

### 3.2 Journal Refinements & Extended Empirical Profiling (IN PROGRESS 🟡)
- [x] **Decoupled Dual-Threshold Architecture ($k_a, k_s$)**:
  - [x] Parameterize independent command authorization threshold ($k_a$ peer approvals) and key reconstruction threshold ($k_s$ Shamir shares), where $k_s \le k_a \le n$.
  - [x] Evaluate security and availability trade-offs between authorization rigor ($k_a$) and mission availability ($k_s$) under node dropouts and packet loss across 4 operational profiles (Baseline, Balanced, High-Availability, Strict).
- [x] **Statistical Rigor & Sample Size Scaling ($N \ge 100$)**:
  - [x] Scale automated benchmark harness from $N=10$ pilot runs to $N \ge 100$ runs across baseline configurations $(k, n) \in \{(3,5), (5,10), (10,20), (25,50)\}$ and decoupled dual-threshold $(k_a, k_s, n)$ configurations across $n \in \{10, 20, 30, 40, 50\}$.
  - [x] Compute and report full statistical distributions: Mean ($\mu$), Standard Deviation ($\pm \sigma$), 95% Confidence Intervals, and Median/IQR.
- [x] **Comprehensive Performance Measurement & Telemetry Metrics**:
  - [x] **Cryptographic & Protocol Latency**: Quantify Falcon-512 signing/verification, SSS Lagrange reconstruction, and AEAD encryption/decryption durations per node.
  - [x] **End-to-End Consensus Time**: Measure latency from Ground Station command dispatch $\to$ peer approvals $\to$ share exchange $\to$ decentralized execution across $n$ nodes.
  - [x] **Automated Metrics Telemetry**: Collect distributed metrics via `swarm/telemetry` and report timing breakdowns on Ground Station.
  - [x] **Network & Bandwidth Wire Overhead Profiling**: Profile exact wire payload sizes: Commands ($\approx 1{,}214\text{ B}$), Approvals ($\approx 778\text{ B}$), Encrypted Shares ($\approx 846\text{ B}$), and Telemetry ($\approx 350\text{ B}$). Quantify aggregate bandwidth (KB) over MQTT topics as swarm scales from $n=10$ to $n=50$.
  - [x] **Hardware Resource Profiling (Cgroups / Flight Computer Simulation)**: Instrument per-container memory RSS (MB) tracking and CPU quota evaluation across Ultra-Constrained (128 MB, 0.25 core), Standard (256 MB, 0.50 core), and High-Cap (512 MB, 1.00 core) tiers across $n \in \{10, 20, 30, 40, 50\}$.
- [x] **Varying Network Conditions Simulation (Packet Loss & Jitter)**:
  - [x] Implement simulated RF mesh loss rates ($p_{\text{loss}} \in \{0.0, 0.05, 0.10, 0.15, 0.20\}$, i.e., 0%, 5%, 10%, 15%, 20%) and radio propagation jitter ($5\text{--}35\text{ ms}$).
  - [x] Quantify threshold consensus success rates, accepted counts, and loss dropouts when $n > k_a \ge k_s$.
- [x] **Parallel Multi-Core Simulation & Distributed Latency Modeling**:
  - [x] Harness `concurrent.futures.ProcessPoolExecutor` across host CPU cores (auto up to 8 parallel workers) with module-level task execution and worker-level swarm caching.
  - [x] Model true distributed parallel execution where each companion computer processes its local queue independently up to quorum $k_a$ and threshold $k_s$ with early quorum exit.
- [x] **Live Multi-Container Swarm Benchmark Sweep & Automatic Metric Harvester**:
  - [x] Automated multi-scale container orchestration directly in `./docker_commands.sh cluster-sweep` (loops through $n \in \{10, 20, 30, 40, 50\}$, starts real Docker containers, measures real MQTT bridge consensus latency, and executes clean teardown per scale).
  - [x] Ground Station automated benchmark daemon collecting live container metrics (consensus latency, Falcon-512 verify time, Shamir reconstruction time, AEAD decrypt time, success rate) and exporting directly to `cluster_benchmark_results.csv` (100 rows, 27 columns) and `cluster_benchmark_results.json`.
- [x] **Publication Visualization Suite & Comparative Analysis (`plot_comparison.py`)**:
  - [x] Evaluates all 5 packet loss rates ($p_{\text{loss}} \in \{0.0, 0.05, 0.10, 0.15, 0.20\}$, 0%–20%) across all 5 scales ($n \in \{10, 20, 30, 40, 50\}$).
  - [x] Cryptographic primitive micro-benchmarking (Falcon-512 signing, verification, Shamir reconstruction, wire decryption).
  - [x] Latency decomposition isolating computation from host CFS throttling and MQTT IPC queueing (explaining the ~10x container overhead).
  - [x] Hardware constraint scaling across microprocessor profiles (Raspberry Pi Zero, Pi 4, Jetson Nano).
  - [x] Red-Team adversarial attack resilience battery scorecard (50/50 attacks neutralized, 100% containment).
  - [x] All 18 high-resolution figures stored in `paper/result/`.
- [x] **Rogue Ground Station Defense & Autonomous Safety Policies (Completed)**:
  - [x] Autonomous safety policies & geofence checks (drones inspect signed AAD manifests before voting, dropping out-of-boundary commands).
  - [x] Multi-operator signature verification (enforces $m$-of-$n_{\text{gs}}$ signatures; evaluated against 1-of-3 sub-quorum, duplicate replay double-signing, hybrid forgery, and corrupted in-transit signatures).
  - [x] Empirical verification via unit tests (`test_swarm.py`), live Docker commands (`./docker_commands.sh attack geofence` and `attack multi-sig`), and 70-trial Red-Team battery.
  - [x] Publication figure generated: `paper/result/rogue_gs_and_safety_defense.png` (Airspace Map, CM4/Jetson/PC verification benchmarks, Threat Containment Scorecard).
- [x] **Dynamic Swarm Membership, Churn & Fail-Safe Handling (Completed)**:
  - [x] Local trust registry revocation infrastructure (`TrustRegistry.revoke_drone()`).
  - [x] Live network revocation: signed `RevocationNotice` broadcast over `swarm/registry` ejecting captured/rogue nodes and dropping post-revocation packets prior to verification.
  - [x] Dynamic onboarding of replacement drones: evaluating existing secret polynomial $f(x)$ over $\mathbb{F}_{2^{521}-1}$ at fresh index $x = n_{\text{new}}$ (`generate_replacement_share`) without altering master key ($K_{\text{mission}}$).
  - [x] Swarm fault tolerance & heartbeat monitoring: active drones $\ge k_a \ge k_s \implies$ mission proceeds (`HeartbeatMessage`, `active_peer_count()`).
  - [x] Autonomous Return-to-Launch (RTL) fail-safe trigger (`check_quorum_collapse()` / `trigger_failsafe_rtl()`) when active drones $< k_a$ or $< k_s$, zeroizing ephemeral shares and emitting `FAILSAFE_ALERT: QUORUM_COLLAPSE`.
  - [x] Pairwise `ChaCha20-Poly1305` encrypted registry share provisioning (`derive_drone_link_key`, `encrypt_share_for_drone` / `receive_encrypted_share`), HMAC-SHA256 GS/operator key-proof pinning (`verify_gs_key_proof`), Falcon-512 signed post-revocation `mesh_key` rotation (`RevocationNotice.rekey_envelopes`), $m$-of-$n_{\text{gs}}$ multi-operator `RevocationNotice` enforcement, Haversine `max_radius_meters` geofence bound, and Byzantine share `SHA-256` commitment + subset retry fallback, verified across `33/33` unit tests (`test_swarm.py`) and `8/8` adversary batteries (`simulate_adversary.py --mode demo`).

---

## 🔬 Phase 4: Formal Security Verification, Robustness & Comparative Analysis (IN PROGRESS 🔄)
- [x] **Comparative Baseline Analysis**:
  - [x] Falcon-512 (Native C + `falcon_py`) vs. Classical Baselines (`ECDSA-P256`, `Ed25519`, `RSA-2048`) & `ML-DSA-44` in keygen/sign/verify latency, key/signature size, swarm wire bandwidth (`n=10..50`), and quantum bit-security (`pqc-drone-swarm/benchmark_baselines.py` -> `baseline_comparison.json` / `.csv`).
  - [x] ChaCha20-Poly1305 vs. AES-256-GCM under streaming UAV payloads (`64 B`–`4,096 B`).
  - [x] Proposed PQC threshold architecture vs. recent drone swarm command authorization schemes (centralized PKI, classical multi-sig, PBFT) exported to `baseline_comparison.json`.
- [x] **Formal Asymptotic Complexity Analysis**:
  - [x] Formulated analytical Big-$O$ complexity table (Computational & Communication) and concrete `n=50` wire/compute verification in `THEORETICAL_ANALYSIS.md` §2.
- [x] **Analytical Dual-Threshold Survival Probability Model**:
  - [x] Derived closed-form 3-wave coupled binomial/mean-field survival equation validated against all 100 Xeon 100-run configs (`MAE = 2.76 pp`) in `THEORETICAL_ANALYSIS.md` §3 and `pqc-drone-swarm/formal/verify_theory.py`.
- [x] **Mathematical Verification (BAN Logic)**:
  - [x] Formalized idealizations, assumptions, and step-by-step derivations for command origin, peer approval quorum, share integrity, and pairwise revocation/rekeying in `THEORETICAL_ANALYSIS.md` §4.
- [x] **Automated Symbolic Verification (ProVerif 2.05)**:
  - [x] Authored two modular Applied $\pi$-Calculus ProVerif 2.05 specifications (`pqc-drone-swarm/formal/pqc_swarm.pv` and `pqc-drone-swarm/formal/pqc_swarm_bootstrap_quorum.pv`) covering HMAC-SHA256 bootstrap key/join proofs, Falcon-512 signed registry bundles, 2-of-3 multi-operator GS quorum (with `op3` compromised), digest-bound approvals, Dolev-Yao + offline `c<k_s` secrecy, revocation/rekeying, and full Epoch-2 execution (`THEORETICAL_ANALYSIS.md` §5).
  - [x] Verified **20/20 security queries `true`** + **7/7 reachability checks reachable (`false`)** in `~8 s` total (`~/.local/bin/proverif`). Both negative sensitivity tests passed: active-insider `K_mesh` leak flips `Q1` to **`false`** (keeping `Q2`–`Q5` **`true`**), and `op2 + op3` leak flips both 2-of-3 quorum queries `B5a/B5b` to **`false`**.
- [x] **Post-Quantum Cryptographic & Hardness Analysis**:
  - [x] Reproduced Falcon-512 & Falcon-1024 BKZ-2.0 Core-SVP classical/quantum bit-security (including `[Duc18]` optimization) via `falcon_py/scripts/parameters.py`, plus Grover/BHT impact on ChaCha20-Poly1305, SHA-256, and HMAC-SHA256 (`THEORETICAL_ANALYSIS.md` §6).
- [x] **Collusion & Byzantine Fault Tolerance Analysis**:
  - [x] Formal information-theoretic collusion resilience proof for $c < k_s$ offline shares over $\mathbb{F}_{2^{521}-1}$ (`THEORETICAL_ANALYSIS.md` §7.1).
  - [x] **Byzantine Share Corruption**: Implemented quantum-safe `SHA-256` share commitments (`compute_share_commitment` / `verify_share_commitment`) verified at `receive_share()` ingress plus bounded `ks`-subset retry fallback inside `execute_command()` (`test_byzantine_share_corruption_commitment_and_subset_retry`), plus exact $\binom{|S|-1}{k_s-1}$ retry combinatorics analysis (`THEORETICAL_ANALYSIS.md` §7.2).
  - [x] **Swarm Drop-out & Split-Brain**: Proved split-brain mutual exclusion for $k_a > n/2$, drop-out quorum collapse bounds ($n - k_a + 1$, $n - k_s + 1$), and RTL zeroization (`THEORETICAL_ANALYSIS.md` §7.3), verified empirically in live 5-container `churn` tests.
