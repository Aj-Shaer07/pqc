# Benchmark & Security Comparison: Laptop (`Ryzen 7 7730U`) vs. Workstation (`Xeon W-2295`)

## 1. Environment & Dataset Overview

| Property | Laptop (`10` runs) | Xeon (`10` runs) | Xeon (`100` runs) |
|---|---|---|---|
| **Host CPU** | AMD Ryzen 7 7730U (8c / 16t) | Intel Xeon W-2295 @ 3.00 GHz (18c / 36t) | Intel Xeon W-2295 @ 3.00 GHz (18c / 36t) |
| **Sim / Swarm Rounds** | 10 / config (`1,000` rounds) | 10 / config (`1,000` rounds) | **100 / config** (`10,000` rounds) |
| **Swarm Matrix** | `n in {10..50}`, 4 profiles, 5 loss rates (`0%–20%`) | `n in {10..50}`, 4 profiles, 5 loss rates (`0%–20%`) | `n in {10..50}`, 4 profiles, 5 loss rates (`0%–20%`) |
| **Container Limits** | Sim: `2g` / Drone: `256m, 0.50 CPU` | Sim: `2g` / Drone: `256m, 0.50 CPU` | Sim: `4g` / Drone: `256m, 0.50 CPU` |
| **Security & Baselines** | 7 Table-3 vectors, 8-battery (`48s`), `200`/`10` baselines | 7 Table-3 vectors | 7 Table-3 vectors, Live Docker Churn/Byzantine (`n=5`), `200`/`100` baselines |

---

## 2. Executive Summary

- **In-Memory Simulation:** Moving from Laptop to Xeon cut non-zero mean consensus latency by **30.9%–31.2%** (`384.72 ms` -> `264.76 ms` on Xeon 10 / `265.69 ms` on Xeon 100), Falcon-512 verify by **37.3%** (`8.917 -> 5.592 ms`), and Shamir reconstruction by **28.6%** (`0.528 -> 0.377 ms`). Scaling to `100` runs narrowed the average `95% CI` half-width **~4.0x** (`±15.49 -> ±3.92 ms`).
- **Live Docker Cluster:** Xeon cut mean consensus latency by **56.0%–58.5%** (`1,990.25 ms` -> `826.05 ms` / `876.65 ms`), cut jitter (`std`) by **83.4%–84.3%** (`480.05 -> 75.45 / 79.55 ms`), and sped up `n = 50` by **~3.0x**. Across `98/100` accepted configs at `100` rounds, latency stayed tighter (`±2.49–4.26 ms` CIs in baselines) while surviving `128 MB / 0.25 CPU` cgroups at `n = 50` with `100%` success.
- **Security & Churn Defense:** Achieved **100.0% containment** across all `7` Table-3 vectors, all `8/8` standalone Red-Team & Churn batteries (`test_swarm.py` `34/34` unit tests), and live 5-drone Docker `byzantine-share`, `revoke`, and `churn` evaluations.
- **Classical & Native-C Baselines:** `Falcon-512 (Native C)` verified in **`0.038 ms`** (Laptop) / **`0.050 ms`** (Xeon) — faster than `ECDSA-P256` (`0.071 ms`) and `Ed25519` (`0.090–0.097 ms`), cutting `n = 50` per-round crypto compute below all classical C schemes (`3.79 / 4.62 ms`) and saving **`68.1%–68.2%` wire traffic** vs `ML-DSA-44`.

---

## 3. In-Memory Simulation Comparison (`100` Configs)

### 3.1 Aggregate Metrics & `Xeon 10` vs. `Xeon 100` Precision

| Metric | Laptop (`10` runs) | Xeon (`10` runs) | Xeon (`100` runs) | Notes (`Xeon 100` vs `Xeon 10`) |
|---|---:|---:|---:|---|
| **Mean Consensus (all 100 rows)** | 338.550 ms | 232.992 ms | **255.066 ms** | Fewer `0.0 ms` failed configs (`4` vs `12`) |
| **Configs with >= 1 Accepted Run** | 88 / 100 | 88 / 100 | **96 / 100** | **+8** high-loss configs captured |
| **Mean Consensus (non-zero configs)** | 384.72 ms | 264.76 ms | **265.69 ms** | `260.68` vs `264.76 ms` (`-1.54%`) on `88` matched |
| **Mean Consensus Std Dev** | 20.168 ms | 13.223 ms | **15.500 ms** | `16.32` vs `15.03 ms` on `88` matched |
| **Avg `95% CI` Half-Width** | ±15.49 ms | ±9.97 ms | **±3.92 ms** | **-60.7%** (~2.5x tighter vs Xeon 10) |
| **Mean Falcon-512 Verify Latency** | 8.917 ms | 5.737 ms | **5.592 ms** | `-2.53%` |
| **Mean Shamir Reconstruct Latency** | 0.528 ms | 0.385 ms | **0.377 ms** | `-2.08%` |
| **Mean AEAD Decrypt Latency** | 0.017 ms | 0.006 ms | **0.006 ms** | Parity |
| **Mean Consensus Success Rate** | 75.60% | 77.00% | **75.72%** | Smooths extreme-loss tails |

### 3.2 `0%` Packet Loss Scaling (`mean ± 95% CI half-width` in ms)

| Profile | `n` | Laptop (`10` runs) | Xeon (`10` runs) | Xeon (`100` runs) |
|---|---:|---:|---:|---:|
| **High-Availability** (`0.60n / 0.30n`) | 10 | 169.59 ± 6.53 | 142.21 ± 9.71 | **130.40 ± 3.34** |
| | 20 | 254.09 ± 8.25 | 184.68 ± 11.91 | **189.16 ± 2.78** |
| | 30 | 343.64 ± 16.48 | 225.05 ± 10.95 | **226.96 ± 3.32** |
| | 40 | 416.49 ± 11.41 | 265.75 ± 7.92 | **266.64 ± 2.86** |
| | 50 | 482.97 ± 8.49 | 324.22 ± 9.54 | **320.85 ± 3.45** |
| **Balanced** (`0.70n / 0.40n`) | 10 | 187.97 ± 12.94 | 149.22 ± 9.34 | **147.01 ± 3.28** |
| | 20 | 271.97 ± 11.94 | 215.97 ± 6.58 | **209.01 ± 3.18** |
| | 30 | 370.71 ± 7.09 | 257.33 ± 12.33 | **260.91 ± 3.38** |
| | 40 | 463.47 ± 13.08 | 311.82 ± 8.72 | **311.12 ± 3.01** |
| | 50 | 577.99 ± 22.54 | 370.62 ± 9.09 | **366.57 ± 2.73** |
| **Strict** (`0.80n / 0.50n`) | 10 | 209.40 ± 13.47 | 156.11 ± 9.61 | **152.98 ± 2.90** |
| | 20 | 309.58 ± 13.17 | 231.60 ± 11.05 | **233.05 ± 3.39** |
| | 30 | 439.16 ± 18.07 | 287.74 ± 9.92 | **288.98 ± 2.78** |
| | 40 | 564.41 ± 17.32 | 353.97 ± 7.83 | **357.70 ± 2.87** |
| | 50 | 607.04 ± 38.04 | 449.58 ± 9.03 | **429.33 ± 3.71** |
| **Legacy Baseline** (`0.70n / 0.70n`) | 10 | 219.18 ± 9.89 | 175.71 ± 11.67 | **163.15 ± 3.11** |
| | 20 | 327.99 ± 14.00 | 246.97 ± 11.03 | **238.28 ± 3.44** |
| | 30 | 453.16 ± 12.02 | 328.19 ± 7.28 | **308.57 ± 4.14** |
| | 40 | 572.76 ± 10.41 | 378.97 ± 13.74 | **374.22 ± 3.08** |
| | 50 | 709.08 ± 22.77 | 461.53 ± 10.47 | **452.65 ± 3.84** |

### 3.3 Packet-Loss Success Rate (`Laptop 10 / Xeon 10 / Xeon 100`)

| Profile | 0% Loss | 5% Loss | 10% Loss | 15% Loss | 20% Loss |
|---|---|---|---|---|---|
| **High-Availability** | 100.0 / 100.0 / 100.0% | 100.0 / 100.0 / 100.0% | 100.0 / 100.0 / 100.0% | 98.0 / 96.0 / **99.0%** | 96.0 / 88.0 / **87.2%** |
| **Balanced** | 100.0 / 100.0 / 100.0% | 100.0 / 100.0 / 100.0% | 98.0 / 100.0 / **98.2%** | 80.0 / 82.0 / **78.6%** | 32.0 / 32.0 / **34.6%** |
| **Strict** | 100.0 / 100.0 / 100.0% | 96.0 / 100.0 / **99.2%** | 74.0 / 68.0 / **68.6%** | 16.0 / 22.0 / **15.4%** | 6.0 / 6.0 / **2.6%** |
| **Legacy Baseline** | 100.0 / 100.0 / 100.0% | 100.0 / 100.0 / **99.8%** | 94.0 / 94.0 / **89.0%** | 22.0 / 46.0 / **38.6%** | 0.0 / 6.0 / **3.6%** |

### 3.4 Analytical Hardware Quota Projections (Table 2, `Laptop 10 / Xeon 10 / Xeon 100`)

| Swarm Scale | Tier (`RAM / CPU`) | Peak RSS | Verify (ms) | Reconstruct (ms) | Consensus (ms) |
|---|---|---:|---|---|---|
| `n = 10 (ka=07, ks=04)` | Pi Zero (`128 MB / 0.25`) | 44.9 MB | 9.512 / 10.254 / 9.925 | 0.057 / 0.067 / 0.057 | 234.75 / 251.67 / 242.84 |
| | Pi 4 (`256 MB / 0.50`) | 54.6 MB | 4.756 / 5.127 / 4.962 | 0.029 / 0.033 / 0.028 | 117.37 / 125.83 / 121.42 |
| | Jetson (`512 MB / 1.00`) | 61.2 MB | 2.378 / 2.563 / 2.481 | 0.014 / 0.017 / 0.014 | 58.69 / 62.92 / 60.71 |
| `n = 30 (ka=21, ks=12)` | Pi Zero (`128 MB / 0.25`) | 50.5 MB | 9.267 / 10.376 / 10.066 | 0.411 / 0.491 / 0.445 | 435.59 / 473.77 / 458.11 |
| | Pi 4 (`256 MB / 0.50`) | 60.2 MB | 4.633 / 5.188 / 5.033 | 0.205 / 0.246 / 0.223 | 217.79 / 236.88 / 229.06 |
| | Jetson (`512 MB / 1.00`) | 66.8 MB | 2.317 / 2.594 / 2.517 | 0.103 / 0.123 / 0.111 | 108.90 / 118.44 / 114.53 |
| `n = 50 (ka=35, ks=20)` | Pi Zero (`128 MB / 0.25`) | 56.1 MB | 10.096 / 10.183 / 9.958 | 1.123 / 1.441 / 1.278 | 634.13 / 695.42 / 673.23 |
| | Pi 4 (`256 MB / 0.50`) | 65.8 MB | 5.048 / 5.091 / 4.979 | 0.561 / 0.721 / 0.639 | 317.07 / 347.71 / 336.61 |
| | Jetson (`512 MB / 1.00`) | 72.4 MB | 2.524 / 2.546 / 2.490 | 0.281 / 0.360 / 0.319 | 158.53 / 173.86 / 168.31 |

*(Intermediate scales `n = 20, 40` scale linearly between `n = 10` and `n = 50`; see Section 4.4 for live enforced Docker cgroups.)*

---

## 4. Live Multi-Container Docker Cluster Comparison

### 4.1 Aggregate Metrics & `Xeon 10` vs. `Xeon 100` (`90` Matched Configs)

| Metric | Laptop (`10` runs) | Xeon (`10` runs) | Xeon (`100` runs) | Matched-`90` Delta (`X100` vs `X10`) |
|---|---:|---:|---:|---|
| **Total Live Rounds** | 1,000 | 1,000 | **10,000** | 10x sample depth (`98` vs `90` valid configs) |
| **Raw Consensus Mean (all 100)** | 1,990.246 ms | 826.050 ms | **876.654 ms** | **`884.98` vs `889.69 ms` (`-0.53%`, 46/90 wins)** |
| **Mean Consensus Std Dev** | 480.045 ms | 75.454 ms | **79.545 ms** | **`81.11` vs `82.38 ms` (`-1.26 ms` jitter)** |
| **Mean Falcon-512 Verify** | 34.013 ms | 22.801 ms | **23.907 ms** | `24.112` vs `24.098 ms` |
| **Mean Shamir Reconstruct** | 2.618 ms | 1.926 ms | **1.591 ms** | `1.543` vs `1.541 ms` |
| **Mean AEAD Decrypt** | 0.143 ms | 0.055 ms | **0.057 ms** | — |
| **Mean Success Rate** | 75.20% | 75.50% | **76.02%** | — |

### 4.2 `0%` Packet Loss Scaling (`mean ± std` in ms)

| Profile | `n` | Laptop (`10` runs) | Xeon (`10` runs) | Xeon (`100` runs) |
|---|---:|---:|---:|---:|
| **High-Availability** | 10 | 287.22 ± 38.43 | 349.96 ± 54.35 | **332.82 ± 49.35** |
| | 20 | 847.21 ± 332.11 | 561.42 ± 62.32 | **561.77 ± 64.68** |
| | 30 | 1,727.47 ± 514.00 | 785.94 ± 74.32 | **813.89 ± 98.65** |
| | 40 | 3,341.09 ± 929.83 | 1,157.66 ± 103.55 | **1,139.69 ± 87.09** |
| | 50 | 4,845.13 ± 955.57 | 1,615.06 ± 92.00 | **1,617.42 ± 89.93** |
| **Balanced** | 10 | 350.19 ± 46.97 | 391.75 ± 54.29 | **357.43 ± 51.41** |
| | 20 | 883.56 ± 296.46 | 588.42 ± 59.00 | **590.95 ± 65.82** |
| | 30 | 1,760.90 ± 283.02 | 839.13 ± 84.19 | **831.83 ± 84.75** |
| | 40 | 3,143.17 ± 938.57 | 1,285.13 ± 129.30 | **1,211.48 ± 92.46** |
| | 50 | 5,150.37 ± 854.81 | 1,725.86 ± 96.49 | **1,725.17 ± 100.28** |
| **Strict** | 10 | 353.95 ± 254.73 | 392.01 ± 51.21 | **356.69 ± 48.96** |
| | 20 | 926.90 ± 241.70 | 626.91 ± 74.49 | **620.31 ± 67.66** |
| | 30 | 1,963.28 ± 400.33 | 885.25 ± 86.18 | **877.87 ± 83.78** |
| | 40 | 3,976.85 ± 495.64 | 1,269.78 ± 91.57 | **1,289.18 ± 97.41** |
| | 50 | 4,944.08 ± 680.52 | 1,826.87 ± 114.16 | **1,830.85 ± 100.24** |
| **Legacy Baseline** | 10 | 411.72 ± 146.63 | 430.94 ± 62.00 | **386.80 ± 53.45** |
| | 20 | 1,044.23 ± 316.33 | 695.95 ± 71.63 | **696.47 ± 76.67** |
| | 30 | 2,088.90 ± 520.99 | 1,024.22 ± 131.65 | **974.06 ± 94.78** |
| | 40 | 3,892.57 ± 1,077.36 | 1,442.35 ± 128.54 | **1,442.02 ± 125.22** |
| | 50 | 5,782.00 ± 921.36 | 2,033.94 ± 101.15 | **2,043.18 ± 97.71** |

### 4.3 Live-Cluster Success Rate (`Laptop 10 / Xeon 10 / Xeon 100`)

| Profile | 0% Loss | 5% Loss | 10% Loss | 15% Loss | 20% Loss |
|---|---|---|---|---|---|
| **High-Availability** | 100.0 / 100.0 / 100.0% | 100.0 / 100.0 / 100.0% | 100.0 / 100.0 / 100.0% | 100.0 / 100.0 / **98.4%** | 84.0 / 86.0 / **90.6%** |
| **Balanced** | 100.0 / 100.0 / 100.0% | 100.0 / 100.0 / 100.0% | 100.0 / 96.0 / **98.8%** | 84.0 / 86.0 / **81.0%** | 28.0 / 26.0 / **31.6%** |
| **Strict** | 100.0 / 100.0 / 100.0% | 96.0 / 100.0 / **99.2%** | 66.0 / 78.0 / **69.4%** | 22.0 / 12.0 / **17.4%** | 2.0 / 6.0 / **2.0%** |
| **Legacy Baseline** | 100.0 / 100.0 / 100.0% | 94.0 / 100.0 / **99.6%** | 90.0 / 90.0 / **92.4%** | 34.0 / 28.0 / **36.6%** | 4.0 / 2.0 / **3.4%** |

### 4.4 Live Enforced Docker Cgroup Tier Validation (`n = 50, ka = 35, ks = 20, 0% Loss, 10 Rounds on Xeon`)

| Hardware Tier | Cgroup Limits | Success | Consensus Mean ± Std | Round-Level `95% CI` | Verify / Recon / Decrypt (ms) |
|---|---|---:|---:|---:|---:|
| **Pi Zero** | `128 MB / 0.25 CPU` | 100.0% (`10/10`) | **2,843.86 ± 40.96 ms** | `[2,818.47, 2,869.25] ms` | `34.95 / 5.26 / 0.19` |
| **Pi 4** | `256 MB / 0.50 CPU` | 100.0% (`10/10`) | **1,779.64 ± 31.05 ms** | `[1,760.40, 1,798.88] ms` | `33.25 / 3.51 / 0.06` |
| **Jetson** | `512 MB / 1.00 CPU` | 100.0% (`10/10`) | **1,593.18 ± 18.12 ms** | `[1,581.95, 1,604.41] ms` | `34.11 / 1.82 / 0.05` |

- `10/10` rounds survived `128 MB / 0.25 CPU` without OOM; `0.25 -> 0.50 CPU` cut consensus latency **-37.4%**, whereas `0.50 -> 1.00 CPU` gained **-10.5%** as the shared Mosquitto broker queue (`O(n^2)` fan-out) replaced per-container CPU throttling as the bottleneck.

---

## 5. Adversarial Resilience, Churn & Byzantine Defense (`100.0%` Containment)

### 5.1 Table-3 In-Memory Vectors (`7/7` = `100%`) & 8-Battery Suite (`8/8` Passed, `48s`)

| Threat Vector / Battery | Defense Layer | Table 3 (`L10 / X10 / X100`) | 8-Battery Standalone (`--mode demo`) |
|---|---|---:|---|
| **1. Passive Wire Sniffing** | `ChaCha20-Poly1305` + SSS | `10/10` / `10/10` / `10/10` | **PASSED** (`0` leaked; `6.96–6.98` entropy) |
| **2. Rogue Node (Wrong Key)** | Poly1305 AEAD MAC | `10/10` / `10/10` / `10/10` | **PASSED** (`InvalidTag` on `DRONE_1..3`) |
| **3. MitM Ciphertext Tampering** | Falcon-512 + Poly1305 | `10/10` / `10/10` / `10/10` | **PASSED** (Tampered shares rejected) |
| **4. Temporal Replay Attack** | `AntiReplayFilter` | `10/10` / `10/10` / `10/10` | **PASSED** (Duplicate replay blocked) |
| **5. Forged Ground Station Key** | Pinned GS Public Key | `10/10` / `10/10` / `10/10` | **PASSED** (`Invalid GS signature`) |
| **6. Rogue GS Geofence Breach** | Signed AAD + Post-Decrypt Check | `10/10` / `10/10` / `10/10` | **PASSED** (`42.85, 85.12, 350m` blocked) |
| **7. Multi-Operator `m`-of-`n` Auth** | Distinct Operator Quorum | `10/10` / `10/10` / `10/10` | **PASSED** (`1-of-2`, dup, forgery, corrupt blocked) |
| **8. Churn, Rekey & Fail-Safe RTL** | `RevocationNotice`, pairwise `mesh_key` rotation, `f(6)`, `FAILSAFE_RTL` | — | **PASSED** (`DRONE_3` RAM locked out; `DRONE_6` `x=6` `0` active rekeys; RTL zeroized) |

### 5.2 Live 5-Container Docker Churn, Revocation & Byzantine Share Tests (`ka = 3, ks = 3`)

| Live Docker Command | Onboarding & Crypto Setup | Revocation / Rekey (`NODE_REVOKED` / `MESH_KEY_ROTATED`) | Ingress Drops (`REVOKED_PEER` / `BYZANTINE_SHARE`) | RTL Alerts (`QUORUM_COLLAPSE`) |
|---|---|---:|---:|---:|
| **`./docker_commands.sh attack byzantine-share 15`** | **YES** (`DRONE_INSIDER_46ad`, `x=6` + `SHA-256` `53916a68...`) | — | **5 / 5 containers** (`BYZANTINE_SHARE_REJECTED`) | — |
| **`./docker_commands.sh attack revoke 15 DRONE_2`** | **YES** (`DRONE_REP_b502`, AEAD share, zero key-reset) | **5 / 5** revoked \| **4 / 4** rotated | **4 / 4 peers** (`REVOKED_PEER`) | **1** (`SELF_REVOKED`) |
| **`./docker_commands.sh attack churn 15`** | **YES** (`DRONE_REP_7c6e`, AEAD share, zero key-reset) | **30** revoked \| **3** rotated | **4 / 4 peers** (`REVOKED_PEER`) | **21** (`active=2 < ka/ks=3` on `DRONE_cd6213cf`, `DRONE_f14bd9b6`) |

---

## 6. Classical vs. Post-Quantum Baseline Comparison: Laptop (`Ryzen 7`) vs. Xeon (`W-2295`)

### 6.1 Signature Primitives (`200` runs; `40` runs for RSA-2048 & `falcon_py`, `Laptop / Xeon`)

| Signature Scheme | Keygen (ms) | Sign (ms) | Verify (ms) | PK / Sig Mean (B) |
|---|---:|---:|---:|---:|
| **`Ed25519 (C)`** | 0.032 / 0.034 | 0.054 / 0.060 | 0.090 / 0.097 | 32 / 64.0 |
| **`ECDSA-P256 (C)`** | 0.025 / 0.029 | 0.051 / 0.044 | 0.071 / 0.071 | 65 / 71.0 |
| **`RSA-2048 (C)`** | 39.855 / 34.716 | 30.602 / 30.101 | 0.045 / 0.041 | 294 / 256.0 |
| **`Falcon-512 (Native C)`** | **5.008 / 6.329** | **0.178 / 0.246** | **0.038 / 0.050** | **897 / 655.3** |
| **`ML-DSA-44 (Native C)`** | 0.028 / 0.024 | 0.070 / 0.075 | 0.026 / 0.023 | 1,312 / 2,420.0 |
| **`Falcon-512 (falcon_py)`** | 2,548.574 / 2,830.654 | 17.844 / 20.300 | 3.527 / 4.860 | 896 / 666.0 |

### 6.2 AEAD Payload Streaming (`ChaCha20-Poly1305` vs `AES-256-GCM`, `1,000` runs/size)

| Payload | `ChaCha20-Poly1305` Laptop Enc/Dec | `ChaCha20-Poly1305` Xeon Enc/Dec | `AES-256-GCM` Laptop Enc/Dec | `AES-256-GCM` Xeon Enc/Dec |
|---:|---:|---:|---:|---:|
| **64 B** | `2.48 / 2.44 us` (`25 MB/s`) | `2.78 / 2.78 us` (`22 MB/s`) | `2.33 / 2.30 us` (`26 MB/s`) | `1.90 / 1.91 us` (`32 MB/s`) |
| **256 B** | `2.55 / 2.58 us` (`96 MB/s`) | `1.07 / 1.08 us` (`229 MB/s`) | `2.38 / 2.37 us` (`103 MB/s`) | `1.11 / 1.03 us` (`236 MB/s`) |
| **1,024 B** | `2.86 / 2.87 us` (`342 MB/s`) | `1.78 / 1.74 us` (`560 MB/s`) | `2.55 / 2.55 us` (`384 MB/s`) | `1.29 / 1.18 us` (`827 MB/s`) |
| **4,096 B** | `4.02 / 4.02 us` (`972 MB/s`) | `2.63 / 2.63 us` (`1,485 MB/s`) | `3.23 / 3.23 us` (`1,211 MB/s`) | `1.79 / 1.67 us` (`2,341 MB/s`) |

### 6.3 End-to-End Swarm Consensus & Wire Traffic (`Balanced`, `loss = 5%`, `Laptop 10 / Xeon 100`)

| Scheme | `n=10` Laptop Consensus (Crypto) | `n=10` Xeon Consensus (Crypto) | `n=50` Laptop Consensus (Crypto) | `n=50` Xeon Consensus (Crypto) | `n=50` Wire (KiB, L / X) | Approval (`<=1,500 B`) |
|---|---:|---:|---:|---:|---:|:---:|
| **`Ed25519 (C)`** | 61.01 ± 12.17 (2.91) ms | 65.92 ± 3.05 (4.47) ms | 75.28 ± 9.12 (6.68) ms | 65.34 ± 3.08 (7.52) ms | 2,235.4 / 2,241.0 | Yes (`239 B`) |
| **`ECDSA-P256 (C)`** | 60.51 ± 7.65 (3.00) ms | 63.13 ± 2.90 (3.91) ms | 60.21 ± 9.80 (5.78) ms | 62.82 ± 2.91 (6.35) ms | 2,307.4 / 2,306.8 | Yes (`253 B`) |
| **`RSA-2048 (C)`** | 96.17 ± 10.41 (64.18) ms | 95.81 ± 2.77 (71.19) ms | 98.66 ± 8.76 (65.31) ms | 92.53 ± 3.42 (62.99) ms | 4,057.1 / 4,052.2 | Yes (`623 B`) |
| **`Falcon-512 (Native C)`** | **53.47 ± 8.41 (1.90) ms** | **61.90 ± 3.10 (3.85) ms** | **71.87 ± 10.57 (3.79) ms** | **64.70 ± 2.61 (4.62) ms** | **7,814.7 / 7,797.1** | **Yes (`1,421 B`)** |
| **`ML-DSA-44 (Native C)`** | 67.18 ± 8.35 (2.02) ms | 58.47 ± 2.73 (1.96) ms | 59.39 ± 9.52 (3.13) ms | 62.10 ± 3.16 (3.42) ms | 24,501.2 / 24,504.3 | No (`4,951 B`) |
| **`Falcon-512 (falcon_py)`** | 110.62 ± 10.73 (79.87) ms | 134.90 ± 3.45 (99.42) ms | 283.08 ± 9.79 (243.98) ms | 323.80 ± 4.26 (288.10) ms | 7,972.7 / 7,926.9 | Yes (`1,443 B`) |

- **Cross-host invariance:** On both hosts, `Falcon-512 (Native C)` beats all classical C schemes on `n = 50` crypto compute (`3.79 / 4.62 ms`), matches classical total consensus latency (`71.87 / 64.70 ms`, >92% RF wave jitter), speeds up pure-Python `falcon_py` crypto by **`62.4x–64.4x`**, and cuts aggregate mesh wire traffic by **`68.1%–68.2%` vs `ML-DSA-44`** (`1,421 B` approvals fit inside one `1,500 B` Wi-Fi MTU; all payloads sit far below MQTT's `128 KiB` cap).
