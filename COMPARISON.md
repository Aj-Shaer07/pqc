# Benchmark Comparison: Laptop (`main`, 10 runs) vs Workstation (`main`, 10 runs & 100 runs)

## 1. Environment & Dataset Overview

| Property | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---|---|---|
| **Host CPU** | AMD Ryzen 7 7730U (8 cores / 16 threads) | Intel Xeon W-2295 @ 3.00 GHz (18 cores / 36 threads) | Intel Xeon W-2295 @ 3.00 GHz (18 cores / 36 threads) |
| **Simulation Timestamp** | `2026-10-22 15:45:44` | `2026-12-17 08:39:05` | `2026-12-17 12:08:09` |
| **Runs per Config (Sim & Cluster)** | 10 (`1,000` rounds each) | 10 (`1,000` rounds each) | **100** (`10,000` rounds each) |
| **Swarm Scales (`n`)** | `10, 20, 30, 40, 50` | `10, 20, 30, 40, 50` | `10, 20, 30, 40, 50` |
| **Profiles Evaluated** | 4 (`High-Availability`, `Balanced`, `Strict`, `Legacy Baseline`) | 4 (`High-Availability`, `Balanced`, `Strict`, `Legacy Baseline`) | 4 (`High-Availability`, `Balanced`, `Strict`, `Legacy Baseline`) |
| **Loss Rates Evaluated** | `0%, 5%, 10%, 15%, 20%` (5–35 ms jitter) | `0%, 5%, 10%, 15%, 20%` (5–35 ms jitter) | `0%, 5%, 10%, 15%, 20%` (5–35 ms jitter) |
| **Container Resource Limits** | Sim: `2g` / Drone: `256m, 0.50 CPU` | Sim: `2g` / Drone: `256m, 0.50 CPU` | Sim: `4g` / Drone: `256m, 0.50 CPU` |
| **Table 1 Rows (Sim & Cluster)** | 100 | 100 | 100 |
| **Table 2 Rows (Hardware Tiers)** | 15 (3 tiers x 5 scales) | 15 (3 tiers x 5 scales) | 15 (3 tiers x 5 scales) |
| **Table 3 Adversary Vectors** | 7 vectors (100% containment) | 7 vectors (100% containment) | 7 vectors (100% containment) |

---

## 2. Executive Summary

- **In-Memory Simulation (Xeon vs Laptop):** Non-zero mean consensus latency dropped **30.9%–31.2%** (`384.72 ms` -> `264.76 ms` on Xeon 10 and `265.69 ms` on Xeon 100). Falcon-512 verify dropped **37.3%** (`8.917 -> 5.592 ms`) and Shamir reconstruction dropped **28.6%** (`0.528 -> 0.377 ms`).
- **In-Memory Simulation (Xeon 100 vs Xeon 10):** Average 95% CI half-width narrowed from **`±9.97 ms` to `±3.92 ms`** (~2.5x tighter vs Xeon 10, ~4.0x vs Laptop 10). Valid configs rose from **88/100 to 96/100**; across the **88 matched configs**, Xeon 100 was faster on **59/88** (`260.68 ms` vs `264.76 ms`, `-1.54%`) and reduced Table 2 latencies at every scale.
- **Live Docker Cluster (Xeon vs Laptop):** Mean cluster consensus dropped **56.0%–58.5%** (`1,990.25 ms` -> `826.05 ms` on Xeon 10 / `876.65 ms` on Xeon 100), jitter (`consensus_std_ms`) dropped **83.4%–84.3%** (`480.05 ms` -> `75.45 ms` / `79.55 ms`), and `n = 50` latency dropped **63.0%–66.7%** (~3.0x faster).
- **Live Docker Cluster (Xeon 100 vs Xeon 10):** Valid configs rose from **90/100 to 98/100**; across the **90 matched configs**, Xeon 100 was slightly faster (`884.98 ms` vs `889.69 ms`, `-0.53%`) and steadier (`81.11` vs `82.38 ms` std dev).

---

## 3. 3-Way In-Memory Simulation Comparison

### 3.1 Overall Averages Across All 100 Configurations

| Metric | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---:|---:|---:|
| **Mean Consensus (all 100 rows)** | 338.550 ms | 232.992 ms | **255.066 ms** |
| **Configs with >= 1 Accepted Run** | 88 / 100 | 88 / 100 | **96 / 100** |
| **Mean Consensus (non-zero configs)** | 384.72 ms | 264.76 ms | **265.69 ms** |
| **Mean Consensus Std Dev** | 20.168 ms | 13.223 ms | **15.500 ms** |
| **Avg 95% CI Half-Width** | ±15.49 ms | ±9.97 ms | **±3.92 ms** |
| **Mean Falcon-512 Verify Latency** | 8.917 ms | 5.737 ms | **5.592 ms** |
| **Mean Shamir Reconstruct Latency** | 0.528 ms | 0.385 ms | **0.377 ms** |
| **Mean AEAD Decrypt Latency** | 0.017 ms | 0.006 ms | **0.006 ms** |
| **Mean Consensus Success Rate** | 75.60% | 77.00% | **75.72%** |

### 3.2 Scale Breakdown at `0%` Packet Loss (`mean ± 95% CI half-width` in ms)

| Profile | `n` | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---:|---:|---:|---:|
| **Dual-Threshold High-Availability** | 10 | 169.59 ± 6.53 | 142.21 ± 9.71 | **130.40 ± 3.34** |
| | 20 | 254.09 ± 8.25 | 184.68 ± 11.91 | **189.16 ± 2.78** |
| | 30 | 343.64 ± 16.48 | 225.05 ± 10.95 | **226.96 ± 3.32** |
| | 40 | 416.49 ± 11.41 | 265.75 ± 7.92 | **266.64 ± 2.86** |
| | 50 | 482.97 ± 8.49 | 324.22 ± 9.54 | **320.85 ± 3.45** |
| **Dual-Threshold Balanced** | 10 | 187.97 ± 12.94 | 149.22 ± 9.34 | **147.01 ± 3.28** |
| | 20 | 271.97 ± 11.94 | 215.97 ± 6.58 | **209.01 ± 3.18** |
| | 30 | 370.71 ± 7.09 | 257.33 ± 12.33 | **260.91 ± 3.38** |
| | 40 | 463.47 ± 13.08 | 311.82 ± 8.72 | **311.12 ± 3.01** |
| | 50 | 577.99 ± 22.54 | 370.62 ± 9.09 | **366.57 ± 2.73** |
| **Dual-Threshold Strict** | 10 | 209.40 ± 13.47 | 156.11 ± 9.61 | **152.98 ± 2.90** |
| | 20 | 309.58 ± 13.17 | 231.60 ± 11.05 | **233.05 ± 3.39** |
| | 30 | 439.16 ± 18.07 | 287.74 ± 9.92 | **288.98 ± 2.78** |
| | 40 | 564.41 ± 17.32 | 353.97 ± 7.83 | **357.70 ± 2.87** |
| | 50 | 607.04 ± 38.04 | 449.58 ± 9.03 | **429.33 ± 3.71** |
| **Legacy Baseline** | 10 | 219.18 ± 9.89 | 175.71 ± 11.67 | **163.15 ± 3.11** |
| | 20 | 327.99 ± 14.00 | 246.97 ± 11.03 | **238.28 ± 3.44** |
| | 30 | 453.16 ± 12.02 | 328.19 ± 7.28 | **308.57 ± 4.14** |
| | 40 | 572.76 ± 10.41 | 378.97 ± 13.74 | **374.22 ± 3.08** |
| | 50 | 709.08 ± 22.77 | 461.53 ± 10.47 | **452.65 ± 3.84** |

### 3.3 Mean Consensus Success Rate by Profile & Loss Rate (`Laptop 10 / Xeon 10 / Xeon 100`)

| Profile | 0% Loss | 5% Loss | 10% Loss | 15% Loss | 20% Loss |
|---|---|---|---|---|---|
| **Dual-Threshold High-Availability** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 98.0% / 96.0% / **99.0%** | 96.0% / 88.0% / **87.2%** |
| **Dual-Threshold Balanced** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 98.0% / 100.0% / **98.2%** | 80.0% / 82.0% / **78.6%** | 32.0% / 32.0% / **34.6%** |
| **Dual-Threshold Strict** | 100.0% / 100.0% / 100.0% | 96.0% / 100.0% / **99.2%** | 74.0% / 68.0% / **68.6%** | 16.0% / 22.0% / **15.4%** | 6.0% / 6.0% / **2.6%** |
| **Legacy Baseline** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / **99.8%** | 94.0% / 94.0% / **89.0%** | 22.0% / 46.0% / **38.6%** | 0.0% / 6.0% / **3.6%** |

### 3.4 Table 2 Analytical Hardware & RAM Tier Scaling (`128 MB`, `256 MB`, `512 MB`)

*(Analytical CPU-quota scaling projections from base runs, shown as `Laptop 10 / Xeon 10 / Xeon 100`; see Section 5.5 for live enforced Docker cgroup measurements.)*

| Swarm Config | Hardware Tier | RAM Limit | CPU Quota | Peak RAM RSS | Verify (ms) | Reconstruct (ms) | Consensus (ms) |
|---|---|---:|---:|---:|---|---|---|
| `n = 10 (ka=07, ks=04)` | Ultra-Constrained (Pi Zero) | 128 MB | 0.25 core | 44.9 MB | 9.512 / 10.254 / 9.925 | 0.057 / 0.067 / 0.057 | 234.75 / 251.67 / 242.84 |
| | Standard Drone (Pi 4) | 256 MB | 0.50 core | 54.6 MB | 4.756 / 5.127 / 4.962 | 0.029 / 0.033 / 0.028 | 117.37 / 125.83 / 121.42 |
| | High-Cap Leader (Jetson) | 512 MB | 1.00 core | 61.2 MB | 2.378 / 2.563 / 2.481 | 0.014 / 0.017 / 0.014 | 58.69 / 62.92 / 60.71 |
| `n = 20 (ka=14, ks=08)` | Ultra-Constrained (Pi Zero) | 128 MB | 0.25 core | 47.7 MB | 9.469 / 10.383 / 10.180 | 0.180 / 0.224 / 0.198 | 338.79 / 358.78 / 351.05 |
| | Standard Drone (Pi 4) | 256 MB | 0.50 core | 57.4 MB | 4.735 / 5.191 / 5.090 | 0.090 / 0.112 / 0.099 | 169.40 / 179.39 / 175.53 |
| | High-Cap Leader (Jetson) | 512 MB | 1.00 core | 64.0 MB | 2.367 / 2.596 / 2.545 | 0.045 / 0.056 / 0.050 | 84.70 / 89.69 / 87.76 |
| `n = 30 (ka=21, ks=12)` | Ultra-Constrained (Pi Zero) | 128 MB | 0.25 core | 50.5 MB | 9.267 / 10.376 / 10.066 | 0.411 / 0.491 / 0.445 | 435.59 / 473.77 / 458.11 |
| | Standard Drone (Pi 4) | 256 MB | 0.50 core | 60.2 MB | 4.633 / 5.188 / 5.033 | 0.205 / 0.246 / 0.223 | 217.79 / 236.88 / 229.06 |
| | High-Cap Leader (Jetson) | 512 MB | 1.00 core | 66.8 MB | 2.317 / 2.594 / 2.517 | 0.103 / 0.123 / 0.111 | 108.90 / 118.44 / 114.53 |
| `n = 40 (ka=28, ks=16)` | Ultra-Constrained (Pi Zero) | 128 MB | 0.25 core | 53.3 MB | 9.203 / 10.171 / 9.912 | 0.777 / 0.883 / 0.803 | 543.27 / 577.61 / 564.20 |
| | Standard Drone (Pi 4) | 256 MB | 0.50 core | 63.0 MB | 4.601 / 5.085 / 4.956 | 0.389 / 0.441 / 0.402 | 271.63 / 288.80 / 282.10 |
| | High-Cap Leader (Jetson) | 512 MB | 1.00 core | 69.6 MB | 2.301 / 2.543 / 2.478 | 0.194 / 0.221 / 0.201 | 135.82 / 144.40 / 141.05 |
| `n = 50 (ka=35, ks=20)` | Ultra-Constrained (Pi Zero) | 128 MB | 0.25 core | 56.1 MB | 10.096 / 10.183 / 9.958 | 1.123 / 1.441 / 1.278 | 634.13 / 695.42 / 673.23 |
| | Standard Drone (Pi 4) | 256 MB | 0.50 core | 65.8 MB | 5.048 / 5.091 / 4.979 | 0.561 / 0.721 / 0.639 | 317.07 / 347.71 / 336.61 |
| | High-Cap Leader (Jetson) | 512 MB | 1.00 core | 72.4 MB | 2.524 / 2.546 / 2.490 | 0.281 / 0.360 / 0.319 | 158.53 / 173.86 / 168.31 |

---

## 4. Xeon 10 Runs vs Xeon 100 Runs (Simulation)

| Metric | Xeon 10 runs | Xeon 100 runs | Change |
|---|---:|---:|---:|
| **Raw Consensus Mean (all 100 rows)** | 232.992 ms | 255.066 ms | +9.47% |
| **Configs with >= 1 Accepted Run** | 88 / 100 | **96 / 100** | **+8 configs** |
| **Matched 88-Config Consensus Mean** | 264.76 ms | **260.68 ms** | **-4.09 ms (-1.54%, faster on 59/88)** |
| **Matched 88-Config Std Dev** | 15.03 ms | 16.32 ms | +1.29 ms |
| **Avg 95% CI Half-Width** | ±9.97 ms | **±3.92 ms** | **-60.7% (~2.5x tighter)** |
| **Mean Falcon-512 Verify Latency** | 5.737 ms | **5.592 ms** | **-2.53%** |
| **Mean Shamir Reconstruct Latency** | 0.385 ms | **0.377 ms** | **-2.08%** |
| **Mean AEAD Decrypt Latency** | 0.006 ms | 0.006 ms | Equal |
| **Mean Overall Success Rate** | 77.00% | 75.72% | -1.28 pts |

### Per-Scale Shift (`Xeon 10` -> `Xeon 100`)

| Scale `n` | Verify | Reconstruct | Raw Mean Consensus | Zero-Accepted Configs |
|---:|---:|---:|---:|---:|
| 10 | 6.262 -> 5.784 ms (-7.6%) | 0.042 -> 0.040 ms (-6.3%) | 155.99 -> 147.46 ms (-5.5%) | 0 -> 0 |
| 20 | 5.936 -> 5.921 ms (-0.3%) | 0.152 -> 0.142 ms (-6.5%) | 193.35 -> 216.16 ms (+11.8%) | 2 -> 0 |
| 30 | 5.552 -> 5.511 ms (-0.7%) | 0.308 -> 0.303 ms (-1.6%) | 227.79 -> 256.22 ms (+12.5%) | 3 -> 1 |
| 40 | 5.404 -> 5.363 ms (-0.8%) | 0.551 -> 0.544 ms (-1.2%) | 274.77 -> 308.62 ms (+12.3%) | 3 -> 1 |
| 50 | 5.533 -> 5.380 ms (-2.8%) | 0.871 -> 0.857 ms (-1.6%) | 313.06 -> 346.87 ms (+10.8%) | 4 -> 2 |

Raw consensus appears lower on Xeon 10 only because it had 12 failed `0.0 ms` rows under 15%–20% loss versus 4 on Xeon 100. On the 88 matched configs, Xeon 100 is faster (`260.68` vs `264.76 ms`), narrows 95% CIs to `±2.7–4.1 ms` at `0%` loss, and smooths extreme-loss probabilities (`High-Availability @ 20%`: `87.2%`, `Legacy Baseline @ 20%`: `3.6%`).

---

## 5. Live Multi-Container Docker Cluster Comparison

### 5.1 Overall Averages Across All 100 Configurations

| Metric | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---:|---:|---:|
| **Total Live Rounds** | 1,000 (`10`/cfg) | 1,000 (`10`/cfg) | **10,000 (`100`/cfg)** |
| **Raw Consensus Mean (all 100 rows)** | 1,990.246 ms | 826.050 ms | **876.654 ms** |
| **Configs with >= 1 Accepted Run** | 90 / 100 | 90 / 100 | **98 / 100** |
| **Non-Zero Consensus Mean** | 2,152.03 ms | 889.69 ms | **894.54 ms** |
| **Mean Consensus Std Dev (Jitter)** | 480.045 ms | 75.454 ms | **79.545 ms** |
| **Mean Falcon-512 Verify Latency** | 34.013 ms | 22.801 ms | **23.907 ms** |
| **Mean Shamir Reconstruct Latency** | 2.618 ms | 1.926 ms | **1.591 ms** |
| **Mean AEAD Decrypt Latency** | 0.143 ms | 0.055 ms | **0.057 ms** |
| **Mean Success Rate** | 75.20% | 75.50% | **76.02%** |
| **Mean Wire Command Size** | 1,970.89 B | 1,970.84 B | 1,978.38 B |
| **Mean Total Network Traffic** | 99.982 KB | 99.982 KB | 99.988 KB |

### 5.2 Scale Breakdown at `0%` Packet Loss (`mean ± std` in ms)

| Profile | `n` | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---:|---:|---:|---:|
| **Dual-Threshold High-Availability** | 10 | 287.22 ± 38.43 | 349.96 ± 54.35 | **332.82 ± 49.35** |
| | 20 | 847.21 ± 332.11 | 561.42 ± 62.32 | **561.77 ± 64.68** |
| | 30 | 1,727.47 ± 514.00 | 785.94 ± 74.32 | **813.89 ± 98.65** |
| | 40 | 3,341.09 ± 929.83 | 1,157.66 ± 103.55 | **1,139.69 ± 87.09** |
| | 50 | 4,845.13 ± 955.57 | 1,615.06 ± 92.00 | **1,617.42 ± 89.93** |
| **Dual-Threshold Balanced** | 10 | 350.19 ± 46.97 | 391.75 ± 54.29 | **357.43 ± 51.41** |
| | 20 | 883.56 ± 296.46 | 588.42 ± 59.00 | **590.95 ± 65.82** |
| | 30 | 1,760.90 ± 283.02 | 839.13 ± 84.19 | **831.83 ± 84.75** |
| | 40 | 3,143.17 ± 938.57 | 1,285.13 ± 129.30 | **1,211.48 ± 92.46** |
| | 50 | 5,150.37 ± 854.81 | 1,725.86 ± 96.49 | **1,725.17 ± 100.28** |
| **Dual-Threshold Strict** | 10 | 353.95 ± 254.73 | 392.01 ± 51.21 | **356.69 ± 48.96** |
| | 20 | 926.90 ± 241.70 | 626.91 ± 74.49 | **620.31 ± 67.66** |
| | 30 | 1,963.28 ± 400.33 | 885.25 ± 86.18 | **877.87 ± 83.78** |
| | 40 | 3,976.85 ± 495.64 | 1,269.78 ± 91.57 | **1,289.18 ± 97.41** |
| | 50 | 4,944.08 ± 680.52 | 1,826.87 ± 114.16 | **1,830.85 ± 100.24** |
| **Legacy Baseline** | 10 | 411.72 ± 146.63 | 430.94 ± 62.00 | **386.80 ± 53.45** |
| | 20 | 1,044.23 ± 316.33 | 695.95 ± 71.63 | **696.47 ± 76.67** |
| | 30 | 2,088.90 ± 520.99 | 1,024.22 ± 131.65 | **974.06 ± 94.78** |
| | 40 | 3,892.57 ± 1,077.36 | 1,442.35 ± 128.54 | **1,442.02 ± 125.22** |
| | 50 | 5,782.00 ± 921.36 | 2,033.94 ± 101.15 | **2,043.18 ± 97.71** |

### 5.3 Mean Live-Cluster Success Rate by Profile & Loss Rate (`Laptop 10 / Xeon 10 / Xeon 100`)

| Profile | 0% Loss | 5% Loss | 10% Loss | 15% Loss | 20% Loss |
|---|---|---|---|---|---|
| **Dual-Threshold High-Availability** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / **98.4%** | 84.0% / 86.0% / **90.6%** |
| **Dual-Threshold Balanced** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 100.0% / 96.0% / **98.8%** | 84.0% / 86.0% / **81.0%** | 28.0% / 26.0% / **31.6%** |
| **Dual-Threshold Strict** | 100.0% / 100.0% / 100.0% | 96.0% / 100.0% / **99.2%** | 66.0% / 78.0% / **69.4%** | 22.0% / 12.0% / **17.4%** | 2.0% / 6.0% / **2.0%** |
| **Legacy Baseline** | 100.0% / 100.0% / 100.0% | 94.0% / 100.0% / **99.6%** | 90.0% / 90.0% / **92.4%** | 34.0% / 28.0% / **36.6%** | 4.0% / 2.0% / **3.4%** |

### 5.4 Xeon 10 vs Xeon 100 Live Docker Cluster (Matched 90 Configs)

Raw consensus appears lower on Xeon 10 (`826.05` vs `876.65 ms`) because Xeon 10 had 10 failed `0.0 ms` configs under 15%–20% loss, whereas Xeon 100 captured accepted runs on 8 of those (`1,002.16 ms` mean), leaving only 2 failed configs (`n = 40, 50` Strict at `20%`). Comparing only the **90 matched configs** where both succeeded:

| Metric (90 matched configs) | Xeon 10 runs | Xeon 100 runs | Difference |
|---|---:|---:|---:|
| **Mean Consensus Latency** | 889.69 ms | **884.98 ms** | **-4.71 ms (-0.53%)** |
| **Mean Consensus Std Dev** | 82.38 ms | **81.11 ms** | **-1.26 ms** |
| **Mean Falcon-512 Verify** | 24.098 ms | 24.112 ms | +0.014 ms |
| **Mean Shamir Reconstruct** | 1.541 ms | 1.543 ms | +0.001 ms |
| **Head-to-Head Wins** | 44 / 90 | **46 / 90** | — |

### 5.5 Live Enforced Docker Cgroup Tier Validation (`n = 50, ka = 35, ks = 20, 0% Loss, 10 Rounds on Xeon`)

Measured with real Linux cgroup `--memory` and `--cpus` limits enforced across `50` live drone containers (using per-round `95% CI` aggregation):

| Hardware Tier | Container Limits | Success | Consensus Mean ± Std | Round-Level 95% CI | Verify (ms) | Reconstruct (ms) | Decrypt (ms) |
|---|---|---:|---:|---:|---:|---:|---:|
| **Ultra-Constrained (Pi Zero)** | `128 MB` / `0.25 CPU` | 100.0% (10/10) | **2,843.86 ± 40.96 ms** | `[2,818.47, 2,869.25] ms` | 34.95 | 5.26 | 0.19 |
| **Standard Drone (Pi 4)** | `256 MB` / `0.50 CPU` | 100.0% (10/10) | **1,779.64 ± 31.05 ms** | `[1,760.40, 1,798.88] ms` | 33.25 | 3.51 | 0.06 |
| **High-Cap Leader (Jetson)** | `512 MB` / `1.00 CPU` | 100.0% (10/10) | **1,593.18 ± 18.12 ms** | `[1,581.95, 1,604.41] ms` | 34.11 | 1.82 | 0.05 |

- **100% survivability under severe resource constraints:** Even at `128 MB RAM / 0.25 CPU` across `50` simultaneous containers, all `10/10` rounds succeeded without OOM failures.
- **CPU throttling vs MQTT broker bottleneck:** Increasing from `0.25 -> 0.50 CPU` cuts consensus latency by **-37.4%** (`2,843.86 -> 1,779.64 ms`), whereas `0.50 -> 1.00 CPU` yields a smaller **-10.5%** gain (`1,779.64 -> 1,593.18 ms`), showing that above `0.50` CPU per drone the shared Mosquitto broker queue (`O(n^2)` fan-out across 50 containers on 36 host threads) dominates over individual container CPU throttling.

---

## 6. Table 3 Adversary Containment (`7/7` Vectors = `100.0%`)

| Vector | Laptop 10 | Xeon 10 | Xeon 100 |
|---|---|---|---|
| **1. Passive Wire Sniffing** | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) |
| **2. Rogue Node (Wrong Key)** | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) |
| **3. MitM Ciphertext Tampering** | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) |
| **4. Temporal Replay Attack** | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) |
| **5. Forged Ground Station Key** | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) |
| **6. Rogue GS Geofence Violation** | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) |
| **7. Multi-Operator Authorization** | 10/10 (1-of-2) | 10/10 (Permutations & Attacks) | 10/10 (Permutations & Attacks) |

---

## 7. Standalone 8-Battery Adversary Suite & Live Churn Validation (`8/8` Passed)

### 7.1 In-Memory 8-Battery Security & Churn Verification (`simulate_adversary.py --mode demo`)

All **8/8 Red-Team & Churn Batteries** passed with **100.0% cryptographic containment** (`48s` runtime):

| Battery Test | Defense Verified | Observed Result |
| :--- | :--- | :--- |
| **1. Passive Wire Sniffing** | ChaCha20-Poly1305 AEAD wire confidentiality | **PASSED** (`0` coords leaked; Shannon entropy `6.9572–6.9839 / 8.0000`) |
| **2. Rogue Drone (Wrong Key)** | Mesh AEAD tag authentication | **PASSED** (`DRONE_1`–`3` rejected with decryption/AEAD failure) |
| **3. Active MitM Tampering** | Falcon-512 peer signature verification | **PASSED** (Tampered shares rejected across peers) |
| **4. Anti-Replay Protection** | `AntiReplayFilter` nonce deduplication | **PASSED** (`SHARE:cmd-replay:DRONE_1` replay blocked) |
| **5. Forged Ground Station Key** | Pinned Ground Station public key check | **PASSED** (`DRONE_1`–`3` rejected forged GS signature) |
| **6. Autonomous Geofence Policy** | Signed AAD spatial/altitude bounds | **PASSED** (In-bounds `35.1, 78.2, 80m` authorized; `42.85, 85.12, 350m` blocked) |
| **7. Multi-Operator `m`-of-`n` Auth** | Distinct pinned operator Falcon-512 quorum | **PASSED** (`2-of-2` authorized; sub-quorum `1-of-2`, duplicate key replay, hybrid forgery, and corrupted sig rejected) |
| **8. Dynamic Churn & Fail-Safe RTL** | Signed `RevocationNotice`, pairwise `mesh_key` rotation, `f(6)` encrypted onboarding, `FAILSAFE_RTL` | **PASSED** (`DRONE_3` ejected & captured RAM keys locked out; `DRONE_6` onboarded encrypted at `x=6` with `0` active shares rekeyed; `active=1 < required (ka=4, ks=3)` zeroized shares) |

### 7.2 Live Multi-Container Docker Churn, Revocation & Byzantine Defense (`ka = 3, ks = 3`)

Verified across 5 real drone containers (`pqc-drone-1`..`5`), `pqc_ground_station`, and `pqc_mqtt_broker`:

| Live Command | Onboarding & Cryptographic Setup | Live Revocation Alerts (`NODE_REVOKED`) | Ingress Drops (`REVOKED_PEER` / `BYZANTINE_SHARE`) | Autonomous RTL Alerts (`QUORUM_COLLAPSE`) |
| :--- | :---: | :---: | :---: | :---: |
| **`./docker_commands.sh attack revoke 15 DRONE_2`** | **YES** (`DRONE_REP_5b90`, share `x=4`, zero key-reset) | **5 / 5 containers** | **4 / 4 surviving peers** (`REVOKED_PEER`) | **1** (`SELF_REVOKED` on target) |
| **`./docker_commands.sh attack churn 15`** | **YES** (`DRONE_REP_e034`, share `x=7`, zero key-reset) | **20** (`5` + `3x5` attrition) | **4 / 4 surviving peers** (`REVOKED_PEER`) | **13** (incl. `active=2 < required (ka=3, ks=3)` on `DRONE_db92146c`, `DRONE_c4879793`) |
| **`./docker_commands.sh attack byzantine-share 15`** | **YES** (`DRONE_INSIDER_32cc`, encrypted `x=1` + `SHA-256` commit `fbf1413c...`) | — | **5 / 5 containers** (`BYZANTINE_SHARE_REJECTED`) | — |

---

## 8. Classical vs. Post-Quantum Baseline Comparison: Laptop (`Ryzen 7 7730U`) vs. Xeon (`W-2295`)

Measured on both hosts using `pqc-drone-swarm/benchmark_baselines.py` (`liboqs` Native C with AVX2 for `Falcon-512` & `ML-DSA-44`, OpenSSL C via `cryptography` 50.0.2 for classical signatures & AEAD, and pure-Python `falcon_py` as the prototype reference; `10` swarm rounds/scale on Laptop vs `100` swarm rounds/scale = `3,000` rounds on Xeon).

### 8.1 Signature Primitives (`200` runs; `40` runs for RSA-2048 & `falcon_py`, `Laptop / Xeon`)

| Signature Scheme | Keygen (ms) | Sign (ms) | Verify (ms) | PK / Sig Mean (B) |
|---|---:|---:|---:|---:|
| **`Ed25519 (C)`** | 0.032 / 0.034 | 0.054 / 0.060 | 0.090 / 0.097 | 32 / 64.0 |
| **`ECDSA-P256 (C)`** | 0.025 / 0.029 | 0.051 / 0.044 | 0.071 / 0.071 | 65 / 71.0 |
| **`RSA-2048 (C)`** | 39.855 / 34.716 | 30.602 / 30.101 | 0.045 / 0.041 | 294 / 256.0 |
| **`Falcon-512 (Native C)`** | **5.008 / 6.329** | **0.178 / 0.246** | **0.038 / 0.050** | **897 / 655.3** |
| **`ML-DSA-44 (Native C)`** | 0.028 / 0.024 | 0.070 / 0.075 | 0.026 / 0.023 | 1,312 / 2,420.0 |
| **`Falcon-512 (falcon_py)`** | 2,548.574 / 2,830.654 | 17.844 / 20.300 | 3.527 / 4.860 | 896 / 666.0 |

- **Verify advantage persists across CPUs:** `Falcon-512 (Native C)` verifies in **0.038 ms (Laptop)** and **0.050 ms (Xeon)** — **1.9x–2.4x faster than `Ed25519 (C)`**, **1.4x–1.9x faster than `ECDSA-P256 (C)`**, and **93x–97x faster than `falcon_py`**.
- **PQC wire compactness:** `Falcon-512` (`1,552 B` combined PK + Sig) is **2.40x smaller than `ML-DSA-44` (`3,732 B`)**.

### 8.2 AEAD Payload Streaming (`ChaCha20-Poly1305` vs `AES-256-GCM`, `1,000` runs/size)

| Payload | `ChaCha20-Poly1305` Laptop Enc/Dec | `ChaCha20-Poly1305` Xeon Enc/Dec | `AES-256-GCM` Laptop Enc/Dec | `AES-256-GCM` Xeon Enc/Dec |
|---:|---:|---:|---:|---:|
| **64 B** | `2.48 / 2.44 us` (`25 MB/s`) | `2.78 / 2.78 us` (`22 MB/s`) | `2.33 / 2.30 us` (`26 MB/s`) | `1.90 / 1.91 us` (`32 MB/s`) |
| **256 B** | `2.55 / 2.58 us` (`96 MB/s`) | `1.07 / 1.08 us` (`229 MB/s`) | `2.38 / 2.37 us` (`103 MB/s`) | `1.11 / 1.03 us` (`236 MB/s`) |
| **1,024 B** | `2.86 / 2.87 us` (`342 MB/s`) | `1.78 / 1.74 us` (`560 MB/s`) | `2.55 / 2.55 us` (`384 MB/s`) | `1.29 / 1.18 us` (`827 MB/s`) |
| **4,096 B** | `4.02 / 4.02 us` (`972 MB/s`) | `2.63 / 2.63 us` (`1,485 MB/s`) | `3.23 / 3.23 us` (`1,211 MB/s`) | `1.79 / 1.67 us` (`2,341 MB/s`) |

- On Xeon's server AVX-512/AES-NI pipeline, `4 KB` streaming throughput climbs **+53%** for `ChaCha20-Poly1305` (`1,485 MB/s`) and **+93%** for `AES-256-GCM` (`2,341 MB/s`), while `64–256 B` UAV packets stay at `~1.0–2.8 us` across both hosts and ciphers.

### 8.3 End-to-End Swarm Consensus & Wire Traffic (`Dual-Threshold Balanced`, `loss = 5%`, `Laptop 10 / Xeon 100`)

| Scheme | `n=10` Laptop Consensus (Crypto) | `n=10` Xeon Consensus (Crypto) | `n=50` Laptop Consensus (Crypto) | `n=50` Xeon Consensus (Crypto) | `n=50` Wire (KiB, L / X) | Approval (`<=1,500 B`) |
|---|---:|---:|---:|---:|---:|:---:|
| **`Ed25519 (C)`** | 61.01 ± 12.17 (2.91) ms | 65.92 ± 3.05 (4.47) ms | 75.28 ± 9.12 (6.68) ms | 65.34 ± 3.08 (7.52) ms | 2,235.4 / 2,241.0 | Yes (`239 B`) |
| **`ECDSA-P256 (C)`** | 60.51 ± 7.65 (3.00) ms | 63.13 ± 2.90 (3.91) ms | 60.21 ± 9.80 (5.78) ms | 62.82 ± 2.91 (6.35) ms | 2,307.4 / 2,306.8 | Yes (`253 B`) |
| **`RSA-2048 (C)`** | 96.17 ± 10.41 (64.18) ms | 95.81 ± 2.77 (71.19) ms | 98.66 ± 8.76 (65.31) ms | 92.53 ± 3.42 (62.99) ms | 4,057.1 / 4,052.2 | Yes (`623 B`) |
| **`Falcon-512 (Native C)`** | **53.47 ± 8.41 (1.90) ms** | **61.90 ± 3.10 (3.85) ms** | **71.87 ± 10.57 (3.79) ms** | **64.70 ± 2.61 (4.62) ms** | **7,814.7 / 7,797.1** | **Yes (`1,421 B`)** |
| **`ML-DSA-44 (Native C)`** | 67.18 ± 8.35 (2.02) ms | 58.47 ± 2.73 (1.96) ms | 59.39 ± 9.52 (3.13) ms | 62.10 ± 3.16 (3.42) ms | 24,501.2 / 24,504.3 | No (`4,951 B`) |
| **`Falcon-512 (falcon_py)`** | 110.62 ± 10.73 (79.87) ms | 134.90 ± 3.45 (99.42) ms | 283.08 ± 9.79 (243.98) ms | 323.80 ± 4.26 (288.10) ms | 7,972.7 / 7,926.9 | Yes (`1,443 B`) |

- **3x tighter statistical precision (`100` rounds on Xeon):** `95% CI` half-widths drop from `±6.05–13.53 ms` (Laptop) to **`±2.49–4.26 ms`** (Xeon). All `n >= 20` Xeon runs achieved `100.0%` success (with `99.0%` at `n = 10` on `ML-DSA-44` and `falcon_py` due to `1/100` stochastic `5%` RF drop).
- **Consistent conclusion across hosts:** On Xeon at `n = 50`, `Falcon-512 (Native C)` (`64.70 ± 2.61 ms` total, `4.62 ms` crypto) matches classical ECC/EdDSA total latency (`62.82–65.34 ms`), beats all classical C schemes on per-round crypto compute, cuts pure-Python `falcon_py` crypto compute by **`62.4x`** (`288.10 -> 4.62 ms`), and saves **`68.2%` aggregate wire traffic vs `ML-DSA-44` (`7,797.1` vs `24,504.3 KiB`)** while keeping peer approvals (`1,421 B`) inside a single `1,500 B` Wi-Fi frame. *(Note: JSON-hex `CommandMessage` at `1,678 B` and `ShareMessage` at `1,880 B` exceed `1,500 B`, setting the strict max-packet CSV flag `wifi_mtu=False`; all messages sit well below MQTT's `128 KiB` cap.)*
