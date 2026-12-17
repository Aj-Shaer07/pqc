# Benchmark Comparison: Laptop (`main`, 10 runs) vs Workstation (`b10runs`, 10 runs & 100 runs)

## 1. Environment & Dataset Overview

| Property | Laptop 10 runs (`main`) | Xeon 10 runs (`b10runs`) | Xeon 100 runs (`b10runs`) |
|---|---|---|---|
| **Host CPU** | AMD Ryzen 7 7730U (8 cores / 16 threads) | Intel Xeon W-2295 @ 3.00 GHz (18 cores / 36 threads) | Intel Xeon W-2295 @ 3.00 GHz (18 cores / 36 threads) |
| **Sim Timestamp** | `2026-10-22 15:45:44` | `2026-12-06 17:40:39` | `2026-12-08 13:42:37` |
| **Runs per Config** | 10 (Sim & Cluster) | 10 (Sim & Cluster) | **100** (Sim & Cluster) |
| **Docker Sim RAM Limit** | `2g` | `2g` | `4g` *(2g OOM-killed worker at 100 runs)* |
| **Table 1 Rows (Sim & Cluster)** | 100 (`n = 10..50`, 4 profiles, 5 loss rates) | 100 (`n = 10..50`, 4 profiles, 5 loss rates) | 100 (`n = 10..50`, 4 profiles, 5 loss rates) |
| **Table 2 Rows (HW Tiers)** | 15 (3 tiers x 5 scales) | 15 (3 tiers x 5 scales) | 15 (3 tiers x 5 scales) |
| **Table 3 Adversary Vectors** | **7 vectors** (adds Geofence & Multi-Sig) | 5 vectors (pre-geofence / pre-multi-sig) | 5 vectors (pre-geofence / pre-multi-sig) |

Files compared:
- **Laptop 10 runs (`main`):** `benchmark_results.csv`, `benchmark_results.json`, `cluster_benchmark_results.csv`, `cluster_benchmark_results.json`
- **Xeon 10 runs (`b10runs`):** `workstation_test/benchmark_results.csv`, `workstation_test/benchmark_results.json`, `workstation_test/cluster_benchmark_results.csv`, `workstation_test/cluster_benchmark_results.json`
- **Xeon 100 runs (`b10runs`):** `workstation_test/benchmark_results__100runs.csv`, `workstation_test/benchmark_results_100runs.json`, `workstation_test/cluster_benchmark_results_100runs.csv`, `workstation_test/cluster_benchmark_results_100runs.json`

---

## 2. Executive Summary

- **Xeon vs Laptop (Live Docker Cluster, `cluster_benchmark_results*.csv`):** Moving from 16 threads (Ryzen) to 36 CPUs (Xeon) cut mean live cluster consensus latency by **56.0%–58.5%** (`1,990.25 ms` -> `826.05 ms` on Xeon 10 / `876.65 ms` on Xeon 100; non-zero consensus `2,152.03 ms` -> `889.69 ms` / `894.54 ms`), dropped jitter (`consensus_std_ms`) by **83.4%–84.3%** (`480.05 ms` -> `75.45 ms` / `79.55 ms`), and cut `n = 50` latency by **63.0%–66.7%** (~3.0x faster).
- **Live Cluster 100 runs vs 10 runs on Xeon (`10,000` vs `1,000` live container rounds):**
  - Tightened live-cluster 95% CI half-width from **`±10.55 ms` down to `±3.95 ms`** (~2.7x narrower than Xeon 10, **~14.9x narrower** than Laptop 10's `±58.73 ms`).
  - Increased valid (`>0` accepted) live-cluster configs from **90/100 to 98/100**; on the 90 matched configs where both succeeded, Xeon 100 is slightly faster (`884.98 ms` vs `889.69 ms`, `-0.53%`) and steadier (`81.11` vs `82.38 ms` std dev).
- **Xeon vs Laptop (In-Memory Simulation):** Overall simulated consensus latency is **23.9%–26.3% faster** on the Xeon (`338.55 ms` on Laptop 10 vs `249.64 ms` on Xeon 10 and `257.71 ms` on Xeon 100; non-zero mean consensus drops from `384.72 ms` to `277.37 ms` and `265.68 ms`).
- **100 runs vs 10 runs on Xeon (Same Hardware, Same Code):**
  - Tightened the average 95% Confidence Interval half-width from **`±10.26 ms` down to `±3.79 ms`** (~2.7x narrower than Xeon 10, ~4.1x narrower than Laptop 10's `±15.49 ms`).
  - Increased configurations with >= 1 accepted run from **90/100 to 97/100** (eliminating small-sample zero-dropout bias) and lowered true non-zero mean consensus latency by **-4.21%** (`277.37 ms` -> `265.68 ms`).
  - Reduced mean Falcon-512 verify latency by **-6.52%** (`5.961 -> 5.573 ms`) and Shamir reconstruction by **-7.83%** (`0.404 -> 0.372 ms`).
  - Produced smooth Monte Carlo packet-loss curves and brought Table 2 single-process hardware numbers back down to Laptop-speed parity (`318.10 ms` vs Laptop `317.07 ms` at `n = 50` Standard Drone).

---

## 3. 3-Way In-Memory Simulation Comparison (Laptop 10 vs Xeon 10 vs Xeon 100)

### 3.1 Overall Averages Across All 100 Configurations

| Metric | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---:|---:|---:|
| **Mean Consensus (all 100 rows, incl. `0.0` fails)** | 338.550 ms | 249.636 ms | **257.713 ms** |
| **Configs with >= 1 Accepted Run** | 88 / 100 | 90 / 100 | **97 / 100** |
| **Mean Consensus (non-zero configs only)** | 384.72 ms | 277.37 ms | **265.68 ms** |
| **Mean Consensus Std Dev** | 20.168 ms | 13.544 ms | **15.430 ms** |
| **Avg 95% CI Half-Width** *(accepted >= 5)* | ±15.49 ms | ±10.26 ms | **±3.79 ms** |
| **Mean Falcon-512 Verify Latency** | 8.917 ms | 5.961 ms | **5.573 ms** |
| **Mean Shamir Reconstruct Latency** | 0.528 ms | 0.404 ms | **0.372 ms** |
| **Mean AEAD Decrypt Latency** | 0.017 ms | 0.007 ms | **0.006 ms** |
| **Mean Consensus Success Rate** | 75.60% | 76.70% | **75.66%** |

### 3.2 Scale Breakdown at `0%` Packet Loss (`mean ± 95% CI half-width` in ms)

| Profile | `n` | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---:|---:|---:|---:|
| **Dual-Threshold High-Availability** | 10 | 169.59 ± 6.53 | 125.41 ± 8.41 | 136.92 ± 3.30 |
| | 20 | 254.09 ± 8.25 | 189.03 ± 8.87 | 183.91 ± 3.18 |
| | 30 | 343.64 ± 16.48 | 235.68 ± 10.56 | 220.47 ± 3.09 |
| | 40 | 416.49 ± 11.41 | 288.57 ± 11.41 | 265.32 ± 2.84 |
| | 50 | 482.97 ± 8.49 | 340.14 ± 9.17 | 313.81 ± 2.56 |
| **Dual-Threshold Balanced** | 10 | 187.97 ± 12.94 | 132.87 ± 8.04 | 150.51 ± 2.77 |
| | 20 | 271.97 ± 11.94 | 208.29 ± 8.93 | 195.24 ± 3.42 |
| | 30 | 370.71 ± 7.09 | 274.83 ± 9.02 | 249.46 ± 2.96 |
| | 40 | 463.47 ± 13.08 | 333.16 ± 9.47 | 310.97 ± 3.02 |
| | 50 | 577.99 ± 22.54 | 400.45 ± 14.97 | 366.44 ± 2.76 |
| **Dual-Threshold Strict** | 10 | 209.40 ± 13.47 | 155.97 ± 6.39 | 156.99 ± 3.01 |
| | 20 | 309.58 ± 13.17 | 240.82 ± 5.37 | 230.77 ± 3.22 |
| | 30 | 439.16 ± 18.07 | 304.31 ± 12.06 | 292.65 ± 3.30 |
| | 40 | 564.41 ± 17.32 | 385.34 ± 13.49 | 356.81 ± 4.07 |
| | 50 | 607.04 ± 38.04 | 455.28 ± 10.67 | 419.36 ± 3.61 |
| **Legacy Baseline** | 10 | 219.18 ± 9.89 | 162.22 ± 9.41 | 168.40 ± 3.30 |
| | 20 | 327.99 ± 14.00 | 240.83 ± 7.86 | 228.45 ± 2.72 |
| | 30 | 453.16 ± 12.02 | 331.85 ± 9.76 | 303.36 ± 3.32 |
| | 40 | 572.76 ± 10.41 | 412.08 ± 6.97 | 379.83 ± 4.75 |
| | 50 | 709.08 ± 22.77 | 483.64 ± 12.95 | 450.26 ± 3.47 |

### 3.3 Mean Consensus Success Rate by Profile & Loss Rate (`n = 10..50`)

*(Shown as `Laptop 10 / Xeon 10 / Xeon 100`)*

| Profile | 0% Loss | 5% Loss | 10% Loss | 15% Loss | 20% Loss |
|---|---|---|---|---|---|
| **Dual-Threshold High-Availability** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 98.0% / 96.0% / **98.2%** | 96.0% / 92.0% / **88.0%** |
| **Dual-Threshold Balanced** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 98.0% / 100.0% / **99.2%** | 80.0% / 76.0% / **79.0%** | 32.0% / 36.0% / **29.4%** |
| **Dual-Threshold Strict** | 100.0% / 100.0% / 100.0% | 96.0% / 100.0% / **99.6%** | 74.0% / 78.0% / **68.4%** | 16.0% / 16.0% / **19.2%** | 6.0% / 2.0% / **4.2%** |
| **Legacy Baseline** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / **99.2%** | 94.0% / 92.0% / **90.2%** | 22.0% / 40.0% / **34.0%** | 0.0% / 6.0% / **4.6%** |

### 3.4 Table 2 Hardware Sensitivity (`benchmark_results*.json`)

| Swarm Config | Hardware Tier | Laptop 10 (ms) | Xeon 10 (ms) | Xeon 100 (ms) |
|---|---|---:|---:|---:|
| `n = 10 (ka=07, ks=04)` | Ultra-Constrained (Pi Zero) | 234.75 | 276.11 | **235.67** |
| | Standard Drone (Pi 4) | 117.37 | 138.05 | **117.84** |
| | High-Cap Leader (Jetson) | 58.69 | 69.03 | **58.92** |
| `n = 20 (ka=14, ks=08)` | Ultra-Constrained (Pi Zero) | 338.79 | 360.83 | **335.46** |
| | Standard Drone (Pi 4) | 169.40 | 180.41 | **167.73** |
| | High-Cap Leader (Jetson) | 84.70 | 90.21 | **83.86** |
| `n = 30 (ka=21, ks=12)` | Ultra-Constrained (Pi Zero) | 435.59 | 490.53 | **441.03** |
| | Standard Drone (Pi 4) | 217.79 | 245.27 | **220.51** |
| | High-Cap Leader (Jetson) | 108.90 | 122.63 | **110.26** |
| `n = 40 (ka=28, ks=16)` | Ultra-Constrained (Pi Zero) | 543.27 | 588.86 | **535.02** |
| | Standard Drone (Pi 4) | 271.63 | 294.43 | **267.51** |
| | High-Cap Leader (Jetson) | 135.82 | 147.22 | **133.76** |
| `n = 50 (ka=35, ks=20)` | Ultra-Constrained (Pi Zero) | 634.13 | 703.40 | **636.21** |
| | Standard Drone (Pi 4) | 317.07 | 351.70 | **318.10** |
| | High-Cap Leader (Jetson) | 158.53 | 175.85 | **159.05** |

---

## 4. Dedicated Comparison: Xeon 10 Runs vs Xeon 100 Runs (`b10runs` on Same Hardware)

Comparing `workstation_test/benchmark_results.csv` (10 runs) directly against `workstation_test/benchmark_results__100runs.csv` (100 runs) isolates the effect of scaling sample count `N = 10 -> 100` on the exact same CPU and codebase:

| Metric | Xeon 10 runs | Xeon 100 runs | Change |
|---|---:|---:|---:|
| **Raw Consensus Mean (incl. `0.0` fails)** | 249.636 ms | 257.713 ms | +3.24% *(7 fewer zero rows)* |
| **Configs with >= 1 Accepted Run** | 90 / 100 | **97 / 100** | **+7 configs** |
| **Non-Zero Consensus Mean (`runs_accepted > 0`)** | 277.37 ms | **265.68 ms** | **-4.21%** |
| **Mean Consensus Std Dev** | 13.544 ms | 15.430 ms | +13.93% *(captures true tail variance)* |
| **Avg 95% CI Half-Width** *(accepted >= 5)* | ±10.26 ms | **±3.79 ms** | **-63.1% (~2.7x tighter)** |
| **Mean Falcon-512 Verify Latency** | 5.961 ms | **5.573 ms** | **-6.52%** |
| **Mean Shamir Reconstruct Latency** | 0.404 ms | **0.372 ms** | **-7.83%** |
| **Mean AEAD Decrypt Latency** | 0.007 ms | **0.006 ms** | **-9.57%** |
| **Mean Overall Success Rate** | 76.70% | 75.66% | -1.04 pts *(smooth convergence)* |

### Per-Scale Crypto & Consensus Shift (`Xeon 10` -> `Xeon 100`)

| Scale `n` | Verify (10 -> 100) | Reconstruct (10 -> 100) | Mean Consensus, all profiles/loss (10 -> 100) |
|---:|---:|---:|---:|
| 10 | 5.858 -> 6.070 ms (+3.6%) | 0.040 -> 0.040 ms (-0.2%) | 146.85 -> 150.80 ms (+2.7%) |
| 20 | 5.974 -> 5.641 ms (-5.6%) | 0.139 -> 0.135 ms (-2.4%) | 182.72 -> 209.25 ms (+14.5%)* |
| 30 | 5.992 -> 5.446 ms (-9.1%) | 0.338 -> 0.296 ms (-12.4%) | 254.58 -> 252.04 ms (-1.0%) |
| 40 | 6.016 -> 5.395 ms (-10.3%) | 0.613 -> 0.550 ms (-10.3%) | 314.91 -> 311.47 ms (-1.1%) |
| 50 | 5.967 -> 5.312 ms (-11.0%) | 0.891 -> 0.841 ms (-5.6%) | 349.12 -> 365.00 ms (+4.5%)* |

*\*At `n = 20` and `n = 50`, Xeon 10 had `3` and `2` zero-accepted configs (`0.0 ms`) under 15%–20% loss, whereas Xeon 100 had only `0` and `1`, raising the raw row average.*

### Key Observations (10 runs vs 100 runs on Xeon)
1. **Confidence Interval Precision:** Every `0%` loss 95% CI shrinks from `±5.4–15.0 ms` down to **`±2.6–4.8 ms`**, confirming clean linear latency scaling across `n = 10..50`.
2. **Elimination of 10%-step Rounding Artifacts:** With `10` runs, extreme loss configurations (`15%–20%`) often flip between `0/10` (`0.0 ms`) and `1/10` (`10%`) by chance (causing `10` zero-accepted configs). With `100` runs, rare successes register accurately (e.g., `Legacy Baseline` at `20%` loss converges cleanly to `4.6%`, `High-Availability` to `88.0%`), leaving only `3/100` zero-accepted configs (`Dual-Threshold Strict` at `20%` loss for `n = 30, 40, 50`).
3. **Runtime Warmup & Memory Headroom (`4g` vs `2g`):** Falcon-512 verify speeds up progressively across the sweep (`6.070 -> 5.312 ms`, `-11.0%` at `n = 50`) due to Python 3.14 adaptive bytecode specialization and warmed CPU caches over 100-iteration runs, plus avoiding `2g` cgroup memory pressure (`2g` OOM-killed a worker during 100-run parallel execution, whereas `4g` completed cleanly). Table 2 single-process latencies also improved across all 15 rows on the `100`-run run (`351.70 -> 318.10 ms` at `n = 50` Standard Drone).

---

## 5. Live Multi-Container Docker Cluster Comparison (Laptop 10 vs Xeon 10 vs Xeon 100)

### 5.1 Overall Averages Across All 100 Configurations

| Metric | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---:|---:|---:|
| **Total Live Rounds (`100` configs)** | 1,000 (`10`/cfg) | 1,000 (`10`/cfg) | **10,000 (`100`/cfg)** |
| **Raw Consensus Mean (incl. `0.0` fails)** | 1,990.246 ms | 826.050 ms | **876.654 ms** (-55.95% vs Laptop) |
| **Configs with >= 1 Accepted Run** | 90 / 100 | 90 / 100 | **98 / 100** |
| **Non-Zero Consensus Mean (`accepted > 0`)** | 2,152.03 ms | 889.69 ms | **894.54 ms** (-58.43% vs Laptop) |
| **Mean Consensus Std Dev (Jitter)** | 480.045 ms | 75.454 ms | **79.545 ms** (-83.43% vs Laptop) |
| **Avg 95% CI Half-Width** *(accepted >= 5)* | ±58.73 ms | ±10.55 ms | **±3.95 ms** (~2.7x vs Xeon 10, ~14.9x vs Laptop) |
| **Mean Falcon-512 Verify Latency** | 34.013 ms | 22.801 ms | **23.907 ms** (-29.71% vs Laptop) |
| **Mean Shamir Reconstruct Latency** | 2.618 ms | 1.926 ms | **1.591 ms** (-39.23% vs Laptop, -17.39% vs Xeon 10) |
| **Mean AEAD Decrypt Latency** | 0.143 ms | 0.055 ms | **0.057 ms** (-60.14% vs Laptop) |
| **Mean Success Rate** | 75.20% | 75.50% | **76.02%** |
| **Mean Wire Command Size** | 1,970.89 B | 1,970.84 B | 1,978.38 B |
| **Mean Total Network Traffic** | 99.982 KB | 99.982 KB | 99.988 KB |

*(Note: In all three `cluster_benchmark_results*.json` files, `metadata` retains the original `runs_per_config: 1` header and a leftover `(10, 'Custom', 1)` row from the initial JSON merge; all `100` sweep rows in `cluster_benchmark_results_100runs.json` have `total_runs = 100`.)*

### 5.2 Scale Breakdown at `0%` Packet Loss (`mean ± std [95% CI ±half-width]` in ms)

| Profile | `n` | Laptop 10 runs | Xeon 10 runs | Xeon 100 runs |
|---|---:|---:|---:|---:|
| **Dual-Threshold High-Availability** | 10 | 287.22 ± 38.43 (±7.53) | 349.96 ± 54.35 (±10.65) | **332.82 ± 49.35 (±3.06)** |
| | 20 | 847.21 ± 332.11 (±46.14) | 561.42 ± 62.32 (±8.64) | **561.77 ± 64.68 (±2.83)** |
| | 30 | 1,727.47 ± 514.00 (±58.76) | 785.94 ± 74.32 (±8.41) | **813.89 ± 98.65 (±3.53)** |
| | 40 | 3,341.09 ± 929.83 (±92.40) | 1,157.66 ± 103.55 (±10.15) | **1,139.69 ± 87.09 (±2.70)** |
| | 50 | 4,845.13 ± 955.57 (±84.27) | 1,615.06 ± 92.00 (±8.06) | **1,617.42 ± 89.93 (±2.49)** |
| **Dual-Threshold Balanced** | 10 | 350.19 ± 46.97 (±9.21) | 391.75 ± 54.29 (±10.64) | **357.43 ± 51.41 (±3.19)** |
| | 20 | 883.56 ± 296.46 (±41.09) | 588.42 ± 59.00 (±8.18) | **590.95 ± 65.82 (±2.88)** |
| | 30 | 1,760.90 ± 283.02 (±32.46) | 839.13 ± 84.19 (±9.53) | **831.83 ± 84.75 (±3.03)** |
| | 40 | 3,143.17 ± 938.57 (±93.88) | 1,285.13 ± 129.30 (±12.67) | **1,211.48 ± 92.46 (±2.87)** |
| | 50 | 5,150.37 ± 854.81 (±75.53) | 1,725.86 ± 96.49 (±8.46) | **1,725.17 ± 100.28 (±2.78)** |
| **Dual-Threshold Strict** | 10 | 353.95 ± 254.73 (±49.93) | 392.01 ± 51.21 (±10.04) | **356.69 ± 48.96 (±3.03)** |
| | 20 | 926.90 ± 241.70 (±33.50) | 626.91 ± 74.49 (±10.32) | **620.31 ± 67.66 (±2.97)** |
| | 30 | 1,963.28 ± 400.33 (±45.68) | 885.25 ± 86.18 (±9.75) | **877.87 ± 83.78 (±3.00)** |
| | 40 | 3,976.85 ± 495.64 (±48.57) | 1,269.78 ± 91.57 (±8.97) | **1,289.18 ± 97.41 (±3.02)** |
| | 50 | 4,944.08 ± 680.52 (±63.73) | 1,826.87 ± 114.16 (±10.01) | **1,830.85 ± 100.24 (±2.78)** |
| **Legacy Baseline** | 10 | 411.72 ± 146.63 (±28.74) | 430.94 ± 62.00 (±12.15) | **386.80 ± 53.45 (±3.31)** |
| | 20 | 1,044.23 ± 316.33 (±43.95) | 695.95 ± 71.63 (±9.93) | **696.47 ± 76.67 (±3.36)** |
| | 30 | 2,088.90 ± 520.99 (±59.25) | 1,024.22 ± 131.65 (±14.90) | **974.06 ± 94.78 (±3.39)** |
| | 40 | 3,892.57 ± 1,077.36 (±110.08) | 1,442.35 ± 128.54 (±12.60) | **1,442.02 ± 125.22 (±3.88)** |
| | 50 | 5,782.00 ± 921.36 (±81.50) | 2,033.94 ± 101.15 (±8.87) | **2,043.18 ± 97.71 (±2.71)** |

### 5.3 Mean Live-Cluster Success Rate by Profile & Loss Rate (`n = 10..50`)

*(Shown as `Laptop 10 / Xeon 10 / Xeon 100`)*

| Profile | 0% Loss | 5% Loss | 10% Loss | 15% Loss | 20% Loss |
|---|---|---|---|---|---|
| **Dual-Threshold High-Availability** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / **98.4%** | 84.0% / 86.0% / **90.6%** |
| **Dual-Threshold Balanced** | 100.0% / 100.0% / 100.0% | 100.0% / 100.0% / 100.0% | 100.0% / 96.0% / **98.8%** | 84.0% / 86.0% / **81.0%** | 28.0% / 26.0% / **31.6%** |
| **Dual-Threshold Strict** | 100.0% / 100.0% / 100.0% | 96.0% / 100.0% / **99.2%** | 66.0% / 78.0% / **69.4%** | 22.0% / 12.0% / **17.4%** | 2.0% / 6.0% / **2.0%** |
| **Legacy Baseline** | 100.0% / 100.0% / 100.0% | 94.0% / 100.0% / **99.6%** | 90.0% / 90.0% / **92.4%** | 34.0% / 28.0% / **36.6%** | 4.0% / 2.0% / **3.4%** |

### 5.4 Dedicated Check: Xeon 10 vs Xeon 100 Live Docker Cluster (Apples-to-Apples)

When comparing raw 100-row averages, `Xeon 100` appears slightly slower (`876.65` vs `826.05 ms`), **but that is an artifact of `0.0 ms` failed rows**:
- On **Xeon 10**, **10 extreme high-loss configs** (`15%–20%` loss) got `0/10` accepted runs and logged **`0.0 ms`**.
- On **Xeon 100**, **8 of those 10 extreme configs** (`(20, Strict, 15%/20%)`, `(20, Legacy, 20%)`, `(30, Strict/Legacy, 20%)`, `(40, Legacy, 20%)`, `(50, Strict, 15%)`, `(50, Legacy, 20%)`) captured real accepted runs (`1,002.16 ms` average latency) instead of `0.0 ms`, leaving only 2 zero-rows (`n = 40, 50` Strict at `20%` loss).

Comparing **only the exact 90 matched configurations** where both `Xeon 10` and `Xeon 100` had `runs_accepted > 0`:

| Metric (90 matched configs) | Xeon 10 runs | Xeon 100 runs | Difference |
|---|---:|---:|---:|
| **Mean Consensus Latency** | 889.69 ms | **884.98 ms** | **-4.71 ms (-0.53%, slightly faster)** |
| **Mean Consensus Std Dev** | 82.38 ms | **81.11 ms** | **-1.26 ms (slightly steadier)** |
| **Mean Falcon-512 Verify** | 24.098 ms | 24.112 ms | +0.014 ms (identical) |
| **Mean Shamir Reconstruct** | 1.541 ms | 1.543 ms | +0.001 ms (identical) |
| **Head-to-Head Wins** | 44 / 90 | **46 / 90** | Dead-even hardware parity |

Together with **`±3.95 ms` avg 95% CI half-width** (vs `±10.55 ms` on Xeon 10) and **`98/100` measured configurations** (vs `90/100`), **Xeon 100 is strictly stronger** than Xeon 10.

---

## 6. Table 3 Adversary Coverage & Next Step

- **`workstation_test` (`b10runs`, 10 & 100 runs):** Evaluates the **5** original vectors (`Passive Wire Sniffing`, `Rogue Node`, `MitM Ciphertext Tampering`, `Temporal Replay`, `Forged GS Key`) — `50/50` neutralized (`100.0%`).
- **`main` (Laptop 10 runs):** Evaluates all **7** vectors (adds `6. Rogue GS Geofence Violation` and `7. Insufficient Multi-Sig`) — `70/70` neutralized (`100.0%`).
- Next step when ready to finalize: run `100` runs from **`main`** on the Xeon workstation (using `4g` or higher `--memory`) so the final dataset combines the `±3.8 ms` 95% CIs, the Xeon `n = 50` cluster performance, and all 7 Red-Team vectors.
