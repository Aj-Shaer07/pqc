#!/usr/bin/env python3
"""Reproducible numerical verification for Phase 4 theoretical analysis.

Validates:
  1. Falcon-512 & Falcon-1024 BKZ-2.0 Core-SVP classical/quantum bit-security
     using the repository's own estimator (`falcon_py/scripts/parameters.py`).
  2. Analytical 3-wave dual-threshold survival probability vs. empirical
     Xeon 100-run simulation results (`benchmark_results_full _100.csv`).
  3. Byzantine subset-retry combinatorics against `max_attempts = 64`.
  4. Analytical wire-traffic scaling formula vs. `baseline_comparison_xeon.json`.
  5. Shamir information-theoretic threshold bounds over GF(2^521 - 1).
"""

import csv
import json
import math
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "falcon_py", "scripts"))


def binom_ge(trials: int, k: int, p_drop: float) -> float:
    q = 1.0 - p_drop
    if k <= 0:
        return 1.0
    if k > trials:
        return 0.0
    return sum(math.comb(trials, i) * (q ** i) * (p_drop ** (trials - i)) for i in range(k, trials + 1))


def analytic_round_survival(n: int, ka: int, ks: int, p_drop: float) -> float:
    """Mean-field 3-wave survival probability matching `in_memory_sim.py`."""
    q = 1.0 - p_drop
    total = 0.0
    for r in range(ka, n + 1):
        pr_r = math.comb(n, r) * (q ** r) * (p_drop ** (n - r))
        p_d_auth = binom_ge(r - 1, ka - 1, p_drop)
        p_round_given_r = 0.0
        for s in range(ks, r + 1):
            pr_s = math.comb(r, s) * (p_d_auth ** s) * ((1.0 - p_d_auth) ** (r - s))
            if pr_s < 1e-12:
                continue
            p_ex = binom_ge(s - 1, ks - 1, p_drop)
            p_round_given_r += pr_s * binom_ge(s, ks, 1.0 - p_ex)
        total += pr_r * p_round_given_r
    return total


def section_coresvp() -> None:
    import parameters  # type: ignore

    print("=== 1. Falcon BKZ-2.0 Core-SVP Hardness (falcon_py/scripts/parameters.py) ===")
    for deg in (512, 1024):
        fp = parameters.Falcon[deg]
        print(
            f"Falcon-{deg}: q={fp.q}, sigma={fp.sigma:.2f}, beta_floor={fp.max_sig_norm}, "
            f"sig_max={fp.sig_bytesize} B | "
            f"KeyRec BKZ={fp.keyrec_blocksize} (opt {fp.keyrec_blocksize_opt}) -> "
            f"C={fp.keyrec_coresvp_c} ({fp.keyrec_coresvp_opt_c}), "
            f"Q={fp.keyrec_coresvp_q} ({fp.keyrec_coresvp_opt_q}) | "
            f"Forgery BKZ={fp.forgery_blocksize} (opt {fp.forgery_blocksize_opt}) -> "
            f"C={fp.forgery_coresvp_c} ({fp.forgery_coresvp_opt_c}), "
            f"Q={fp.forgery_coresvp_q} ({fp.forgery_coresvp_opt_q})"
        )


def section_survival() -> None:
    print("\n=== 2. Dual-Threshold 3-Wave Survival Model vs. Xeon 100-Run Empirical ===")
    csv_path = os.path.join(REPO_ROOT, "workstation_test", "benchmark_results_full _100.csv")
    if not os.path.exists(csv_path):
        print(f"Skipping: {csv_path} not found.")
        return

    emp = {}
    with open(csv_path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            key = (row["profile_name"], int(row["swarm_size_n"]), round(float(row["loss_rate"]), 2))
            emp[key] = float(row["success_rate_percent"])

    profiles = [
        ("Dual-Threshold High-Availability", 0.60, 0.30),
        ("Dual-Threshold Balanced", 0.70, 0.40),
        ("Dual-Threshold Strict", 0.80, 0.50),
        ("Legacy Baseline", 0.70, 0.70),
    ]
    all_errs = []
    for pname, fa, fs in profiles:
        print(f"\nProfile: {pname} (ka={fa:.2f}n, ks={fs:.2f}n)")
        for p in (0.00, 0.05, 0.10, 0.15, 0.20):
            ev = [emp[(pname, n, p)] for n in (10, 20, 30, 40, 50)]
            av = [100.0 * analytic_round_survival(n, round(n * fa), round(n * fs), p) for n in (10, 20, 30, 40, 50)]
            errs = [abs(a - b) for a, b in zip(ev, av)]
            all_errs.extend(errs)
            print(
                f"  p={p:.2f}: Emp={sum(ev)/5:5.1f}% | Analytic={sum(av)/5:5.1f}% "
                f"| MAE={sum(errs)/5:4.2f} pp"
            )
    print(f"\nOverall MAE across 100 configs (10,000 rounds): {sum(all_errs)/len(all_errs):.2f} pp")
    print(f"Max absolute error (single config):             {max(all_errs):.2f} pp")


def section_byzantine_retry() -> None:
    print("\n=== 3. Byzantine Subset-Retry Combinatorics vs max_attempts=64 ===")
    for n, ka, ks in [(5, 3, 3), (10, 7, 4), (20, 14, 8), (30, 21, 12), (50, 35, 20)]:
        m1, m2 = ks + 1, ks + 2
        c1, w1 = math.comb(m1, ks), math.comb(m1 - 1, ks - 1)
        c2, w2 = math.comb(m2, ks), math.comb(m2 - 1, ks - 1)
        ok1 = "PASS" if w1 < 64 else "MISS"
        ok2 = "PASS" if w2 < 64 else "MISS"
        print(
            f"n={n:2d} (ka={ka:2d}, ks={ks:2d}): "
            f"|S|=ks+1: C={c1:3d}, idx0-wait={w1:3d} [{ok1}] | "
            f"|S|=ks+2: C={c2:4d}, idx0-wait={w2:4d} [{ok2}] | "
            f"C(ka,ks)={math.comb(ka, ks):.3e}"
        )


def section_wire_formula() -> None:
    print("\n=== 4. Closed-Form Wire Traffic vs. baseline_comparison_xeon.json (loss=5%) ===")
    json_path = os.path.join(REPO_ROOT, "workstation_test", "baseline_comparison_xeon.json")
    if not os.path.exists(json_path):
        print(f"Skipping: {json_path} not found.")
        return

    data = json.load(open(json_path, encoding="utf-8"))
    for row in data["swarm_consensus_comparison"]:
        if row["signer_id"] in ("falcon_512_c", "mldsa44_c", "ml_dsa_44_c", "ed25519_c", "ecdsa_p256_c", "rsa_2048_c") and row["n"] in (10, 50):
            n = row["n"]
            p = row["loss_rate"]
            cmd_b = row["wire_command_bytes"]
            app_b = row["wire_approval_bytes"]
            shr_b = row["wire_share_bytes"]
            # Analytical expected wire bytes transmitted before link drops
            # E[r] = n*(1-p); E[s] ≈ n*(1-p) for small p when ka <= 0.7n
            pred_max = n * cmd_b + n * (n - 1) * (app_b + shr_b)
            pred_exp = n * cmd_b + (n * (1.0 - p)) * (n - 1) * (app_b + shr_b)
            actual = row["total_wire_bytes"]
            rel = 100.0 * (actual - pred_exp) / actual
            print(
                f"{row['signer_id']:13s} n={n:2d}: actual={actual/1024:8.1f} KiB | "
                f"E[wire]={pred_exp/1024:8.1f} KiB ({rel:+5.1f}%) | "
                f"worst(p=0)={pred_max/1024:8.1f} KiB"
            )


def section_sss_bounds() -> None:
    print("\n=== 5. Shamir Finite-Field Entropy & Secret Space ===")
    p_exp = 521
    k_bits = 256
    print(f"Field prime p = 2^{p_exp} - 1 (~{p_exp} bits)")
    print(f"Mission key |K_mission| = {k_bits} bits (fits strictly inside [0, p-1], 265 bits spare)")
    print(f"Lagrange guessing probability with c < ks shares: 1 / p = 2^(-{p_exp}) (uniform over F_p)")
    print(f"Restricted to 256-bit key space: 2^(-{k_bits}) (information-theoretically independent)")


if __name__ == "__main__":
    section_coresvp()
    section_survival()
    section_byzantine_retry()
    section_wire_formula()
    section_sss_bounds()
