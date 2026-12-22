#!/usr/bin/env python3
"""
Phase 4 Comparative Baseline Benchmark Suite: Classical vs. Post-Quantum UAV Swarms.

Benchmarks on identical CPU, payloads, and consensus rules:
1. Signature Primitives (C/OpenSSL & Native liboqs C + falcon_py prototype):
   - Ed25519 (C), ECDSA-P256 (C), RSA-2048 (C), Falcon-512 (Native C),
     ML-DSA-44 (Native C), and Falcon-512 (falcon_py)
   - Keygen, Sign, Verify latencies (mean, std, 95% CI, median, IQR)
   - Public key size, signature size, classical & quantum bit-security
2. Streaming UAV AEAD Comparison:
   - ChaCha20-Poly1305 vs AES-256-GCM across 64 B, 256 B, 1024 B, 4096 B payloads
3. End-to-End Dual-Threshold Swarm Consensus & Wire Bandwidth Sweep:
   - Plugs each signer into run_decentralized_simulation (n = 10..50, Balanced profile,
     5% RF loss, 5-35 ms wave jitter) measuring consensus latency, crypto budget,
     and exact JSON-over-MQTT wire bytes + RF MTU fragment counts.

Outputs:
- baseline_comparison.json
- baseline_comparison.csv
"""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import math
import os
import platform
import secrets
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# Auto-resolve paths
script_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(script_dir, ".."))
src_path = os.path.join(script_dir, "src")
falcon_path = os.getenv("FALCON_PATH") or os.path.join(project_root, "falcon_py")

for p in (src_path, falcon_path, script_dir):
    if p not in sys.path and os.path.isdir(p):
        sys.path.insert(0, p)

from pqc_swarm.crypto.baselines import (
    ECDSAP256Signer,
    Ed25519Signer,
    FalconSigner,
    NativePQCSigner,
    RSA2048Signer,
)
from pqc_swarm.models.registry import TrustRegistry
from pqc_swarm.networking.mqtt_client import MAX_WIRE_PAYLOAD_BYTES
from pqc_swarm.nodes.drone import DroneNode
from pqc_swarm.nodes.ground_station import GroundStationNode
from pqc_swarm.sim.in_memory_sim import run_decentralized_simulation


def calc_stats(values: List[float]) -> Dict[str, float]:
    """Compute Mean, Std Dev, 95% CI, Median, and IQR."""
    if not values:
        return {
            "mean": 0.0,
            "std": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
            "ci95_half": 0.0,
            "median": 0.0,
            "iqr": 0.0,
        }
    n = len(values)
    mean_v = sum(values) / n
    variance = sum((x - mean_v) ** 2 for x in values) / (n - 1) if n > 1 else 0.0
    std_v = math.sqrt(variance)
    margin = 1.96 * (std_v / math.sqrt(n)) if n > 0 else 0.0
    sorted_v = sorted(values)
    median_v = (
        sorted_v[n // 2]
        if n % 2 != 0
        else (sorted_v[n // 2 - 1] + sorted_v[n // 2]) / 2.0
    )
    q1 = sorted_v[min(int(0.25 * n), n - 1)]
    q3 = sorted_v[min(int(0.75 * n), n - 1)]
    return {
        "mean": mean_v,
        "std": std_v,
        "ci95_low": max(0.0, mean_v - margin),
        "ci95_high": mean_v + margin,
        "ci95_half": margin,
        "median": median_v,
        "iqr": q3 - q1,
    }


def _read_cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def build_signer_specs(include_python_falcon: bool = True) -> List[Dict[str, Any]]:
    """Construct the ordered baseline signer catalog."""
    specs: List[Dict[str, Any]] = [
        {
            "id": "ed25519_c",
            "label": "Ed25519 (C)",
            "family": "Classical EdDSA",
            "backend": "OpenSSL C (cryptography)",
            "is_pqc": False,
            "classical_bits": 128,
            "quantum_bits": 0,
            "nist_level": "Broken (Shor)",
            "signer": Ed25519Signer(),
            "micro_divisor": 1,
        },
        {
            "id": "ecdsa_p256_c",
            "label": "ECDSA-P256 (C)",
            "family": "Classical ECC",
            "backend": "OpenSSL C (cryptography)",
            "is_pqc": False,
            "classical_bits": 128,
            "quantum_bits": 0,
            "nist_level": "Broken (Shor)",
            "signer": ECDSAP256Signer(),
            "micro_divisor": 1,
        },
        {
            "id": "rsa_2048_c",
            "label": "RSA-2048 (C)",
            "family": "Classical RSA",
            "backend": "OpenSSL C (cryptography)",
            "is_pqc": False,
            "classical_bits": 112,
            "quantum_bits": 0,
            "nist_level": "Broken (Shor)",
            "signer": RSA2048Signer(),
            "micro_divisor": 5,  # RSA-2048 keygen is inherently ~40-150 ms; still statistically tight
        },
        {
            "id": "falcon_512_c",
            "label": "Falcon-512 (Native C)",
            "family": "PQC NTRU Lattice",
            "backend": "liboqs C (AVX2/PQClean)",
            "is_pqc": True,
            "classical_bits": 128,
            "quantum_bits": 114,
            "nist_level": "NIST Level 1",
            "signer": NativePQCSigner("Falcon-512"),
            "micro_divisor": 1,
        },
        {
            "id": "ml_dsa_44_c",
            "label": "ML-DSA-44 (Native C)",
            "family": "PQC Module-LWE",
            "backend": "liboqs C (AVX2/mldsa-native)",
            "is_pqc": True,
            "classical_bits": 128,
            "quantum_bits": 128,
            "nist_level": "NIST Level 2",
            "signer": NativePQCSigner("ML-DSA-44"),
            "micro_divisor": 1,
        },
    ]
    if include_python_falcon:
        specs.append(
            {
                "id": "falcon_512_py",
                "label": "Falcon-512 (falcon_py)",
                "family": "PQC NTRU Lattice (Prototype)",
                "backend": "Pure Python (falcon_py)",
                "is_pqc": True,
                "classical_bits": 128,
                "quantum_bits": 114,
                "nist_level": "NIST Level 1",
                "signer": FalconSigner(512),
                "micro_divisor": 5,
            }
        )
    return specs


def benchmark_signature_primitives(
    specs: List[Dict[str, Any]], micro_runs: int
) -> List[Dict[str, Any]]:
    """Experiment 1: Microbenchmark keygen, sign, verify, and byte sizes."""
    print("\n" + "=" * 88)
    print("🔬 EXPERIMENT 1: CRYPTOGRAPHIC SIGNATURE MICROBENCHMARKS (C-to-C + Prototype)")
    print("=" * 88)
    msg = b'{"action":"NAVIGATE_WAYPOINT","lat":35.15,"lon":78.15,"alt":120,"ts":1700000000}'
    results: List[Dict[str, Any]] = []

    for spec in specs:
        signer = spec["signer"]
        iters = max(20, micro_runs // spec["micro_divisor"])
        keygen_iters = max(15, iters // 2 if spec["id"] in ("rsa_2048_c", "falcon_512_py") else iters)

        # Warmup
        for _ in range(3):
            sk_w, pk_w = signer.keygen()
            sig_w = signer.sign(sk_w, msg)
            if not signer.verify(pk_w, msg, sig_w):
                raise RuntimeError(f"Warmup verify failed for {spec['label']}")

        keygen_ms: List[float] = []
        sign_ms: List[float] = []
        verify_ms: List[float] = []
        sig_sizes: List[int] = []
        pk_size = 0
        sk_size = 0

        for _ in range(keygen_iters):
            t0 = time.perf_counter()
            sk, pk = signer.keygen()
            keygen_ms.append((time.perf_counter() - t0) * 1000.0)
            pk_size = len(pk)
            sk_size = len(sk)

        sk, pk = signer.keygen()
        for _ in range(iters):
            t0 = time.perf_counter()
            sig = signer.sign(sk, msg)
            sign_ms.append((time.perf_counter() - t0) * 1000.0)
            sig_sizes.append(len(sig))

            t1 = time.perf_counter()
            ok = signer.verify(pk, msg, sig)
            verify_ms.append((time.perf_counter() - t1) * 1000.0)
            if not ok:
                raise RuntimeError(f"Signature verification failed for {spec['label']}")

        kg_s = calc_stats(keygen_ms)
        sg_s = calc_stats(sign_ms)
        vf_s = calc_stats(verify_ms)
        sig_mean_bytes = sum(sig_sizes) / len(sig_sizes)
        sig_max_bytes = max(sig_sizes)

        row = {
            "id": spec["id"],
            "label": spec["label"],
            "family": spec["family"],
            "backend": spec["backend"],
            "is_pqc": spec["is_pqc"],
            "classical_bits": spec["classical_bits"],
            "quantum_bits": spec["quantum_bits"],
            "nist_level": spec["nist_level"],
            "iterations": iters,
            "keygen_iterations": keygen_iters,
            "pk_bytes": pk_size,
            "sk_bytes": sk_size,
            "sig_bytes_mean": round(sig_mean_bytes, 2),
            "sig_bytes_max": sig_max_bytes,
            "combined_wire_bytes": round(pk_size + sig_mean_bytes, 2),
            "keygen_ms": kg_s,
            "sign_ms": sg_s,
            "verify_ms": vf_s,
        }
        results.append(row)
        print(
            f"{spec['label']:24s} | Keygen: {kg_s['mean']:8.3f} ms | "
            f"Sign: {sg_s['mean']:7.3f} ms | Verify: {vf_s['mean']:7.3f} ms | "
            f"PK: {pk_size:4d} B | Sig: {sig_mean_bytes:6.1f} B | {spec['nist_level']}"
        )

    return results


def benchmark_aead_ciphers(runs_per_size: int) -> List[Dict[str, Any]]:
    """Experiment 2: ChaCha20-Poly1305 vs AES-256-GCM across UAV payload sizes."""
    print("\n" + "=" * 88)
    print("🔐 EXPERIMENT 2: AEAD STREAMING BENCHMARK (ChaCha20-Poly1305 vs AES-256-GCM)")
    print("=" * 88)
    key = secrets.token_bytes(32)
    aad = b"swarm_command_aad"
    payload_sizes = [64, 256, 1024, 4096]
    ciphers = [
        ("ChaCha20-Poly1305", ChaCha20Poly1305(key)),
        ("AES-256-GCM", AESGCM(key)),
    ]
    iters = max(200, runs_per_size * 5)
    rows: List[Dict[str, Any]] = []

    for sz in payload_sizes:
        pt = secrets.token_bytes(sz)
        for cname, cipher in ciphers:
            # Warmup
            n0 = secrets.token_bytes(12)
            ct0 = cipher.encrypt(n0, pt, aad)
            cipher.decrypt(n0, ct0, aad)

            enc_us: List[float] = []
            dec_us: List[float] = []
            for _ in range(iters):
                nonce = secrets.token_bytes(12)
                t0 = time.perf_counter()
                ct = cipher.encrypt(nonce, pt, aad)
                enc_us.append((time.perf_counter() - t0) * 1e6)

                t1 = time.perf_counter()
                out = cipher.decrypt(nonce, ct, aad)
                dec_us.append((time.perf_counter() - t1) * 1e6)
                if len(out) != sz:
                    raise RuntimeError("AEAD roundtrip length mismatch")

            enc_s = calc_stats(enc_us)
            dec_s = calc_stats(dec_us)
            enc_mbps = (sz / (enc_s["mean"] / 1e6)) / (1024.0 * 1024.0) if enc_s["mean"] > 0 else 0.0
            dec_mbps = (sz / (dec_s["mean"] / 1e6)) / (1024.0 * 1024.0) if dec_s["mean"] > 0 else 0.0
            row = {
                "cipher": cname,
                "payload_bytes": sz,
                "iterations": iters,
                "encrypt_us": enc_s,
                "decrypt_us": dec_s,
                "encrypt_mbps": round(enc_mbps, 2),
                "decrypt_mbps": round(dec_mbps, 2),
            }
            rows.append(row)
            print(
                f"{cname:20s} | {sz:4d} B | Enc: {enc_s['mean']:6.2f} us ({enc_mbps:6.1f} MB/s) | "
                f"Dec: {dec_s['mean']:6.2f} us ({dec_mbps:6.1f} MB/s)"
            )
    return rows


def _create_swarm_for_signer(n: int, signer: Any) -> Tuple[GroundStationNode, List[DroneNode], float]:
    """Bootstrap GroundStationNode + n DroneNodes with a shared TrustRegistry."""
    t0 = time.perf_counter()
    reg = TrustRegistry()
    gs = GroundStationNode(signer=signer)
    reg.set_gs_public_key(gs.public_key)
    drones: List[DroneNode] = []
    for i in range(n):
        d = DroneNode(
            drone_id=f"DRONE_{i + 1}",
            share=(i + 1, 1),
            threshold=3,
            trust_registry=reg,
            signer=signer,
        )
        reg.register_drone(d.drone_id, d.public_key)
        drones.append(d)
    boot_ms = (time.perf_counter() - t0) * 1000.0
    return gs, drones, boot_ms


def benchmark_swarm_consensus(
    specs: List[Dict[str, Any]],
    scales: List[int],
    swarm_runs: int,
    loss_rate: float = 0.05,
) -> List[Dict[str, Any]]:
    """Experiment 3: End-to-end dual-threshold consensus & wire accounting across scales."""
    print("\n" + "=" * 88)
    print(
        f"🚁 EXPERIMENT 3: END-TO-END SWARM CONSENSUS & BANDWIDTH SWEEP "
        f"(Balanced profile, loss={int(loss_rate * 100)}%, {swarm_runs} rounds/scale)"
    )
    print("=" * 88)
    rows: List[Dict[str, Any]] = []

    for spec in specs:
        signer = spec["signer"]
        for n in scales:
            ka = max(2, int(round(n * 0.70)))
            ks = max(2, int(round(n * 0.40)))
            gs, drones, boot_ms = _create_swarm_for_signer(n, signer)

            # Cap falcon_py high-scale runs slightly only if user requests large swarm_runs? No, keep uniform!
            consensus_ms_list: List[float] = []
            crypto_ms_list: List[float] = []
            gs_sign_ms_list: List[float] = []
            drone_verify_ms_list: List[float] = []
            peer_verify_ms_list: List[float] = []
            reconstruct_ms_list: List[float] = []
            decrypt_ms_list: List[float] = []
            wire_cmd_list: List[int] = []
            wire_app_list: List[int] = []
            wire_share_list: List[int] = []
            wire_total_list: List[int] = []
            accepted = 0

            for _ in range(swarm_runs):
                res = run_decentralized_simulation(
                    n=n,
                    ka=ka,
                    ks=ks,
                    loss_rate=loss_rate,
                    min_jitter_ms=5.0,
                    max_jitter_ms=35.0,
                    profile_name="Dual-Threshold Balanced",
                    cached_drones=drones,
                    cached_gs=gs,
                    signer=signer,
                )
                if res["success"]:
                    accepted += 1
                    c_ms = res["consensus_time_avg"] * 1000.0
                    consensus_ms_list.append(c_ms)
                    gs_s_ms = res["gs_sign"] * 1000.0
                    dv_ms = res["drone_verify_avg"] * 1000.0
                    da_ms = res["drone_approve_avg"] * 1000.0
                    pv_ms = res["peer_verify_avg"] * 1000.0
                    rec_ms = res["reconstruct_avg"] * 1000.0
                    dec_ms = res["decrypt_avg"] * 1000.0
                    crypto_only = gs_s_ms + dv_ms + da_ms + pv_ms * (ka + ks) + rec_ms + dec_ms

                    crypto_ms_list.append(crypto_only)
                    gs_sign_ms_list.append(gs_s_ms)
                    drone_verify_ms_list.append(dv_ms)
                    peer_verify_ms_list.append(pv_ms)
                    reconstruct_ms_list.append(rec_ms)
                    decrypt_ms_list.append(dec_ms)
                    wire_cmd_list.append(int(res["wire_command_bytes"]))
                    wire_app_list.append(int(res["wire_approval_bytes"]))
                    wire_share_list.append(int(res["wire_share_bytes"]))
                    wire_total_list.append(int(res["total_wire_bytes"]))

            c_stats = calc_stats(consensus_ms_list)
            cr_stats = calc_stats(crypto_ms_list)
            cmd_bytes = int(round(sum(wire_cmd_list) / len(wire_cmd_list))) if wire_cmd_list else 0
            app_bytes = int(round(sum(wire_app_list) / len(wire_app_list))) if wire_app_list else 0
            share_bytes = int(round(sum(wire_share_list) / len(wire_share_list))) if wire_share_list else 0
            tot_bytes = int(round(sum(wire_total_list) / len(wire_total_list))) if wire_total_list else 0
            max_single_pkt = max(cmd_bytes, app_bytes, share_bytes)

            row = {
                "signer_id": spec["id"],
                "signer_label": spec["label"],
                "is_pqc": spec["is_pqc"],
                "n": n,
                "ka": ka,
                "ks": ks,
                "loss_rate": loss_rate,
                "rounds": swarm_runs,
                "success_rate_pct": round((accepted / swarm_runs) * 100.0, 2),
                "boot_keygen_ms": round(boot_ms, 2),
                "consensus_ms": c_stats,
                "crypto_budget_ms": cr_stats,
                "rf_propagation_ms_est": round(max(0.0, c_stats["mean"] - cr_stats["mean"]), 3),
                "gs_sign_ms": round(calc_stats(gs_sign_ms_list)["mean"], 4),
                "drone_verify_ms": round(calc_stats(drone_verify_ms_list)["mean"], 4),
                "peer_verify_ms": round(calc_stats(peer_verify_ms_list)["mean"], 4),
                "reconstruct_ms": round(calc_stats(reconstruct_ms_list)["mean"], 4),
                "decrypt_ms": round(calc_stats(decrypt_ms_list)["mean"], 4),
                "wire_command_bytes": cmd_bytes,
                "wire_approval_bytes": app_bytes,
                "wire_share_bytes": share_bytes,
                "total_wire_bytes": tot_bytes,
                "total_wire_kb": round(tot_bytes / 1024.0, 2),
                "lora_255b_frags_per_cmd": math.ceil(cmd_bytes / 255.0) if cmd_bytes else 0,
                "fits_1500b_wifi_mtu": max_single_pkt <= 1500,
                "fits_mqtt_128kb_cap": max_single_pkt <= MAX_WIRE_PAYLOAD_BYTES,
            }
            rows.append(row)
            print(
                f"{spec['label']:24s} | n={n:2d} | Ok={row['success_rate_pct']:5.1f}% | "
                f"Consensus={c_stats['mean']:6.2f} ms (Crypto={cr_stats['mean']:6.2f} ms) | "
                f"Cmd={cmd_bytes:4d}B App={app_bytes:4d}B | Wire={row['total_wire_kb']:7.1f} KB"
            )
    return rows


ARCHITECTURE_COMPARISON = [
    {
        "architecture": "Centralized PKI (Classical ECC)",
        "coord_topology": "Single Ground Station / Broker",
        "single_point_of_failure": "Yes (GS / Root Key)",
        "quantum_resistance": "No (Shor breaks ECDSA/ECDH)",
        "packet_loss_decoupling": "No (No threshold shares)",
        "geofence_multi_op_safety": "GS-only trust",
        "zero_rekey_churn": "No (Group rekey needed)",
    },
    {
        "architecture": "Classical Multi-Sig Swarm (ECDSA / Ed25519)",
        "coord_topology": "Distributed Peer Approvals",
        "single_point_of_failure": "Mitigated (t-of-n approvals)",
        "quantum_resistance": "No (0-bit PQ security)",
        "packet_loss_decoupling": "Limited (Fixed threshold t)",
        "geofence_multi_op_safety": "Optional",
        "zero_rekey_churn": "Partial (No SSS share interpolation)",
    },
    {
        "architecture": "Byzantine BFT Swarm (Classical PBFT)",
        "coord_topology": "All-to-All 3-Phase Quorum",
        "single_point_of_failure": "No (f < n/3)",
        "quantum_resistance": "No (Classical MAC/ECDSA)",
        "packet_loss_decoupling": "Poor under >=15% RF loss",
        "geofence_multi_op_safety": "Application-defined",
        "zero_rekey_churn": "No (View-change re-config)",
    },
    {
        "architecture": "Proposed Dual-Threshold PQC Swarm (Falcon-512 + GF(2^521-1) SSS)",
        "coord_topology": "Decentralized MQTT Mesh (Peer-to-Peer)",
        "single_point_of_failure": "No (Decoupled ka / ks + m-of-n GS)",
        "quantum_resistance": "Yes (NIST Level 1 Falcon-512 + ChaCha20)",
        "packet_loss_decoupling": "Yes (ka-ks gap sustains 15-20% loss)",
        "geofence_multi_op_safety": "Signed AAD Geofence + m-of-n Multi-Op",
        "zero_rekey_churn": "Yes (f(n_new) + signed RevocationNotice + RTL)",
    },
]


def export_csv(csv_path: str, sig_rows: List[Dict[str, Any]], aead_rows: List[Dict[str, Any]], swarm_rows: List[Dict[str, Any]]) -> None:
    """Write unified flat CSV summary of all baseline experiments."""
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "Section", "Scheme", "Parameter_or_Scale", "Metric_1_Mean",
            "Metric_2_Mean", "Metric_3_Mean", "Payload_or_Wire_Bytes",
            "Extra_Bytes_or_Throughput", "Security_or_Notes",
        ])
        for r in sig_rows:
            writer.writerow([
                "Signature_Primitive", r["label"], f"iters={r['iterations']}",
                round(r["keygen_ms"]["mean"], 4), round(r["sign_ms"]["mean"], 4),
                round(r["verify_ms"]["mean"], 4), r["pk_bytes"],
                r["sig_bytes_mean"], f"quantum_bits={r['quantum_bits']} ({r['nist_level']})",
            ])
        for r in aead_rows:
            writer.writerow([
                "AEAD_Stream", r["cipher"], f"bytes={r['payload_bytes']}",
                round(r["encrypt_us"]["mean"], 3), round(r["decrypt_us"]["mean"], 3),
                r["encrypt_mbps"], r["payload_bytes"],
                r["decrypt_mbps"], "encrypt_us / decrypt_us / MBps",
            ])
        for r in swarm_rows:
            writer.writerow([
                "Swarm_Consensus", r["signer_label"], f"n={r['n']}",
                round(r["consensus_ms"]["mean"], 3), round(r["crypto_budget_ms"]["mean"], 3),
                r["rf_propagation_ms_est"], r["wire_command_bytes"],
                r["total_wire_bytes"], f"ok={r['success_rate_pct']}% wifi_mtu={r['fits_1500b_wifi_mtu']}",
            ])


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Classical vs. PQC Baseline Comparison Suite")
    parser.add_argument("--micro-runs", type=int, default=200, help="Iterations per primitive microbenchmark")
    parser.add_argument("--swarm-runs", type=int, default=10, help="Rounds per swarm scale n")
    parser.add_argument("--scales", type=str, default="10,20,30,40,50", help="Comma-separated swarm sizes")
    parser.add_argument("--no-python-falcon", action="store_true", help="Skip pure-Python falcon_py baseline")
    parser.add_argument("--output-json", type=str, default=os.path.join(project_root, "baseline_comparison.json"))
    parser.add_argument("--output-csv", type=str, default=os.path.join(project_root, "baseline_comparison.csv"))
    args = parser.parse_args()

    scales = [int(x.strip()) for x in args.scales.split(",") if x.strip()]
    specs = build_signer_specs(include_python_falcon=not args.no_python_falcon)

    sig_results = benchmark_signature_primitives(specs, micro_runs=args.micro_runs)
    aead_results = benchmark_aead_ciphers(runs_per_size=args.micro_runs)
    swarm_results = benchmark_swarm_consensus(specs, scales=scales, swarm_runs=args.swarm_runs)

    report = {
        "metadata": {
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "cpu_model": _read_cpu_model(),
            "cpu_cores": os.cpu_count(),
            "python_version": platform.python_version(),
            "micro_runs": args.micro_runs,
            "swarm_runs": args.swarm_runs,
            "scales": scales,
            "profile": "Dual-Threshold Balanced (ka=0.70n, ks=0.40n)",
            "loss_rate": 0.05,
            "jitter_ms": [5.0, 35.0],
        },
        "signature_primitives": sig_results,
        "aead_comparison": aead_results,
        "swarm_consensus_comparison": swarm_results,
        "architecture_comparison": ARCHITECTURE_COMPARISON,
    }

    with open(args.output_json, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    export_csv(args.output_csv, sig_results, aead_results, swarm_results)

    print("\n" + "=" * 88)
    print("✅ Classical vs. PQC Baseline Suite Complete!")
    print(f"   JSON: {args.output_json}")
    print(f"   CSV:  {args.output_csv}")
    print("=" * 88)


if __name__ == "__main__":
    main()
