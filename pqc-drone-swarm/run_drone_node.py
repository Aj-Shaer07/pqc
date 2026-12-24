#!/usr/bin/env python3
"""Autonomous Drone Container Daemon with MQTT P2P Gossip."""

import json
import logging
import os
import secrets
import signal
import sys
import threading
import time
from typing import Dict, Any

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("DroneDaemon")

from pqc_swarm import (
    DroneNode,
    TrustRegistry,
    CommandMessage,
    ApprovalMessage,
    ShareMessage,
    RevocationNotice,
    HeartbeatMessage,
    derive_drone_link_key,
    compute_gs_key_proof,
    verify_gs_key_proof,
)
from pqc_swarm.networking import (
    SwarmMQTTTransport,
    TOPIC_COMMANDS,
    TOPIC_APPROVALS,
    TOPIC_SHARES,
    TOPIC_REGISTRY,
    TOPIC_TELEMETRY,
)

running = True


def signal_handler(sig, frame):
    global running
    logger.info("Termination signal received. Shutting down drone daemon...")
    running = False


signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)


def main():
    broker_host = os.getenv("MQTT_BROKER", "localhost")
    broker_port = int(os.getenv("MQTT_PORT", "1883"))
    threshold = int(os.getenv("THRESHOLD", "3"))
    approval_threshold = int(os.getenv("SWARM_KA", os.getenv("THRESHOLD", "3")))
    reconstruct_threshold = int(os.getenv("SWARM_KS", os.getenv("THRESHOLD", "3")))
    packet_loss_rate = float(os.getenv("PACKET_LOSS", "0.0"))

    # Extract unique Drone ID from container hostname or env
    hostname = os.getenv("HOSTNAME", "node")[:8]
    drone_id = os.getenv("DRONE_ID", f"DRONE_{hostname}")

    loss_str = f" | Loss: {int(packet_loss_rate*100)}%" if packet_loss_rate > 0.0 else ""
    logger.info(f"🚀 Initializing Autonomous Drone Node: {drone_id} (ka={approval_threshold}, ks={reconstruct_threshold}{loss_str})")

    trust_registry = TrustRegistry()
    
    mesh_key_hex = os.getenv("SWARM_MESH_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    mesh_key = bytes.fromhex(mesh_key_hex) if mesh_key_hex else None
    provision_secret_hex = os.getenv("SWARM_PROVISION_SECRET", "9f8e7d6c5b4a392817161514131211100f0e0d0c0b0a09080706050403020100")
    provision_secret = bytes.fromhex(provision_secret_hex)
    link_key = derive_drone_link_key(provision_secret, drone_id)
    if mesh_key:
        logger.info(f"[{drone_id}] 🔐 Swarm Broadcast Mesh Key + Pairwise Link Key configured.")

    freshness_window = float(os.getenv("FRESHNESS_WINDOW", "30.0"))
    share_assigned = threading.Event()

    # Autonomous geofence safety boundary
    lat_min = float(os.getenv("GEOFENCE_LAT_MIN", "34.0"))
    lat_max = float(os.getenv("GEOFENCE_LAT_MAX", "36.0"))
    lon_min = float(os.getenv("GEOFENCE_LON_MIN", "77.0"))
    lon_max = float(os.getenv("GEOFENCE_LON_MAX", "79.0"))
    alt_max = float(os.getenv("GEOFENCE_ALT_MAX", "150.0"))
    geofence_bounds: Dict[str, float] = {
        "lat_min": lat_min, "lat_max": lat_max,
        "lon_min": lon_min, "lon_max": lon_max,
        "alt_max_m": alt_max,
    }
    max_radius_env = os.getenv("GEOFENCE_MAX_RADIUS_M")
    home_lat_env = os.getenv("GEOFENCE_HOME_LAT")
    home_lon_env = os.getenv("GEOFENCE_HOME_LON")
    if max_radius_env and home_lat_env and home_lon_env:
        geofence_bounds["max_radius_meters"] = float(max_radius_env)
        geofence_bounds["home_lat"] = float(home_lat_env)
        geofence_bounds["home_lon"] = float(home_lon_env)

    # Initialize Drone with dummy share initially; encrypted share provided via GS registry
    node_index = abs(hash(drone_id)) % 1000 + 1
    drone = DroneNode(
        drone_id=drone_id,
        share=(node_index, 0),
        threshold=reconstruct_threshold,
        approval_threshold=approval_threshold,
        reconstruct_threshold=reconstruct_threshold,
        trust_registry=trust_registry,
        mesh_key=mesh_key,
        freshness_window_sec=freshness_window,
        geofence_bounds=geofence_bounds,
        link_key=link_key,
    )

    transport = SwarmMQTTTransport(
        client_id=f"{drone_id}_{secrets.token_hex(4)}",
        broker_host=broker_host,
        broker_port=broker_port,
    )

    # 1. Handle Registry: Authenticated GS key pinning, encrypted shares, and revocations/rekey
    def on_registry_received(topic: str, data: Dict[str, Any]):
        # Ground Station announcing its public key (authenticated & pinned)
        if "gs_public_key_hex" in data:
            try:
                gs_pk = bytes.fromhex(data["gs_public_key_hex"])
                proof = data.get("gs_key_proof", "")
                if verify_gs_key_proof(provision_secret, gs_pk, proof):
                    is_change = trust_registry.gs_public_key != gs_pk
                    trust_registry.set_gs_public_key(gs_pk)
                    if is_change:
                        logger.info(f"[{drone_id}] 🔑 Installed & pinned authenticated Ground Station Public Key.")
                else:
                    logger.warning(f"[{drone_id}] 🛡️ Rejected unauthenticated GS public key update.")
                    transport.publish(TOPIC_TELEMETRY, {
                        "drone_id": drone_id,
                        "event": "SECURITY_ALERT",
                        "alert_type": "ROGUE_GS_KEY_OVERWRITE",
                        "reason": "Unauthenticated GS key announcement rejected by pin guard",
                        "timestamp": time.time(),
                    })
            except Exception:
                pass

        # Multi-operator GS keys (authenticated)
        if "gs_operators" in data:
            try:
                op_canonical = json.dumps(data["gs_operators"], sort_keys=True).encode("utf-8")
                if not verify_gs_key_proof(provision_secret, op_canonical, data.get("gs_operators_proof", "")):
                    logger.warning(f"[{drone_id}] 🛡️ Rejected unauthenticated GS operator key update.")
                    return
                for op_id, op_pk_hex in data["gs_operators"].items():
                    trust_registry.register_gs_operator(op_id, bytes.fromhex(op_pk_hex))
                min_sigs = int(data.get("min_gs_signatures", 1))
                trust_registry.set_min_gs_signatures(min_sigs)
                logger.info(f"[{drone_id}] 🔑 Synchronized {len(data['gs_operators'])} authenticated GS operator key(s) (min_required={min_sigs}).")
            except Exception:
                pass

        # Signed RevocationNotice + post-revocation ChaCha20-Poly1305 mesh rekeying
        if "revocation_notice" in data:
            try:
                notice = RevocationNotice.from_dict(data["revocation_notice"])
                rev_ok, _ = drone.process_revocation_notice(notice)
                if rev_ok:
                    logger.warning(f"[{drone_id}] 🚫 REVOCATION ACCEPTED: {notice.drone_id} ejected ({notice.reason})")
                    transport.publish(TOPIC_TELEMETRY, {
                        "drone_id": drone_id,
                        "event": "SECURITY_ALERT",
                        "alert_type": "NODE_REVOKED",
                        "revoked_drone": notice.drone_id,
                        "reason": notice.reason,
                        "timestamp": time.time(),
                    })
                    if drone.last_mesh_rekeyed:
                        logger.info(f"[{drone_id}] 🔑 Rotated SWARM_MESH_KEY via pairwise ChaCha20-Poly1305 envelope.")
                        transport.publish(TOPIC_TELEMETRY, {
                            "drone_id": drone_id,
                            "event": "SECURITY_ALERT",
                            "alert_type": "MESH_KEY_ROTATED",
                            "reason": f"Rotated mesh key after revoking {notice.drone_id}",
                            "timestamp": time.time(),
                        })
                    if (
                        drone.rtl_triggered
                        or trust_registry.total_nodes < drone.approval_threshold
                        or trust_registry.total_nodes < drone.reconstruct_threshold
                    ):
                        if not drone.rtl_triggered:
                            drone.trigger_failsafe_rtl(
                                f"QUORUM_COLLAPSE: active={trust_registry.total_nodes} < required "
                                f"(ka={drone.approval_threshold}, ks={drone.reconstruct_threshold})"
                            )
                        logger.critical(f"[{drone_id}] 🚨 FAILSAFE_RTL TRIGGERED: {drone.failsafe_reason}")
                        transport.publish(TOPIC_TELEMETRY, {
                            "drone_id": drone_id,
                            "event": "FAILSAFE_ALERT",
                            "alert_type": "QUORUM_COLLAPSE",
                            "reason": drone.failsafe_reason,
                            "timestamp": time.time(),
                        })
            except Exception as e:
                logger.warning(f"[{drone_id}] 🛡️ Invalid/malformed RevocationNotice dropped: {e}")

        # Part 2: Peer Heartbeat tracking
        if "heartbeat" in data:
            try:
                hb = HeartbeatMessage.from_dict(data["heartbeat"])
                if hb.drone_id != drone_id:
                    drone.receive_heartbeat(hb)
            except Exception:
                pass

        # Synchronize signed cluster updates (peer_registry, share_commitments, encrypted_shares)
        has_gs_bundle = any(
            k in data for k in ("peer_registry", "share_commitments", "encrypted_shares")
        )
        if has_gs_bundle:
            reg_ok, reg_reason = drone.verify_registry_bundle(data)
            if not reg_ok:
                logger.warning(f"[{drone_id}] 🛡️ Rejected untrusted registry bundle: {reg_reason}")
                transport.publish(TOPIC_TELEMETRY, {
                    "drone_id": drone_id,
                    "event": "SECURITY_ALERT",
                    "alert_type": "UNTRUSTED_REGISTRY_UPDATE",
                    "reason": reg_reason,
                    "timestamp": time.time(),
                })
            else:
                if "peer_registry" in data:
                    synced_count = 0
                    for peer_id, peer_pk_hex in data["peer_registry"].items():
                        if peer_id != drone_id and not trust_registry.is_revoked(peer_id):
                            try:
                                peer_pk = bytes.fromhex(peer_pk_hex)
                                trust_registry.register_drone(peer_id, peer_pk)
                                synced_count += 1
                            except Exception:
                                pass
                    if synced_count > 0:
                        logger.info(f"[{drone_id}] 🤝 Synchronized {synced_count} peer drone(s) from signed cluster registry.")

                if "share_commitments" in data:
                    try:
                        trust_registry.set_share_commitments(data["share_commitments"])
                    except Exception:
                        pass

                encrypted_shares = data.get("encrypted_shares", {})
                if drone_id in encrypted_shares:
                    if drone.receive_encrypted_share(encrypted_shares[drone_id]):
                        share_assigned.set()
                        logger.info(f"[{drone_id}] 🔐 Decrypted & installed assigned Shamir share (x={drone.share[0]})")
                    else:
                        logger.warning(f"[{drone_id}] 🛡️ Failed to decrypt share envelope: {drone.last_rejection_reason}")

        # Peer drone announcing its public key directly (authenticated by join_proof)
        peer_id = data.get("drone_id")
        peer_pk_hex = data.get("public_key_hex")
        if peer_id and peer_pk_hex and peer_id != drone_id:
            try:
                peer_pk = bytes.fromhex(peer_pk_hex)
                join_msg = b"JOIN:" + peer_id.encode("utf-8") + b":" + peer_pk
                if trust_registry.is_revoked(peer_id):
                    logger.warning(f"[{drone_id}] 🛡️ Ignored direct peer announce from revoked drone {peer_id}")
                elif not verify_gs_key_proof(provision_secret, join_msg, data.get("join_proof", "")):
                    logger.warning(f"[{drone_id}] 🛡️ Rejected unauthenticated direct peer join for {peer_id}")
                else:
                    trust_registry.register_drone(peer_id, peer_pk)
                    logger.info(f"[{drone_id}] 🤝 Registered authenticated peer drone: {peer_id}")
            except Exception:
                pass

    # 2. Handle incoming GS command
    def on_command_received(topic: str, data: Dict[str, Any]):
        try:
            cmd = CommandMessage.from_dict(data)
        except Exception as e:
            logger.warning(f"[{drone_id}] 🛡️ Malformed mission command rejected ({type(e).__name__}: {e})")
            transport.publish(TOPIC_TELEMETRY, {
                "drone_id": drone_id,
                "event": "SECURITY_ALERT",
                "alert_type": "MALFORMED_COMMAND",
                "reason": str(e),
                "timestamp": time.time(),
            })
            return

        logger.info(f"[{drone_id}] 📩 Received mission command: {cmd.command_id}")

        if packet_loss_rate > 0.0 and (secrets.randbelow(10000) / 10000.0) < packet_loss_rate:
            logger.info(f"[{drone_id}] 📭 Dropped mission command {cmd.command_id} (simulated RF packet loss: {int(packet_loss_rate*100)}%)")
            return

        is_valid, elapsed = drone.verify_gs_command(cmd)
        if not is_valid:
            reason = drone.last_rejection_reason or "Verification failed"
            alert_type = "COMMAND_REJECTED"
            if "Geofence" in reason or "geofence" in reason:
                alert_type = "GEOFENCE_VIOLATION"
            elif "multi-operator" in reason or "operator signatures" in reason:
                alert_type = "INCOMPLETE_MULTI_SIG"

            logger.warning(f"[{drone_id}] ❌ Command {cmd.command_id} rejected ({reason}). Ignoring.")
            transport.publish(TOPIC_TELEMETRY, {
                "drone_id": drone_id,
                "event": "SECURITY_ALERT",
                "alert_type": alert_type,
                "reason": reason,
                "command_id": cmd.command_id,
                "timestamp": time.time(),
            })
            return

        logger.info(f"[{drone_id}] ✅ Verified GS Falcon signature in {elapsed*1000:.2f}ms. Broadcasting approval...")
        approval_msg, sign_time = drone.create_approval(cmd.command_id)

        # Broadcast approval to peer drones
        transport.publish(TOPIC_APPROVALS, approval_msg.to_dict())

    broadcasted_shares = set()
    executed_commands = set()

    # 3. Handle peer approvals
    def on_peer_approval_received(topic: str, data: Dict[str, Any]):
        try:
            app = ApprovalMessage.from_dict(data)
        except Exception as e:
            logger.warning(f"[{drone_id}] 🛡️ Malformed peer approval rejected ({type(e).__name__}: {e})")
            transport.publish(TOPIC_TELEMETRY, {
                "drone_id": drone_id,
                "event": "SECURITY_ALERT",
                "alert_type": "MALFORMED_APPROVAL",
                "reason": str(e),
                "timestamp": time.time(),
            })
            return

        if app.drone_id == drone_id:
            return  # Skip own approval

        if packet_loss_rate > 0.0 and (secrets.randbelow(10000) / 10000.0) < packet_loss_rate:
            return

        logger.info(f"[{drone_id}] 📬 Received peer approval from {app.drone_id} for command {app.command_id}")
        valid, elapsed = drone.process_peer_approval(app)
        if valid:
            current_approvals = len(drone.peer_approvals.get(app.command_id, set()))
            logger.info(f"[{drone_id}] Verified approval from {app.drone_id} in {elapsed*1000:.2f}ms. (Total: {current_approvals}/{drone.approval_threshold})")

            # If approval threshold ka met, broadcast Shamir share once
            if drone.can_release_share(app.command_id) and app.command_id not in broadcasted_shares:
                broadcasted_shares.add(app.command_id)
                logger.info(f"[{drone_id}] 🎯 Approval threshold ka={drone.approval_threshold} met! Broadcasting Shamir share...")
                share_msg = drone.provide_share(app.command_id)
                transport.publish(TOPIC_SHARES, share_msg.to_dict())
        else:
            reason = drone.last_rejection_reason or "Invalid peer approval"
            alert_type = "REVOKED_PEER_REJECTED" if "Revoked" in reason else "APPROVAL_REJECTED"
            logger.warning(f"[{drone_id}] ⚠️ Peer approval from {app.drone_id} rejected: {reason}")
            transport.publish(TOPIC_TELEMETRY, {
                "drone_id": drone_id,
                "event": "SECURITY_ALERT",
                "alert_type": alert_type,
                "reason": reason,
                "source_peer": app.drone_id,
                "command_id": app.command_id,
                "timestamp": time.time(),
            })

    # 4. Handle peer shares & local execution
    def on_peer_share_received(topic: str, data: Dict[str, Any]):
        try:
            share_msg = ShareMessage.from_dict(data)
        except Exception as e:
            logger.warning(f"[{drone_id}] 🛡️ Malformed peer share rejected ({type(e).__name__}: {e})")
            transport.publish(TOPIC_TELEMETRY, {
                "drone_id": drone_id,
                "event": "SECURITY_ALERT",
                "alert_type": "MALFORMED_SHARE",
                "reason": str(e),
                "timestamp": time.time(),
            })
            return

        if share_msg.drone_id == drone_id:
            return

        if packet_loss_rate > 0.0 and (secrets.randbelow(10000) / 10000.0) < packet_loss_rate:
            return

        stored = drone.receive_share(share_msg)
        if stored:
            enc_tag = "🔒 AEAD Encrypted" if share_msg.is_encrypted else "Plaintext"
            logger.info(f"[{drone_id}] 📥 Verified & accepted Shamir share from {share_msg.drone_id} ({enc_tag})")
        else:
            reason = drone.last_rejection_reason or "Verification failed"
            if "Revoked" in reason:
                alert_type = "REVOKED_PEER_REJECTED"
            elif "Byzantine" in reason:
                alert_type = "BYZANTINE_SHARE_REJECTED"
            else:
                alert_type = "SHARE_REJECTED"
            logger.warning(f"[{drone_id}] ❌ Rejected share from {share_msg.drone_id}: {reason}")
            transport.publish(TOPIC_TELEMETRY, {
                "drone_id": drone_id,
                "event": "SECURITY_ALERT",
                "alert_type": alert_type,
                "reason": reason,
                "source_peer": share_msg.drone_id,
                "command_id": share_msg.command_id,
                "timestamp": time.time(),
            })

        # Check if local execution threshold is satisfied
        if share_msg.command_id not in executed_commands and drone.can_execute(share_msg.command_id):
            executed_commands.add(share_msg.command_id)
            logger.info(f"[{drone_id}] ⚡ All threshold conditions satisfied! Reconstructing key and executing payload locally...")
            payload = drone.execute_command(share_msg.command_id)
            if payload:
                logger.info(f"[{drone_id}] 🏆 SUCCESS: Executed mission payload: {payload}")
                metrics = drone.get_metrics(share_msg.command_id) or {}
                # Publish telemetry acknowledgment with performance metrics
                transport.publish(TOPIC_TELEMETRY, {
                    "drone_id": drone_id,
                    "command_id": share_msg.command_id,
                    "status": "EXECUTED",
                    "timestamp": time.time(),
                    "metrics": metrics,
                })

    # Register callbacks
    transport.register_handler(TOPIC_REGISTRY, on_registry_received)
    transport.register_handler(TOPIC_COMMANDS, on_command_received)
    transport.register_handler(TOPIC_APPROVALS, on_peer_approval_received)
    transport.register_handler(TOPIC_SHARES, on_peer_share_received)

    transport.connect()

    # Announce public key to registry periodically until assigned share is confirmed by Ground Station
    logger.info(f"[{drone_id}] 📢 Announcing public key to {TOPIC_REGISTRY} until registered...")
    announce_start = time.time()
    while running and not share_assigned.is_set() and (time.time() - announce_start < 180.0):
        transport.publish(TOPIC_REGISTRY, {
            "drone_id": drone_id,
            "public_key_hex": drone.public_key.hex(),
            "join_proof": compute_gs_key_proof(
                provision_secret, b"JOIN:" + drone_id.encode("utf-8") + b":" + drone.public_key
            ),
        })
        share_assigned.wait(timeout=2.0)
    logger.info(f"[{drone_id}] 🤝 Handshake confirmed by Ground Station on {TOPIC_REGISTRY}")

    logger.info(f"[{drone_id}] Daemon active and listening for swarm events...")

    # Main loop (optional periodic heartbeat & quorum-collapse monitor when HEARTBEAT_INTERVAL > 0)
    heartbeat_interval = float(os.getenv("HEARTBEAT_INTERVAL", "0"))
    last_hb = time.time()
    rtl_alert_sent = False
    while running:
        if heartbeat_interval > 0 and (time.time() - last_hb >= heartbeat_interval):
            last_hb = time.time()
            if not drone.rtl_triggered:
                hb = drone.create_heartbeat()
                transport.publish(TOPIC_REGISTRY, {"heartbeat": hb.to_dict()})
                collapsed, reason = drone.check_quorum_collapse(timeout_sec=heartbeat_interval * 3.0)
                if collapsed and not rtl_alert_sent:
                    rtl_alert_sent = True
                    logger.critical(f"[{drone_id}] 🚨 FAILSAFE_RTL TRIGGERED: {reason}")
                    transport.publish(TOPIC_TELEMETRY, {
                        "drone_id": drone_id,
                        "event": "FAILSAFE_ALERT",
                        "alert_type": "QUORUM_COLLAPSE",
                        "reason": reason,
                        "timestamp": time.time(),
                    })
        time.sleep(1)

    transport.disconnect()
    logger.info(f"[{drone_id}] Daemon stopped.")


if __name__ == "__main__":
    main()
