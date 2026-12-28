import json
import os
import sys
import unittest

# Ensure src/ is automatically added to sys.path so tests work out-of-the-box
_test_dir = os.path.dirname(os.path.abspath(__file__))
_src_dir = os.path.abspath(os.path.join(_test_dir, "..", "src"))
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from pqc_swarm.crypto.falcon import FalconSigner
from pqc_swarm.crypto.sss import (
    generate_shares,
    generate_replacement_share,
    reconstruct_secret,
    validate_share,
    PRIME,
)
from pqc_swarm.crypto.aead import (
    generate_mission_key,
    encrypt_payload,
    decrypt_payload,
    derive_drone_link_key,
    compute_gs_key_proof,
    verify_gs_key_proof,
)
from pqc_swarm.networking.mqtt_client import SwarmMQTTTransport, MAX_WIRE_PAYLOAD_BYTES
from pqc_swarm.models.messages import (
    CommandMessage,
    ApprovalMessage,
    ShareMessage,
    RevocationNotice,
    HeartbeatMessage,
)
from pqc_swarm.models.registry import TrustRegistry
from pqc_swarm.sim.in_memory_sim import run_decentralized_simulation

from pqc_swarm.crypto.anti_replay import AntiReplayFilter
from pqc_swarm.nodes.drone import DroneNode
from pqc_swarm.nodes.ground_station import GroundStationNode
import time

class TestPQCDroneSwarm(unittest.TestCase):

    def test_falcon_sign_and_verify(self):
        signer = FalconSigner(512)
        sk, pk = signer.keygen()
        message = b"Swarm Alert: Mission Authorized"
        signature = signer.sign(sk, message)
        self.assertTrue(signer.verify(pk, message, signature))
        # Tampered message must fail
        self.assertFalse(signer.verify(pk, b"Tampered Message", signature))

    def test_shamir_secret_sharing_threshold(self):
        secret = 1234567890987654321
        threshold = 3
        num_shares = 5

        shares = generate_shares(secret, threshold, num_shares)
        self.assertEqual(len(shares), num_shares)

        # Any 3 shares reconstruct correctly
        self.assertEqual(reconstruct_secret(shares[:3]), secret)
        self.assertEqual(reconstruct_secret([shares[0], shares[2], shares[4]]), secret)

        # Invalid threshold count (e.g. 2 shares) must not yield the secret
        self.assertNotEqual(reconstruct_secret(shares[:2]), secret)

    def test_aead_encrypt_decrypt(self):
        key = generate_mission_key()
        payload = {"target": "Base-Alpha", "speed_mps": 15.5}
        nonce, ciphertext = encrypt_payload(key, payload)

        decrypted = decrypt_payload(key, nonce, ciphertext)
        self.assertEqual(decrypted, payload)

    def test_trust_registry_revocation(self):
        registry = TrustRegistry()
        drone_id = "DRONE_X"
        fake_pk = b"fake_public_key_bytes"

        registry.register_drone(drone_id, fake_pk)
        self.assertTrue(registry.is_trusted(drone_id))

        registry.revoke_drone(drone_id)
        self.assertFalse(registry.is_trusted(drone_id))
        self.assertIsNone(registry.get_public_key(drone_id))

    def test_anti_replay_filter_freshness_and_replay(self):
        filt = AntiReplayFilter(window_seconds=5.0)
        now = 1000.0

        # 1. Fresh message accepted
        ok, reason = filt.validate_and_record("msg-1", 1000.0, current_time=now)
        self.assertTrue(ok)
        self.assertEqual(reason, "OK")

        # 2. Replayed identifier rejected
        ok, reason = filt.validate_and_record("msg-1", 1001.0, current_time=now)
        self.assertFalse(ok)
        self.assertIn("Replay detected", reason)

        # 3. Stale / expired message rejected (> 5s in the past)
        ok, reason = filt.validate_and_record("msg-2", 994.0, current_time=now)
        self.assertFalse(ok)
        self.assertIn("expired / stale", reason)

        # 4. Future timestamp rejected (> 5s in future)
        ok, reason = filt.validate_and_record("msg-3", 1006.0, current_time=now)
        self.assertFalse(ok)
        self.assertIn("future", reason)

        # 5. Cleanup removes ancient identifiers
        pruned = filt.cleanup(current_time=now + 20.0)
        self.assertEqual(pruned, 1)
        self.assertEqual(filt.tracked_count, 0)

    def test_drone_node_anti_replay_rejection(self):
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        drone = DroneNode(
            drone_id="DRONE_1",
            share=(1, 100),
            threshold=2,
            trust_registry=registry,
            freshness_window_sec=5.0,
        )

        mission_key = generate_mission_key()
        cmd, _ = gs.create_command({"action": "PATROL"}, mission_key)

        # First verification succeeds
        valid, _ = drone.verify_gs_command(cmd)
        self.assertTrue(valid)

        # Replayed command must be rejected
        replay_valid, _ = drone.verify_gs_command(cmd)
        self.assertFalse(replay_valid)
        self.assertIn("Replay detected", drone.last_rejection_reason)

        # Stale command must be rejected
        stale_cmd = CommandMessage(
            command_id="stale_cmd_1",
            timestamp=time.time() - 30.0,  # 30 seconds ago
            nonce_hex="aabbccdd",
            aad_hex="00",
            ciphertext_hex="112233",
        )
        sig = gs.signer.sign(gs.private_key, stale_cmd.digest())
        stale_cmd = stale_cmd.with_signature(sig)

        stale_valid, _ = drone.verify_gs_command(stale_cmd)
        self.assertFalse(stale_valid)
        self.assertIn("expired / stale", drone.last_rejection_reason)

    def test_drone_node_peer_approval_replay_rejection(self):
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        d1 = DroneNode("DRONE_1", share=(1, 10), threshold=2, trust_registry=registry)
        d2 = DroneNode("DRONE_2", share=(2, 20), threshold=2, trust_registry=registry)

        registry.register_drone(d1.drone_id, d1.public_key)
        registry.register_drone(d2.drone_id, d2.public_key)

        mission_key = generate_mission_key()
        cmd, _ = gs.create_command({"action": "TAKEOFF"}, mission_key)

        d1.verify_gs_command(cmd)
        d2.verify_gs_command(cmd)

        app1, _ = d1.create_approval(cmd.command_id)

        # First acceptance
        ok, _ = d2.process_peer_approval(app1)
        self.assertTrue(ok)

        # Replay must be rejected
        ok_replay, _ = d2.process_peer_approval(app1)
        self.assertFalse(ok_replay)
        self.assertIn("Replay detected", d2.last_rejection_reason)

    def test_drone_performance_metrics_profiling(self):
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mission_key = generate_mission_key()
        mission_key_int = int.from_bytes(mission_key, byteorder="big")
        shares = generate_shares(mission_key_int, threshold=2, num_shares=2)

        d1 = DroneNode("DRONE_1", share=shares[0], threshold=2, trust_registry=registry)
        d2 = DroneNode("DRONE_2", share=shares[1], threshold=2, trust_registry=registry)

        registry.register_drone(d1.drone_id, d1.public_key)
        registry.register_drone(d2.drone_id, d2.public_key)

        payload = {"action": "HOVER", "alt": 50}
        cmd, _ = gs.create_command(payload, mission_key)

        d1.verify_gs_command(cmd)
        d2.verify_gs_command(cmd)

        app1, _ = d1.create_approval(cmd.command_id)
        app2, _ = d2.create_approval(cmd.command_id)

        d1.process_peer_approval(app2)
        d2.process_peer_approval(app1)

        s2 = d2.provide_share(cmd.command_id)
        d1.receive_share(s2)

        self.assertTrue(d1.can_execute(cmd.command_id))
        result = d1.execute_command(cmd.command_id)
        self.assertEqual(result, payload)

        metrics = d1.get_metrics(cmd.command_id)
        self.assertIsNotNone(metrics)
        self.assertGreater(metrics["gs_verify_time_ms"], 0)
        self.assertGreater(metrics["reconstruct_time_ms"], 0)
        self.assertGreater(metrics["decrypt_time_ms"], 0)
        self.assertGreater(metrics["total_consensus_time_ms"], 0)
        self.assertEqual(metrics["approvals_count"], 2)

    def test_decentralized_swarm_simulation_round(self):
        # Test with broadcast encryption active
        res_enc = run_decentralized_simulation(k=3, n=5, use_encrypted_shares=True)
        self.assertEqual(res_enc["k"], 3)
        self.assertEqual(res_enc["n"], 5)
        self.assertEqual(res_enc["executed_count"], 5)
        self.assertGreater(res_enc["gs_sign"], 0)
        self.assertGreater(res_enc["drone_verify_avg"], 0)
        self.assertGreater(res_enc["drone_approve_avg"], 0)

        # Test plaintext backward compatibility
        res_plain = run_decentralized_simulation(k=3, n=5, use_encrypted_shares=False)
        self.assertEqual(res_plain["executed_count"], 5)

    def test_encrypted_share_message_wire_format(self):
        """Verify that encrypted ShareMessage never exposes plaintext (x, y) on the wire."""
        mesh_key = generate_mission_key()
        registry = TrustRegistry()
        d = DroneNode("DRONE_1", share=(5, 99999), threshold=2, trust_registry=registry, mesh_key=mesh_key)

        share_msg = d.provide_share("cmd-test-1")
        self.assertTrue(share_msg.is_encrypted)
        self.assertEqual(share_msg.x, 0)
        self.assertEqual(share_msg.y, 0)
        self.assertTrue(len(share_msg.ciphertext_hex) > 0)
        self.assertTrue(len(share_msg.nonce_hex) == 24)  # 12 bytes = 24 hex chars

        # Test wire dict serialization
        wire_dict = share_msg.to_dict()
        self.assertNotIn("x", wire_dict, "Plaintext coordinate x MUST NOT be leaked on wire dict")
        self.assertNotIn("y", wire_dict, "Plaintext coordinate y MUST NOT be leaked on wire dict")
        self.assertTrue(wire_dict["is_encrypted"])
        self.assertEqual(wire_dict["nonce_hex"], share_msg.nonce_hex)
        self.assertEqual(wire_dict["ciphertext_hex"], share_msg.ciphertext_hex)

        # Test reconstruction from wire dict
        reconstructed = ShareMessage.from_dict(wire_dict)
        self.assertTrue(reconstructed.is_encrypted)
        self.assertEqual(reconstructed.ciphertext_hex, share_msg.ciphertext_hex)

    def test_broadcast_share_encryption_eavesdropper_prevention(self):
        """Verify that only nodes with mesh_key can decrypt shares, blocking passive wire eavesdroppers."""
        mesh_key = generate_mission_key()
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mission_key = generate_mission_key()
        mission_key_int = int.from_bytes(mission_key, byteorder="big")
        shares = generate_shares(mission_key_int, threshold=2, num_shares=2)

        d1 = DroneNode("DRONE_1", share=shares[0], threshold=2, trust_registry=registry, mesh_key=mesh_key)
        d2 = DroneNode("DRONE_2", share=shares[1], threshold=2, trust_registry=registry, mesh_key=mesh_key)
        registry.register_drone(d1.drone_id, d1.public_key)
        registry.register_drone(d2.drone_id, d2.public_key)

        payload = {"action": "SURVEILLANCE"}
        cmd, _ = gs.create_command(payload, mission_key)
        d1.verify_gs_command(cmd)
        d2.verify_gs_command(cmd)

        app1, _ = d1.create_approval(cmd.command_id)
        app2, _ = d2.create_approval(cmd.command_id)
        d1.process_peer_approval(app2)
        d2.process_peer_approval(app1)

        # Instantiate eavesdropper before share generation with wide freshness window to prevent keygen CPU skew
        eavesdropper = DroneNode("ROGUE", share=(99, 12345), threshold=2, trust_registry=registry, mesh_key=None, freshness_window_sec=60.0)

        # D2 publishes encrypted share
        encrypted_share = d2.provide_share(cmd.command_id)
        wire_data = encrypted_share.to_dict()

        # Eavesdropper sniffing MQTT wire sees wire_data without x, y
        self.assertNotIn("x", wire_data)
        self.assertNotIn("y", wire_data)

        # Eavesdropper node without mesh_key attempts to receive share
        accepted = eavesdropper.receive_share(ShareMessage.from_dict(wire_data))
        self.assertFalse(accepted, "Node without mesh_key must not be able to accept/decrypt encrypted share")
        self.assertIn("no mesh_key configured", eavesdropper.last_rejection_reason)

        # Legitimate D1 with mesh_key receives and decrypts successfully
        d1_accepted = d1.receive_share(ShareMessage.from_dict(wire_data))
        self.assertTrue(d1_accepted)
        self.assertTrue(d1.can_execute(cmd.command_id))

        exec_res = d1.execute_command(cmd.command_id)
        self.assertEqual(exec_res, payload)

    def test_broadcast_share_tampering_and_wrong_key_rejection(self):
        """Verify that corrupted ciphertext or wrong mesh_key fails AEAD and is rejected."""
        valid_mesh_key = generate_mission_key()
        wrong_mesh_key = generate_mission_key()

        registry = TrustRegistry()
        d1 = DroneNode("DRONE_1", share=(1, 500), threshold=2, trust_registry=registry, mesh_key=valid_mesh_key)
        d2 = DroneNode("DRONE_2", share=(2, 600), threshold=2, trust_registry=registry, mesh_key=wrong_mesh_key)
        registry.register_drone(d1.drone_id, d1.public_key)
        registry.register_drone(d2.drone_id, d2.public_key)

        share_msg = d1.provide_share("cmd_tamper_test")

        # 1. Receiver with wrong mesh_key fails AEAD decryption
        accepted_wrong_key = d2.receive_share(share_msg)
        self.assertFalse(accepted_wrong_key)
        self.assertIn("authentication failure", d2.last_rejection_reason)

        # 2. Tampered ciphertext fails signature / AEAD
        raw_dict = share_msg.to_dict()
        # Flip hex character in ciphertext
        corrupted_ct = list(raw_dict["ciphertext_hex"])
        corrupted_ct[0] = "f" if corrupted_ct[0] != "f" else "0"
        raw_dict["ciphertext_hex"] = "".join(corrupted_ct)

        tampered_msg = ShareMessage.from_dict(raw_dict)
        # Receiver with valid key rejects tampered message
        accepted_tampered = d1.receive_share(tampered_msg)
        self.assertFalse(accepted_tampered)

    def test_sss_coordinate_validation_and_duplicate_rejection(self):
        """Verify strict Shamir prime field bounds, x=0 secret-leakage rejection, and duplicate x detection."""
        # x=0 reveals the secret directly (f(0) = S) and must be rejected
        self.assertFalse(validate_share((0, 12345)))
        # Negative x coordinate rejected
        self.assertFalse(validate_share((-1, 12345)))
        # Out-of-field x or y coordinates rejected
        self.assertFalse(validate_share((PRIME, 12345)))
        self.assertFalse(validate_share((1, PRIME)))
        self.assertFalse(validate_share((1, -5)))
        # Valid share accepted
        self.assertTrue(validate_share((1, 12345)))

        # Duplicate x-coordinates crash Lagrange modular inversion; must raise ValueError
        duplicate_shares = [(1, 100), (1, 200), (2, 300)]
        with self.assertRaises(ValueError) as ctx:
            reconstruct_secret(duplicate_shares)
        self.assertIn("Duplicate x-coordinate", str(ctx.exception))

    def test_aead_defensive_bounds_and_tampering(self):
        """Verify strict AEAD key, nonce, MAC tag size enforcement and tampering defense."""
        valid_key = generate_mission_key()

        # Key must be strictly 32 bytes
        with self.assertRaises(ValueError):
            encrypt_payload(b"short_key_16byte", {"test": 1})

        nonce, ciphertext = encrypt_payload(valid_key, {"sensor": "GPS"})

        # Nonce must be strictly 12 bytes
        with self.assertRaises(ValueError):
            decrypt_payload(valid_key, b"short_nonce", ciphertext)

        # Ciphertext must contain at least 16 bytes for Poly1305 MAC tag
        with self.assertRaises(ValueError):
            decrypt_payload(valid_key, nonce, b"short_ct")

        # Corrupted MAC tag raises InvalidTag / exception (authentication failure)
        tampered_ct = bytearray(ciphertext)
        tampered_ct[-1] ^= 0xFF
        with self.assertRaises(Exception):
            decrypt_payload(valid_key, nonce, bytes(tampered_ct))

    def test_anti_replay_bounded_memory_eviction(self):
        """Verify that AntiReplayFilter enforces maximum entry cap and evicts oldest entries under flood."""
        filt = AntiReplayFilter(window_seconds=10.0, max_entries=10)
        now = 1000.0

        # Insert 15 entries within the valid freshness window
        for i in range(15):
            ok, reason = filt.validate_and_record(f"flood-msg-{i}", now + (i * 0.1), current_time=now)
            self.assertTrue(ok)

        # Memory cap must guarantee tracked entries remain <= max_entries
        self.assertLessEqual(filt.tracked_count, 10)

    def test_drone_node_single_share_quota_enforcement(self):
        """Verify that a single peer drone cannot submit multiple shares for the same command."""
        registry = TrustRegistry()
        mesh_key = generate_mission_key()
        d1 = DroneNode("DRONE_1", share=(1, 100), threshold=3, trust_registry=registry, mesh_key=mesh_key)
        d2 = DroneNode("DRONE_2", share=(2, 200), threshold=3, trust_registry=registry, mesh_key=mesh_key)
        registry.register_drone(d1.drone_id, d1.public_key)
        registry.register_drone(d2.drone_id, d2.public_key)

        share_msg1 = d2.provide_share("cmd-quota-test")
        accepted1 = d1.receive_share(share_msg1)
        self.assertTrue(accepted1)

        # Defense Layer 1: Replayed identical share is rejected by anti-replay filter
        self.assertFalse(d1.receive_share(share_msg1))
        self.assertIn("Replay detected", d1.last_rejection_reason)

        # Defense Layer 2: A different share coordinate from the same peer (with timestamp 0.0)
        # bypasses anti-replay and is strictly rejected by the single-drone quota
        share_payload2 = {"x": 3, "y": 300}
        aad2 = f"SHARE:cmd-quota-test:{d2.drone_id}:0.0".encode("utf-8")
        nonce, ciphertext = encrypt_payload(mesh_key, share_payload2, aad=aad2)
        share_msg2 = ShareMessage(
            command_id="cmd-quota-test",
            drone_id=d2.drone_id,
            x=0,
            y=0,
            timestamp=0.0,
            nonce_hex=nonce.hex(),
            ciphertext_hex=ciphertext.hex(),
            is_encrypted=True,
        )
        sig = d2.signer.sign(d2.private_key, share_msg2.digest())
        share_msg2 = share_msg2.with_signature(sig)

        accepted2 = d1.receive_share(share_msg2)
        self.assertFalse(accepted2)
        self.assertIn("Duplicate share submission from peer", d1.last_rejection_reason)

    def test_decoupled_dual_threshold_architecture(self):
        """Verify that decoupled dual-threshold (ka, ks) strictly gates share release at ka and reconstruction at ks."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mission_key = generate_mission_key()
        mission_key_int = int.from_bytes(mission_key, "big")
        # Generate shares with reconstruction threshold ks = 2, total n = 5
        shares = generate_shares(mission_key_int, threshold=2, num_shares=5)

        # Drones initialized with approval threshold ka = 4, reconstruction threshold ks = 2
        drones = [
            DroneNode(f"DRONE_{i+1}", shares[i], approval_threshold=4, reconstruct_threshold=2, trust_registry=registry)
            for i in range(5)
        ]
        for d in drones:
            registry.register_drone(d.drone_id, d.public_key)

        payload = {"action": "TARGET_WAYPOINT", "wp": [10.5, 20.2]}
        cmd, _ = gs.create_command(payload, mission_key)

        for d in drones:
            d.verify_gs_command(cmd)

        approvals = [d.create_approval(cmd.command_id)[0] for d in drones]

        # Deliver 3 approvals to DRONE_1 (3 < ka=4)
        for app in approvals[1:3]:  # deliver 2 peer approvals + 1 self approval conceptually
            drones[0].process_peer_approval(app)

        # DRONE_1 must NOT release share because approvals (2) < ka (4)
        self.assertFalse(drones[0].can_release_share(cmd.command_id))

        # Deliver 2 more approvals to DRONE_1 so total approvals >= 4
        drones[0].process_peer_approval(approvals[3])
        drones[0].process_peer_approval(approvals[4])
        self.assertTrue(drones[0].can_release_share(cmd.command_id))

        # Now test reconstruction: DRONE_1 receives shares from DRONE_2 and DRONE_3 (2 shares == ks=2)
        s2 = drones[1].provide_share(cmd.command_id)
        s3 = drones[2].provide_share(cmd.command_id)
        drones[0].receive_share(s2)
        drones[0].receive_share(s3)

        # With 4 approvals (>= ka) and 2 shares (>= ks), execution is authorized
        self.assertTrue(drones[0].can_execute(cmd.command_id))
        res = drones[0].execute_command(cmd.command_id)
        self.assertEqual(res, payload)

    def test_mqtt_transport_payload_size_enforcement(self):
        """Verify that SwarmMQTTTransport rejects publishing payloads exceeding MAX_WIRE_PAYLOAD_BYTES (128KB)."""
        transport = SwarmMQTTTransport("TEST_DRONE", "127.0.0.1", 1883)
        oversized_data = {"junk": "A" * (MAX_WIRE_PAYLOAD_BYTES + 1024)}

        with self.assertRaises(ValueError) as ctx:
            transport.publish("pqc/swarm/test", oversized_data)
        self.assertIn("exceeds maximum wire limit", str(ctx.exception))

    def test_geofence_policy_enforcement(self):
        """Verify that drones enforce autonomous geofence constraints and reject out-of-boundary commands."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        mission_int = int.from_bytes(mission_key, "big")
        shares = generate_shares(mission_int, threshold=2, num_shares=3)

        geofence = {
            "lat_min": 34.0, "lat_max": 36.0,
            "lon_min": 77.0, "lon_max": 79.0,
            "alt_max_m": 150.0,
        }
        drone = DroneNode("DRONE_GEO", shares[0], threshold=2, trust_registry=registry, mesh_key=mesh_key, geofence_bounds=geofence)
        registry.register_drone(drone.drone_id, drone.public_key)

        # 1. Valid command within geofence
        valid_plan = {"action": "SURVEILLANCE", "latitude": 35.5, "longitude": 78.5, "altitude_m": 100.0}
        valid_cmd, _ = gs.create_command(valid_plan, mission_key, aad=json.dumps(valid_plan).encode("utf-8"))
        is_valid, _ = drone.verify_gs_command(valid_cmd)
        self.assertTrue(is_valid)

        # 2. Rogue command with out-of-bounds latitude
        rogue_lat = {"action": "HIJACK", "latitude": 39.5, "longitude": 78.5, "altitude_m": 100.0}
        rogue_cmd_lat, _ = gs.create_command(rogue_lat, mission_key, aad=json.dumps(rogue_lat).encode("utf-8"))
        is_valid_lat, _ = drone.verify_gs_command(rogue_cmd_lat)
        self.assertFalse(is_valid_lat)
        self.assertIn("Geofence violation", drone.last_rejection_reason)

        # 3. Rogue command with out-of-bounds altitude ceiling
        rogue_alt = {"action": "HIJACK", "latitude": 35.5, "longitude": 78.5, "altitude_m": 250.0}
        rogue_cmd_alt, _ = gs.create_command(rogue_alt, mission_key, aad=json.dumps(rogue_alt).encode("utf-8"))
        is_valid_alt, _ = drone.verify_gs_command(rogue_cmd_alt)
        self.assertFalse(is_valid_alt)
        self.assertIn("exceeds ceiling", drone.last_rejection_reason)

    def test_multi_operator_ground_station_authorization(self):
        """Verify that m-of-n GS operator signatures are strictly enforced by the swarm."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        _, op1_pk = gs.operators["OP_COMMANDER"]
        _, op2_pk = gs.add_operator("OP_SAFETY")

        registry.register_gs_operator("OP_COMMANDER", op1_pk)
        registry.register_gs_operator("OP_SAFETY", op2_pk)
        registry.set_min_gs_signatures(2)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        mission_int = int.from_bytes(mission_key, "big")
        shares = generate_shares(mission_int, threshold=2, num_shares=3)

        drone = DroneNode("DRONE_MULTISIG", shares[0], threshold=2, trust_registry=registry, mesh_key=mesh_key)
        registry.register_drone(drone.drone_id, drone.public_key)

        # 1. Incomplete signature (only OP_COMMANDER signs, 1-of-2)
        inc_cmd, _ = gs.create_multi_sig_command({"action": "TACTICAL"}, mission_key, operator_ids=["OP_COMMANDER"])
        is_valid, _ = drone.verify_gs_command(inc_cmd)
        self.assertFalse(is_valid)
        self.assertIn("Insufficient GS operator signatures", drone.last_rejection_reason)

        # 2. Fully authorized multi-sig command (both OP_COMMANDER and OP_SAFETY sign, 2-of-2)
        full_cmd, _ = gs.create_multi_sig_command({"action": "TACTICAL"}, mission_key, operator_ids=["OP_COMMANDER", "OP_SAFETY"])
        is_valid_full, _ = drone.verify_gs_command(full_cmd)
        self.assertTrue(is_valid_full)

    def test_multi_operator_flexible_2_of_3_quorum(self):
        """Verify flexible fault-tolerant 2-of-3 multi-operator quorum combinations."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        _, op1_pk = gs.operators["OP_COMMANDER"]
        _, op2_pk = gs.add_operator("OP_SAFETY")
        _, op3_pk = gs.add_operator("OP_TACTICAL")

        registry.register_gs_operator("OP_COMMANDER", op1_pk)
        registry.register_gs_operator("OP_SAFETY", op2_pk)
        registry.register_gs_operator("OP_TACTICAL", op3_pk)
        registry.set_min_gs_signatures(2)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=2, num_shares=3)
        drone = DroneNode("DRONE_2_OF_3", shares[0], threshold=2, trust_registry=registry, mesh_key=mesh_key)

        # Pair 1: Commander + Safety (2-of-3) -> ACCEPTED
        cmd1, _ = gs.create_multi_sig_command({"action": "PATROL"}, mission_key, operator_ids=["OP_COMMANDER", "OP_SAFETY"])
        ok1, _ = drone.verify_gs_command(cmd1)
        self.assertTrue(ok1)

        # Pair 2: Commander + Tactical (2-of-3) -> ACCEPTED (Fault tolerance: Safety offline)
        cmd2, _ = gs.create_multi_sig_command({"action": "PATROL"}, mission_key, operator_ids=["OP_COMMANDER", "OP_TACTICAL"])
        ok2, _ = drone.verify_gs_command(cmd2)
        self.assertTrue(ok2)

        # Pair 3: Safety + Tactical (2-of-3) -> ACCEPTED (Fault tolerance: Commander offline)
        cmd3, _ = gs.create_multi_sig_command({"action": "PATROL"}, mission_key, operator_ids=["OP_SAFETY", "OP_TACTICAL"])
        ok3, _ = drone.verify_gs_command(cmd3)
        self.assertTrue(ok3)

        # Sub-Quorum: Only Tactical signs (1-of-3) -> REJECTED
        cmd_sub, _ = gs.create_multi_sig_command({"action": "PATROL"}, mission_key, operator_ids=["OP_TACTICAL"])
        ok_sub, _ = drone.verify_gs_command(cmd_sub)
        self.assertFalse(ok_sub)
        self.assertIn("Insufficient GS operator signatures: 1/2", drone.last_rejection_reason)

    def test_multi_operator_duplicate_replay_attack(self):
        """Verify that double-signing with the same operator key (duplicate replay) is rejected."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        _, op1_pk = gs.operators["OP_COMMANDER"]
        _, op2_pk = gs.add_operator("OP_SAFETY")

        registry.register_gs_operator("OP_COMMANDER", op1_pk)
        registry.register_gs_operator("OP_SAFETY", op2_pk)
        registry.set_min_gs_signatures(2)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=2, num_shares=3)
        drone = DroneNode("DRONE_DUP", shares[0], threshold=2, trust_registry=registry, mesh_key=mesh_key)

        # Attacker duplicates OP_COMMANDER signature twice in the list to attempt faking 2 signatures
        base_cmd, _ = gs.create_multi_sig_command({"action": "STRIKE"}, mission_key, operator_ids=["OP_COMMANDER"])
        sig_dup = base_cmd.gs_signatures[0][1]
        dup_cmd = base_cmd.with_operator_signatures([
            ("OP_COMMANDER", sig_dup),
            ("OP_COMMANDER", sig_dup),
        ])

        ok, _ = drone.verify_gs_command(dup_cmd)
        self.assertFalse(ok)
        self.assertIn("Insufficient GS operator signatures: 1/2", drone.last_rejection_reason)

    def test_multi_operator_hybrid_forgery_attack(self):
        """Verify that combining 1 valid key with 1 rogue unpinned operator signature is rejected."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        _, op1_pk = gs.operators["OP_COMMANDER"]
        _, op2_pk = gs.add_operator("OP_SAFETY")

        registry.register_gs_operator("OP_COMMANDER", op1_pk)
        registry.register_gs_operator("OP_SAFETY", op2_pk)
        registry.set_min_gs_signatures(2)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=2, num_shares=3)
        drone = DroneNode("DRONE_FORGE", shares[0], threshold=2, trust_registry=registry, mesh_key=mesh_key)

        # Attacker generates an unpinned rogue keypair
        signer = FalconSigner(512)
        rogue_sk, _ = signer.keygen()

        base_cmd, _ = gs.create_multi_sig_command({"action": "STRIKE"}, mission_key, operator_ids=["OP_COMMANDER"])
        rogue_sig = signer.sign(rogue_sk, base_cmd.digest()).hex()

        hybrid_cmd = base_cmd.with_operator_signatures([
            base_cmd.gs_signatures[0],
            ("OP_ROGUE_FORGER", rogue_sig),
        ])

        ok, _ = drone.verify_gs_command(hybrid_cmd)
        self.assertFalse(ok)
        self.assertIn("Insufficient GS operator signatures: 1/2", drone.last_rejection_reason)

    def test_multi_operator_corrupted_signature_attack(self):
        """Verify that in-transit signature tampering / corruption fails verification."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        _, op1_pk = gs.operators["OP_COMMANDER"]
        _, op2_pk = gs.add_operator("OP_SAFETY")

        registry.register_gs_operator("OP_COMMANDER", op1_pk)
        registry.register_gs_operator("OP_SAFETY", op2_pk)
        registry.set_min_gs_signatures(2)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=2, num_shares=3)
        drone = DroneNode("DRONE_CORRUPT", shares[0], threshold=2, trust_registry=registry, mesh_key=mesh_key)

        full_cmd, _ = gs.create_multi_sig_command({"action": "STRIKE"}, mission_key, operator_ids=["OP_COMMANDER", "OP_SAFETY"])
        # Corrupt the second signature bytes (bit flips across active polynomial / nonce)
        corrupted_sig_bytes = bytearray(bytes.fromhex(full_cmd.gs_signatures[1][1]))
        corrupted_sig_bytes[10] ^= 0xFF
        corrupted_sig_bytes[50] ^= 0xFF
        tampered_cmd = full_cmd.with_operator_signatures([
            full_cmd.gs_signatures[0],
            ("OP_SAFETY", corrupted_sig_bytes.hex()),
        ])

        ok, _ = drone.verify_gs_command(tampered_cmd)
        self.assertFalse(ok)
        self.assertIn("Insufficient GS operator signatures: 1/2", drone.last_rejection_reason)

    def test_multi_operator_empty_signatures_attack(self):
        """Verify that commands with zero operator signatures are rejected."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        _, op1_pk = gs.operators["OP_COMMANDER"]
        registry.register_gs_operator("OP_COMMANDER", op1_pk)
        registry.set_min_gs_signatures(2)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=2, num_shares=3)
        drone = DroneNode("DRONE_EMPTY", shares[0], threshold=2, trust_registry=registry, mesh_key=mesh_key)

        base_cmd, _ = gs.create_multi_sig_command({"action": "STRIKE"}, mission_key, operator_ids=["OP_COMMANDER"])
        empty_cmd = base_cmd.with_operator_signatures([])

        ok, _ = drone.verify_gs_command(empty_cmd)
        self.assertFalse(ok)

    def test_part2_signed_network_revocation(self):
        """Verify GS-signed RevocationNotice ejects a captured drone and rejects forged notices."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=3, num_shares=5)
        d1 = DroneNode("DRONE_1", shares[0], approval_threshold=3, reconstruct_threshold=3, trust_registry=registry, mesh_key=mesh_key)
        d3 = DroneNode("DRONE_3", shares[2], approval_threshold=3, reconstruct_threshold=3, trust_registry=registry, mesh_key=mesh_key)

        # Forged RevocationNotice from rogue key must be rejected
        rogue_signer = FalconSigner(512)
        r_sk, _ = rogue_signer.keygen()
        notice, _ = gs.create_revocation_notice("DRONE_3", reason="CAPTURED")
        forged_notice = notice.with_signature(rogue_signer.sign(r_sk, notice.digest()))
        ok_forged, _ = d1.process_revocation_notice(forged_notice)
        self.assertFalse(ok_forged)
        self.assertTrue(registry.is_trusted("DRONE_3"))

        # Valid GS-signed RevocationNotice ejects DRONE_3 across peers and self-zeroizes DRONE_3
        ok_valid, _ = d1.process_revocation_notice(notice)
        self.assertTrue(ok_valid)
        self.assertFalse(registry.is_trusted("DRONE_3"))
        self.assertTrue(registry.is_revoked("DRONE_3"))

        ok_self, _ = d3.process_revocation_notice(
            RevocationNotice.from_dict(notice.to_dict()).with_signature(bytes.fromhex(notice.signature_hex))
        )
        # Anti-replay rejects duplicate nonce only if same notice replayed on same filter; verify d3 on fresh notice:
        notice_d3, _ = gs.create_revocation_notice("DRONE_3", reason="CAPTURED")
        self.assertTrue(d3.process_revocation_notice(notice_d3)[0])
        self.assertTrue(d3.rtl_triggered)
        self.assertEqual(d3.share, (0, 0))

        # Subsequent approval & share from revoked DRONE_3 must be dropped prior to verification
        cmd, _ = gs.create_command({"action": "PATROL"}, mission_key)
        self.assertTrue(d1.verify_gs_command(cmd)[0])
        bad_app = ApprovalMessage(cmd.command_id, "DRONE_3", time.time(), "00" * 64)
        self.assertFalse(d1.process_peer_approval(bad_app)[0])
        self.assertIn("Revoked drone rejected", d1.last_rejection_reason)

        bad_share = ShareMessage(cmd.command_id, "DRONE_3", x=3, y=999, timestamp=time.time(), signature_hex="00" * 64)
        self.assertFalse(d1.receive_share(bad_share))
        self.assertIn("Revoked drone rejected", d1.last_rejection_reason)

    def test_part2_dynamic_replacement_onboarding_zero_rekey(self):
        """Verify replacement share evaluation over GF(2^521 - 1) reconstructs exact K_mission without rekeying."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        mission_int = int.from_bytes(mission_key, "big")
        shares = generate_shares(mission_int, threshold=3, num_shares=5)

        d1 = DroneNode("DRONE_1", shares[0], approval_threshold=3, reconstruct_threshold=3, trust_registry=registry, mesh_key=mesh_key)
        d2 = DroneNode("DRONE_2", shares[1], approval_threshold=3, reconstruct_threshold=3, trust_registry=registry, mesh_key=mesh_key)

        # Onboard replacement DRONE_6 at x=6 using ks=3 existing shares (zero rekeying of d1, d2)
        share_6 = gs.issue_replacement_share(shares[:3], new_x=6)
        self.assertEqual(share_6[0], 6)
        d6 = DroneNode("DRONE_6", share_6, approval_threshold=3, reconstruct_threshold=3, trust_registry=registry, mesh_key=mesh_key)

        # Full end-to-end execution combining existing d1, d2 + onboarded d6
        cmd, _ = gs.create_command({"action": "RECON", "lat": 35.1, "lon": 78.1, "alt": 80}, mission_key)
        for d in (d1, d2, d6):
            self.assertTrue(d.verify_gs_command(cmd)[0])
        apps = [d.create_approval(cmd.command_id)[0] for d in (d1, d2, d6)]
        for receiver in (d1, d2, d6):
            for app in apps:
                if app.drone_id != receiver.drone_id:
                    self.assertTrue(receiver.process_peer_approval(app)[0])
            self.assertTrue(receiver.can_release_share(cmd.command_id))

        shs = [d.provide_share(cmd.command_id) for d in (d1, d2, d6)]
        for s in shs:
            if s.drone_id != d1.drone_id:
                self.assertTrue(d1.receive_share(s))
        executed = d1.execute_command(cmd.command_id)
        self.assertEqual(executed, {"action": "RECON", "lat": 35.1, "lon": 78.1, "alt": 80})

        # Duplicate x or invalid x=0 must raise ValueError
        with self.assertRaises(ValueError):
            generate_replacement_share(shares[:3], new_x=1)
        with self.assertRaises(ValueError):
            generate_replacement_share(shares[:3], new_x=0)

    def test_part2_heartbeat_quorum_collapse_rtl(self):
        """Verify peer heartbeat tracking and autonomous FAILSAFE_RTL zeroization on quorum collapse."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=3, num_shares=5)
        drones = [
            DroneNode(f"DRONE_{i+1}", shares[i], approval_threshold=4, reconstruct_threshold=3, trust_registry=registry, mesh_key=mesh_key)
            for i in range(5)
        ]

        now = time.time()
        # All 5 drones send signed heartbeats -> active=5 >= ka=4
        for d in drones[1:]:
            hb = d.create_heartbeat()
            self.assertTrue(drones[0].receive_heartbeat(hb, current_time=now))
        self.assertEqual(drones[0].active_peer_count(timeout_sec=10.0, current_time=now), 5)
        collapsed, _ = drones[0].check_quorum_collapse(timeout_sec=10.0, current_time=now)
        self.assertFalse(collapsed)

        # Simulate battle attrition: revoke 2 nodes -> active=3 < ka=4 -> autonomous FAILSAFE_RTL
        n4, _ = gs.create_revocation_notice("DRONE_4", reason="SHOT_DOWN")
        n5, _ = gs.create_revocation_notice("DRONE_5", reason="SHOT_DOWN")
        self.assertTrue(drones[0].process_revocation_notice(n4, current_time=now)[0])
        self.assertTrue(drones[0].process_revocation_notice(n5, current_time=now)[0])

        collapsed, reason = drones[0].check_quorum_collapse(timeout_sec=10.0, current_time=now)
        self.assertTrue(collapsed)
        self.assertIn("QUORUM_COLLAPSE", reason)
        self.assertTrue(drones[0].rtl_triggered)
        self.assertEqual(drones[0].share, (0, 0))
        self.assertIsNone(drones[0].mesh_key)

        # Post-RTL commands must be rejected
        cmd, _ = gs.create_command({"action": "STRIKE"}, mission_key)
        self.assertFalse(drones[0].verify_gs_command(cmd)[0])
        self.assertIn("FAILSAFE_RTL", drones[0].last_rejection_reason)

    def test_pairwise_encrypted_share_provisioning_and_key_proof(self):
        """Verify per-drone ChaCha20-Poly1305 share provisioning and GS bootstrap proof checks."""
        prov_secret = b"\x11" * 32
        gs = GroundStationNode()
        registry = TrustRegistry()
        registry.set_gs_public_key(gs.public_key)

        proof = compute_gs_key_proof(prov_secret, gs.public_key)
        self.assertTrue(verify_gs_key_proof(prov_secret, gs.public_key, proof))
        self.assertFalse(verify_gs_key_proof(prov_secret, b"rogue-gs-key", proof))
        self.assertFalse(verify_gs_key_proof(b"\x22" * 32, gs.public_key, proof))

        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=3, num_shares=3)
        k1 = derive_drone_link_key(prov_secret, "DRONE_1")
        k2 = derive_drone_link_key(prov_secret, "DRONE_2")
        self.assertNotEqual(k1, k2)

        gs.register_drone_link_key("DRONE_1", k1)
        gs.register_drone_link_key("DRONE_2", k2)
        env1 = gs.encrypt_share_for_drone("DRONE_1", shares[0])

        d1 = DroneNode("DRONE_1", (1, 0), threshold=3, trust_registry=registry, link_key=k1)
        d2 = DroneNode("DRONE_2", (2, 0), threshold=3, trust_registry=registry, link_key=k2)

        # Wrong recipient drone cannot decrypt DRONE_1's provisioned share envelope
        self.assertFalse(d2.receive_encrypted_share(env1))
        self.assertTrue(d1.receive_encrypted_share(env1))
        self.assertEqual(d1.share, shares[0])

    def test_post_revocation_mesh_key_rotation_lockout(self):
        """Verify RevocationNotice rotates mesh_key via pairwise AEAD and locks out captured RAM keys."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        old_mesh_key = generate_mission_key()
        new_mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=2, num_shares=4)

        drones = []
        for i in range(4):
            d_id = f"DRONE_{i+1}"
            k_link = gs.register_drone_link_key(d_id)
            d = DroneNode(d_id, shares[i], approval_threshold=2, reconstruct_threshold=2, trust_registry=registry, mesh_key=old_mesh_key, link_key=k_link)
            registry.register_drone(d_id, d.public_key)
            drones.append(d)

        stolen_link_key_3 = drones[2].link_key
        notice, _ = gs.create_revocation_notice("DRONE_3", reason="CAPTURED", new_mesh_key=new_mesh_key)
        # Signed digest protects rekey_envelopes against tampering
        self.assertIsNotNone(notice.rekey_envelopes)
        self.assertNotIn("DRONE_3", notice.rekey_envelopes)

        for idx in (0, 1, 3):
            ok, _ = drones[idx].process_revocation_notice(notice)
            self.assertTrue(ok)
            self.assertTrue(drones[idx].last_mesh_rekeyed)
            self.assertEqual(drones[idx].mesh_key, new_mesh_key)

        ok_self, _ = drones[2].process_revocation_notice(notice)
        self.assertTrue(ok_self)
        self.assertTrue(drones[2].rtl_triggered)
        self.assertIsNone(drones[2].link_key)

        # Captured DRONE_3 keys cannot decrypt surviving drones' rekey envelope OR post-revocation share
        env_d1 = notice.rekey_envelopes["DRONE_1"]
        with self.assertRaises(Exception):
            decrypt_payload(
                stolen_link_key_3,
                bytes.fromhex(env_d1["nonce_hex"]),
                bytes.fromhex(env_d1["ciphertext_hex"]),
                aad=f"REKEY:{notice.drone_id}:{notice.nonce_hex}".encode("utf-8"),
            )

        cmd, _ = gs.create_command({"action": "PATROL", "lat": 35.1, "lon": 78.1, "alt": 80}, mission_key)
        self.assertTrue(drones[0].verify_gs_command(cmd)[0])
        self.assertTrue(drones[1].verify_gs_command(cmd)[0])
        post_share = drones[0].provide_share(cmd.command_id)
        with self.assertRaises(Exception):
            decrypt_payload(
                old_mesh_key,
                bytes.fromhex(post_share.nonce_hex),
                bytes.fromhex(post_share.ciphertext_hex),
                aad=f"SHARE:{post_share.command_id}:{post_share.drone_id}:{post_share.timestamp}".encode("utf-8"),
            )
        # Surviving honest drones still reconstruct K_mission with rotated mesh_key
        a0, _ = drones[0].create_approval(cmd.command_id)
        a1, _ = drones[1].create_approval(cmd.command_id)
        self.assertTrue(drones[1].process_peer_approval(a0)[0])
        self.assertTrue(drones[1].receive_share(post_share))
        self.assertEqual(drones[1].execute_command(cmd.command_id), {"action": "PATROL", "lat": 35.1, "lon": 78.1, "alt": 80})

    def test_multi_operator_revocation_notice(self):
        """Verify m-of-n operator quorum enforcement on RevocationNotice when min_gs_signatures > 1."""
        registry = TrustRegistry(min_gs_signatures=2)
        gs = GroundStationNode()
        _, pk_cmd = gs.operators["OP_COMMANDER"]
        _, pk_saf = gs.add_operator("OP_SAFETY")
        _, pk_tac = gs.add_operator("OP_TACTICAL")
        registry.register_gs_operator("OP_COMMANDER", pk_cmd)
        registry.register_gs_operator("OP_SAFETY", pk_saf)
        registry.register_gs_operator("OP_TACTICAL", pk_tac)

        d1 = DroneNode("DRONE_1", (1, 100), threshold=2, trust_registry=registry)

        # Single-key & 1-of-3 sub-quorum revocations must be rejected
        single_rev, _ = gs.create_revocation_notice("DRONE_3", reason="ROGUE")
        self.assertFalse(d1.process_revocation_notice(single_rev)[0])
        self.assertIn("Multi-operator authorization required", d1.last_rejection_reason)

        sub_rev, _ = gs.create_revocation_notice("DRONE_3", reason="ROGUE", operator_ids=["OP_COMMANDER"])
        self.assertFalse(d1.process_revocation_notice(sub_rev)[0])
        self.assertIn("Insufficient GS operator signatures", d1.last_rejection_reason)

        # Duplicate replay from same operator ([OP_COMMANDER, OP_COMMANDER]) must be rejected
        dup_rev = sub_rev.with_operator_signatures([sub_rev.gs_signatures[0], sub_rev.gs_signatures[0]])
        self.assertFalse(d1.process_revocation_notice(dup_rev)[0])
        self.assertIn("1/2", d1.last_rejection_reason)

        # Complete 2-of-3 revocation (OP_COMMANDER + OP_TACTICAL) succeeds
        valid_rev, _ = gs.create_revocation_notice("DRONE_3", reason="ROGUE", operator_ids=["OP_COMMANDER", "OP_TACTICAL"])
        self.assertTrue(d1.process_revocation_notice(valid_rev)[0])
        self.assertTrue(registry.is_revoked("DRONE_3"))

    def test_geofence_max_radius_meters(self):
        """Verify circular max_radius_meters constraint around home coordinates in pre-vote & post-decrypt."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=2, num_shares=2)
        bounds = {
            "lat_min": 34.0, "lat_max": 36.0,
            "lon_min": 77.0, "lon_max": 79.0,
            "alt_max_m": 150.0,
            "home_lat": 35.0, "home_lon": 78.0,
            "max_radius_meters": 1000.0,
        }
        d1 = DroneNode("DRONE_1", shares[0], approval_threshold=2, reconstruct_threshold=2, trust_registry=registry, geofence_bounds=bounds)
        d2 = DroneNode("DRONE_2", shares[1], approval_threshold=2, reconstruct_threshold=2, trust_registry=registry, geofence_bounds=bounds)
        registry.register_drone("DRONE_1", d1.public_key)
        registry.register_drone("DRONE_2", d2.public_key)

        # Inside 1000m radius (~570m from (35.0, 78.0)) -> approved
        safe_wp = {"action": "PATROL", "lat": 35.004, "lon": 78.004, "alt": 80.0}
        safe_cmd, _ = gs.create_command(safe_wp, mission_key, aad=json.dumps(safe_wp, sort_keys=True).encode())
        self.assertTrue(d1.verify_gs_command(safe_cmd)[0])

        # Inside lat/lon box (34..36, 77..79) BUT > 2800m away -> rejected on radius
        far_wp = {"action": "DRIFT", "lat": 35.02, "lon": 78.02, "alt": 80.0}
        far_cmd, _ = gs.create_command(far_wp, mission_key, aad=json.dumps(far_wp, sort_keys=True).encode())
        self.assertFalse(d1.verify_gs_command(far_cmd)[0])
        self.assertIn("exceeds max radius", d1.last_rejection_reason)

    def test_byzantine_share_corruption_commitment_and_subset_retry(self):
        """Verify SHA-256 commitment rejection and subset retry fallback against corrupted peer shares."""
        registry = TrustRegistry()
        gs = GroundStationNode()
        registry.set_gs_public_key(gs.public_key)

        mesh_key = generate_mission_key()
        mission_key = generate_mission_key()
        shares = generate_shares(int.from_bytes(mission_key, "big"), threshold=3, num_shares=5)
        payload = {"action": "SUPPLY_DROP", "lat": 35.1, "lon": 78.1, "alt": 80}

        drones = [
            DroneNode(f"DRONE_{i+1}", shares[i], approval_threshold=3, reconstruct_threshold=3, trust_registry=registry, mesh_key=mesh_key)
            for i in range(5)
        ]
        for d in drones:
            registry.register_drone(d.drone_id, d.public_key)

        # Layer A: With SHA-256 share commitments registered, corrupted share from trusted DRONE_2 is blocked at ingress
        commitments = gs.compute_share_commitments({f"DRONE_{i+1}": shares[i] for i in range(5)})
        registry.set_share_commitments(commitments)

        cmd1, _ = gs.create_command(payload, mission_key)
        for d in drones:
            self.assertTrue(d.verify_gs_command(cmd1)[0])
        # Corrupt DRONE_2's internal share value before signing it honestly
        drones[1].share = (shares[1][0], (shares[1][1] + 999999) % PRIME)
        bad_share_msg = drones[1].provide_share(cmd1.command_id)
        self.assertFalse(drones[0].receive_share(bad_share_msg))
        self.assertIn("Byzantine share commitment mismatch", drones[0].last_rejection_reason)

        # Layer B: Even WITHOUT commitments configured, subset retry recovers using honest shares if > ks arrive
        reg_open = TrustRegistry()
        reg_open.set_gs_public_key(gs.public_key)
        open_drones = [
            DroneNode(f"OPEN_{i+1}", shares[i], approval_threshold=3, reconstruct_threshold=3, trust_registry=reg_open, mesh_key=mesh_key)
            for i in range(5)
        ]
        for d in open_drones:
            reg_open.register_drone(d.drone_id, d.public_key)

        cmd2, _ = gs.create_command(payload, mission_key)
        for d in open_drones:
            self.assertTrue(d.verify_gs_command(cmd2)[0])
        apps2 = [d.create_approval(cmd2.command_id)[0] for d in open_drones]
        for a in apps2[1:]:
            self.assertTrue(open_drones[0].process_peer_approval(a)[0])

        # Corrupt OPEN_2's share FIRST so collected_shares[:3] would fail without subset retry
        open_drones[1].share = (shares[1][0], (shares[1][1] + 123456) % PRIME)
        for d in (open_drones[1], open_drones[2], open_drones[3], open_drones[4]):
            sh_msg = d.provide_share(cmd2.command_id)
            self.assertTrue(open_drones[0].receive_share(sh_msg))
        self.assertEqual(open_drones[0].execute_command(cmd2.command_id), payload)

    def test_signed_registry_bundle_and_anti_poisoning(self):
        """Verify GS Falcon-512 signing on registry bundles rejects unsigned, tampered, forged, and replayed updates."""
        gs = GroundStationNode()
        rogue_gs = GroundStationNode()
        registry = TrustRegistry()
        registry.set_gs_public_key(gs.public_key)

        drone = DroneNode("DRONE_1", (1, 100), threshold=2, trust_registry=registry)
        bundle = {
            "peer_registry": {"DRONE_1": drone.public_key.hex()},
            "share_commitments": gs.compute_share_commitments({"DRONE_1": (1, 100)}),
            "encrypted_shares": {},
        }

        # 1. Valid GS-signed bundle passes
        signed = gs.sign_registry_bundle(bundle)
        ok, _ = drone.verify_registry_bundle(signed)
        self.assertTrue(ok)

        # 2. Replay of identical signed bundle is rejected
        ok_replay, reason_replay = drone.verify_registry_bundle(signed)
        self.assertFalse(ok_replay)
        self.assertIn("Replay", reason_replay)

        # 3. Tampering with share_commitments or peer_registry invalidates GS signature
        signed_fresh = gs.sign_registry_bundle(bundle)
        tampered = dict(signed_fresh)
        tampered["share_commitments"] = {"DRONE_1": "00" * 32}
        ok_tamper, reason_tamper = drone.verify_registry_bundle(tampered)
        self.assertFalse(ok_tamper)
        self.assertIn("Invalid Ground Station signature", reason_tamper)

        # 4. Unsigned registry bundle is rejected
        ok_unsigned, reason_unsigned = drone.verify_registry_bundle(bundle)
        self.assertFalse(ok_unsigned)
        self.assertIn("Unsigned", reason_unsigned)

        # 5. Registry bundle signed by rogue GS is rejected
        rogue_signed = rogue_gs.sign_registry_bundle(bundle)
        ok_rogue, reason_rogue = drone.verify_registry_bundle(rogue_signed)
        self.assertFalse(ok_rogue)
        self.assertIn("Invalid Ground Station signature", reason_rogue)

    def test_approval_command_digest_binding_prevents_equivocation(self):
        """Approvals must bind command.digest() so cross-payload command_id reuse is rejected."""
        gs = GroundStationNode()
        registry = TrustRegistry()
        registry.set_gs_public_key(gs.public_key)
        key = generate_mission_key()
        shares = generate_shares(int.from_bytes(key, "big"), threshold=2, num_shares=2)

        d1 = DroneNode("DRONE_1", shares[0], threshold=2, trust_registry=registry)
        d2 = DroneNode("DRONE_2", shares[1], threshold=2, trust_registry=registry)

        cmd_safe, _ = gs.create_command({"action": "HOVER"}, key, command_id="CMD_DUP")
        cmd_evil, _ = gs.create_command({"action": "DIVE"}, key, command_id="CMD_DUP")

        self.assertTrue(d1.verify_gs_command(cmd_safe)[0])
        self.assertTrue(d2.verify_gs_command(cmd_evil)[0])

        app_safe, _ = d1.create_approval("CMD_DUP")
        self.assertEqual(app_safe.command_digest_hex, cmd_safe.digest().hex())

        # DRONE_2 holds cmd_evil with the same command_id -> must reject approval bound to cmd_safe
        ok_equiv, _ = d2.process_peer_approval(app_safe)
        self.assertFalse(ok_equiv)
        self.assertIn("command_digest mismatch", d2.last_rejection_reason)


if __name__ == "__main__":
    unittest.main()



