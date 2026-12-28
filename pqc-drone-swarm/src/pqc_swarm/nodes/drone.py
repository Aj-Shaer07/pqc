"""Autonomous Drone Node with decentralized threshold verification, anti-replay, and execution."""

import hmac
import itertools
import json
import math
import secrets
import threading
import time
from typing import Dict, List, Optional, Set, Tuple, Any
from pqc_swarm.crypto.falcon import FalconSigner
from pqc_swarm.crypto.sss import reconstruct_secret, validate_share, verify_share_commitment, PRIME
from pqc_swarm.crypto.aead import encrypt_payload, decrypt_payload
from pqc_swarm.crypto.anti_replay import AntiReplayFilter
from pqc_swarm.models.messages import (
    CommandMessage,
    ApprovalMessage,
    ShareMessage,
    RevocationNotice,
    HeartbeatMessage,
    compute_registry_digest,
)
from pqc_swarm.models.registry import TrustRegistry


class DroneNode:
    """
    Decentralized Autonomous Drone.
    Holds its own keypair, Shamir share, trust registry, anti-replay filter, and optional mesh_key.
    Independently verifies GS commands, checks peer approvals, profiles performance metrics,
    decrypts broadcast-encrypted shares, and executes payload upon reaching threshold.
    """

    def __init__(
        self,
        drone_id: str,
        share: Tuple[int, int],
        threshold: Optional[int] = None,
        trust_registry: TrustRegistry = None,
        signer: Optional[FalconSigner] = None,
        anti_replay: Optional[AntiReplayFilter] = None,
        freshness_window_sec: float = 5.0,
        mesh_key: Optional[bytes] = None,
        approval_threshold: Optional[int] = None,
        reconstruct_threshold: Optional[int] = None,
        keypair: Optional[Tuple[bytes, bytes]] = None,
        geofence_bounds: Optional[Dict[str, float]] = None,
        link_key: Optional[bytes] = None,
    ):
        self.drone_id = drone_id
        self.share = share  # (x, y)
        self.approval_threshold = approval_threshold if approval_threshold is not None else (threshold if threshold is not None else 3)
        self.reconstruct_threshold = reconstruct_threshold if reconstruct_threshold is not None else (threshold if threshold is not None else self.approval_threshold)
        self.threshold = self.reconstruct_threshold
        self.ka = self.approval_threshold
        self.ks = self.reconstruct_threshold
        self.trust_registry = trust_registry
        self.signer = signer or FalconSigner(512)
        self.anti_replay = anti_replay or AntiReplayFilter(window_seconds=freshness_window_sec)
        self.mesh_key = mesh_key
        self.link_key = link_key
        self.geofence_bounds = geofence_bounds
        self.last_mesh_rekeyed = False
        self._state_lock = threading.RLock()

        if keypair is not None:
            self.private_key, self.public_key = keypair
            self.keygen_time = 0.0
        else:
            start = time.perf_counter()
            self.private_key, self.public_key = self.signer.keygen()
            self.keygen_time = time.perf_counter() - start

        # Register self in trust registry
        self.trust_registry.register_drone(self.drone_id, self.public_key)

        # Internal decentralized tracking state per command
        # command_id -> set of drone_ids that provided verified approvals
        self.peer_approvals: Dict[str, Set[str]] = {}
        # command_id -> list of verified (x, y) shares
        self.collected_shares: Dict[str, List[Tuple[int, int]]] = {}
        # command_id -> set of drone_ids that contributed verified shares (prevents single-drone share inflation)
        self.share_contributors: Dict[str, Set[str]] = {}
        # Cached active commands: command_id -> CommandMessage
        self.known_commands: Dict[str, CommandMessage] = {}

        # Detailed performance metrics per command_id
        self.command_metrics: Dict[str, Dict[str, Any]] = {}
        self.last_rejection_reason: Optional[str] = None

        # Part 2: Dynamic churn, heartbeat liveness & autonomous RTL fail-safe state
        self.rtl_triggered: bool = False
        self.failsafe_reason: Optional[str] = None
        self.peer_heartbeats: Dict[str, float] = {self.drone_id: time.time()}

    @staticmethod
    def _haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Compute great-circle distance in meters between two WGS84 coordinates."""
        earth_r = 6_371_000.0
        p1, p2 = math.radians(lat1), math.radians(lat2)
        dp = math.radians(lat2 - lat1)
        dl = math.radians(lon2 - lon1)
        a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
        return 2.0 * earth_r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))

    def validate_geofence(self, data: Any) -> Tuple[bool, str]:
        """
        Validate operational coordinates against local autonomous geofence bounds
        (bounding box, ceiling altitude, and optional radial distance from home).
        Returns (is_valid, reason).
        """
        if not self.geofence_bounds or not isinstance(data, dict):
            return True, "No geofence constraints"

        lat_min = self.geofence_bounds.get("lat_min", self.geofence_bounds.get("min_lat", -90.0))
        lat_max = self.geofence_bounds.get("lat_max", self.geofence_bounds.get("max_lat", 90.0))
        lon_min = self.geofence_bounds.get("lon_min", self.geofence_bounds.get("min_lon", -180.0))
        lon_max = self.geofence_bounds.get("lon_max", self.geofence_bounds.get("max_lon", 180.0))
        alt_max = self.geofence_bounds.get("alt_max_m", self.geofence_bounds.get("max_alt_m", self.geofence_bounds.get("alt_max", 1000.0)))
        max_radius_m = self.geofence_bounds.get("max_radius_meters", self.geofence_bounds.get("max_radius_m"))
        home_lat = self.geofence_bounds.get("home_lat")
        home_lon = self.geofence_bounds.get("home_lon")

        coords_to_check = []
        lat = data.get("lat", data.get("latitude"))
        lon = data.get("lon", data.get("longitude"))
        alt = data.get("alt_m", data.get("altitude_m", data.get("alt", 0.0)))

        if lat is not None and lon is not None:
            coords_to_check.append((float(lat), float(lon), float(alt)))

        waypoints = data.get("waypoints", [])
        if isinstance(waypoints, list):
            for wp in waypoints:
                if isinstance(wp, dict):
                    w_lat = wp.get("lat", wp.get("latitude"))
                    w_lon = wp.get("lon", wp.get("longitude"))
                    w_alt = wp.get("alt_m", wp.get("altitude_m", 0.0))
                    if w_lat is not None and w_lon is not None:
                        coords_to_check.append((float(w_lat), float(w_lon), float(w_alt)))
                elif isinstance(wp, (list, tuple)) and len(wp) >= 2:
                    w_alt = float(wp[2]) if len(wp) >= 3 else 0.0
                    coords_to_check.append((float(wp[0]), float(wp[1]), w_alt))

        if not coords_to_check:
            return True, "No spatial coordinates in payload"

        for c_lat, c_lon, c_alt in coords_to_check:
            if not (lat_min <= c_lat <= lat_max):
                return False, f"Geofence violation: Latitude {c_lat:.4f} outside safe boundary [{lat_min}, {lat_max}]"
            if not (lon_min <= c_lon <= lon_max):
                return False, f"Geofence violation: Longitude {c_lon:.4f} outside safe boundary [{lon_min}, {lon_max}]"
            if c_alt > alt_max:
                return False, f"Geofence violation: Altitude {c_alt:.1f}m exceeds ceiling {alt_max:.1f}m"
            if max_radius_m is not None and home_lat is not None and home_lon is not None:
                dist_m = self._haversine_meters(float(home_lat), float(home_lon), c_lat, c_lon)
                if dist_m > float(max_radius_m):
                    return (
                        False,
                        f"Geofence violation: Distance {dist_m:.1f}m from home exceeds max radius {float(max_radius_m):.1f}m",
                    )

        return True, "Coordinates within authorized geofence"

    def _verify_gs_authorization(
        self,
        digest: bytes,
        single_sig_hex: str,
        multi_sigs: Optional[Tuple[Tuple[str, str], ...]],
        issuer_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Shared single-operator and m-of-n multi-operator GS signature check."""
        min_required = self.trust_registry.min_gs_signatures
        if multi_sigs:
            valid_operators: Set[str] = set()
            for op_id, sig_hex in multi_sigs:
                op_pk = self.trust_registry.get_gs_operator_key(op_id)
                if not op_pk:
                    continue
                try:
                    if self.signer.verify(op_pk, digest, bytes.fromhex(sig_hex)):
                        valid_operators.add(op_id)
                except Exception:
                    pass
            if len(valid_operators) >= min_required:
                return True, None
            return False, f"Insufficient GS operator signatures: {len(valid_operators)}/{min_required} verified"

        if min_required > 1:
            return (
                False,
                f"Multi-operator authorization required ({min_required} operators), "
                "but message only has a single signature",
            )

        gs_pk = (
            (self.trust_registry.get_gs_operator_key(issuer_id) if issuer_id else None)
            or self.trust_registry.gs_public_key
        )
        if not gs_pk:
            return False, "No GS public key in trust registry"
        try:
            ok = self.signer.verify(gs_pk, digest, bytes.fromhex(single_sig_hex))
        except Exception:
            ok = False
        return (True, None) if ok else (False, "Invalid Ground Station digital signature")

    def verify_gs_command(
        self,
        command: CommandMessage,
        current_time: Optional[float] = None,
    ) -> Tuple[bool, float]:
        """
        Verify the Ground Station signature on an incoming command with anti-replay checks,
        multi-operator threshold authorization, and autonomous geofence validation.
        Returns (is_valid, elapsed_seconds).
        """
        start = time.perf_counter()

        if self.rtl_triggered:
            self.last_rejection_reason = f"Node in FAILSAFE_RTL ({self.failsafe_reason})"
            return False, time.perf_counter() - start

        # 1. Anti-Replay and Freshness verification
        cmd_identifier = f"CMD:{command.command_id}:{command.nonce_hex}"
        is_fresh, reason = self.anti_replay.check_freshness(
            cmd_identifier, command.timestamp, current_time=current_time
        )
        if not is_fresh:
            self.last_rejection_reason = reason
            return False, time.perf_counter() - start

        # 2. Check Signatures: Multi-Operator vs Single-Operator
        is_valid, rejection_reason = self._verify_gs_authorization(
            command.digest(), command.gs_signature_hex, command.gs_signatures
        )
        elapsed = time.perf_counter() - start

        if not is_valid:
            self.last_rejection_reason = rejection_reason or "Signature verification failed"
            return False, elapsed

        # 3. Pre-Voting Geofence Inspection on AAD Manifest (if present)
        if command.aad_hex:
            try:
                aad_bytes = bytes.fromhex(command.aad_hex)
                aad_data = json.loads(aad_bytes.decode("utf-8"))
                if isinstance(aad_data, dict):
                    geo_ok, geo_reason = self.validate_geofence(aad_data)
                    if not geo_ok:
                        self.last_rejection_reason = geo_reason
                        return False, elapsed
            except Exception:
                pass

        self.anti_replay.record_seen(cmd_identifier, command.timestamp, current_time=current_time)
        self.last_rejection_reason = None
        self.known_commands[command.command_id] = command
        if command.command_id not in self.peer_approvals:
            self.peer_approvals[command.command_id] = set()
        if command.command_id not in self.collected_shares:
            self.collected_shares[command.command_id] = []

        # Initialize command performance metrics
        self.command_metrics[command.command_id] = {
            "command_id": command.command_id,
            "drone_id": self.drone_id,
            "command_timestamp": command.timestamp,
            "received_timestamp": time.time(),
            "gs_verify_time_ms": round(elapsed * 1000, 3),
            "approval_create_time_ms": 0.0,
            "peer_verify_times_ms": [],
            "reconstruct_time_ms": 0.0,
            "decrypt_time_ms": 0.0,
            "total_consensus_time_ms": 0.0,
        }
        return True, elapsed

    def create_approval(self, command_id: str) -> Tuple[ApprovalMessage, float]:
        """
        Sign and issue an approval for a verified command.
        Returns (approval_message, elapsed_seconds).
        """
        if self.rtl_triggered:
            raise RuntimeError(f"Cannot approve command {command_id}: node in FAILSAFE_RTL ({self.failsafe_reason})")

        known_cmd = self.known_commands.get(command_id)
        cmd_digest_hex = known_cmd.digest().hex() if known_cmd is not None else ""

        unsigned_app = ApprovalMessage(
            command_id=command_id,
            drone_id=self.drone_id,
            timestamp=time.time(),
            signature_hex="",
            command_digest_hex=cmd_digest_hex,
        )

        start = time.perf_counter()
        sig = self.signer.sign(self.private_key, unsigned_app.digest())
        elapsed = time.perf_counter() - start

        signed_app = ApprovalMessage(
            command_id=command_id,
            drone_id=self.drone_id,
            timestamp=unsigned_app.timestamp,
            signature_hex=sig.hex(),
            command_digest_hex=cmd_digest_hex,
        )

        # Self-approval recorded locally
        with self._state_lock:
            self.peer_approvals.setdefault(command_id, set()).add(self.drone_id)
            self.share_contributors.setdefault(command_id, set()).add(self.drone_id)
            stored = self.collected_shares.setdefault(command_id, [])
            if not any(s[0] == self.share[0] for s in stored):
                stored.append(self.share)

            if command_id in self.command_metrics:
                self.command_metrics[command_id]["approval_create_time_ms"] = round(elapsed * 1000, 3)

        return signed_app, elapsed

    def process_peer_approval(
        self,
        approval: ApprovalMessage,
        current_time: Optional[float] = None,
    ) -> Tuple[bool, float]:
        """
        Decentralized verification of peer drone approvals with anti-replay checks.
        Ensures freshness, sender trust, and Falcon signature validity.
        """
        start = time.perf_counter()

        # 0. Drop revoked peers prior to signature verification
        if self.trust_registry.is_revoked(approval.drone_id):
            self.last_rejection_reason = f"Revoked drone rejected: {approval.drone_id}"
            return False, time.perf_counter() - start

        # 1. Anti-Replay and Freshness verification
        app_identifier = f"APP:{approval.command_id}:{approval.drone_id}"
        is_fresh, reason = self.anti_replay.check_freshness(
            app_identifier, approval.timestamp, current_time=current_time
        )
        if not is_fresh:
            self.last_rejection_reason = reason
            elapsed = time.perf_counter() - start
            return False, elapsed

        # 2. Check Trust Registry
        if not self.trust_registry.is_trusted(approval.drone_id):
            self.last_rejection_reason = f"Untrusted drone: {approval.drone_id}"
            elapsed = time.perf_counter() - start
            return False, elapsed

        peer_pk = self.trust_registry.get_public_key(approval.drone_id)
        if not peer_pk:
            self.last_rejection_reason = f"Missing public key for drone: {approval.drone_id}"
            elapsed = time.perf_counter() - start
            return False, elapsed

        # 3. Falcon-512 Signature verification
        sig_bytes = bytes.fromhex(approval.signature_hex)
        is_valid = self.signer.verify(peer_pk, approval.digest(), sig_bytes)
        elapsed = time.perf_counter() - start

        if is_valid:
            known_cmd = self.known_commands.get(approval.command_id)
            if known_cmd is not None:
                expected_digest = known_cmd.digest().hex()
                if not approval.command_digest_hex or not hmac.compare_digest(
                    approval.command_digest_hex, expected_digest
                ):
                    self.last_rejection_reason = (
                        f"Approval command_digest mismatch from peer {approval.drone_id}"
                    )
                    return False, elapsed

            self.anti_replay.record_seen(app_identifier, approval.timestamp, current_time=current_time)
            with self._state_lock:
                self.last_rejection_reason = None
                self.peer_approvals.setdefault(approval.command_id, set()).add(approval.drone_id)
                if approval.command_id in self.command_metrics:
                    self.command_metrics[approval.command_id]["peer_verify_times_ms"].append(
                        round(elapsed * 1000, 3)
                    )
        else:
            self.last_rejection_reason = f"Invalid signature from peer {approval.drone_id}"

        return is_valid, elapsed

    def provide_share(self, command_id: str) -> ShareMessage:
        """
        Provide this drone's Shamir share signed for the given command.
        If mesh_key is configured, the share coordinates (x, y) are encrypted using
        ChaCha20-Poly1305 AEAD broadcast encryption with anti-replay timestamp & nonce,
        ensuring complete wire confidentiality on the MQTT broadcast channel.
        """
        if self.rtl_triggered:
            raise RuntimeError(f"Cannot provide share for {command_id}: node in FAILSAFE_RTL ({self.failsafe_reason})")
        now = time.time()
        if self.mesh_key:
            # Broadcast Encryption: Encrypt (x, y) payload
            share_payload = {"x": self.share[0], "y": self.share[1]}
            aad = f"SHARE:{command_id}:{self.drone_id}:{now}".encode("utf-8")
            nonce, ciphertext = encrypt_payload(self.mesh_key, share_payload, aad=aad)

            share_msg = ShareMessage(
                command_id=command_id,
                drone_id=self.drone_id,
                x=0,
                y=0,
                timestamp=now,
                nonce_hex=nonce.hex(),
                ciphertext_hex=ciphertext.hex(),
                is_encrypted=True,
            )
        else:
            share_msg = ShareMessage(
                command_id=command_id,
                drone_id=self.drone_id,
                x=self.share[0],
                y=self.share[1],
                timestamp=now,
                is_encrypted=False,
            )

        sig = self.signer.sign(self.private_key, share_msg.digest())
        return share_msg.with_signature(sig)

    def receive_share(
        self,
        share_msg: ShareMessage,
        current_time: Optional[float] = None,
    ) -> bool:
        """
        Verify peer share signature, anti-replay freshness, decrypt AEAD ciphertext if encrypted,
        validate field coordinates, enforce single-drone quota, and store verified share.
        """
        # 0. Drop revoked peers before signature/AEAD verification
        if self.trust_registry.is_revoked(share_msg.drone_id):
            self.last_rejection_reason = f"Revoked drone rejected: {share_msg.drone_id}"
            return False

        # 1. Anti-Replay check if timestamp is present
        share_identifier = ""
        if share_msg.timestamp > 0.0:
            share_identifier = f"SHARE:{share_msg.command_id}:{share_msg.drone_id}"
            is_fresh, reason = self.anti_replay.check_freshness(
                share_identifier, share_msg.timestamp, current_time=current_time
            )
            if not is_fresh:
                self.last_rejection_reason = reason
                return False

        # 2. Check Trust Registry
        if not self.trust_registry.is_trusted(share_msg.drone_id):
            self.last_rejection_reason = f"Untrusted drone: {share_msg.drone_id}"
            return False

        peer_pk = self.trust_registry.get_public_key(share_msg.drone_id)
        if not peer_pk:
            self.last_rejection_reason = f"Missing public key for drone: {share_msg.drone_id}"
            return False

        # 3. Falcon-512 Signature verification
        sig_bytes = bytes.fromhex(share_msg.signature_hex)
        if not self.signer.verify(peer_pk, share_msg.digest(), sig_bytes):
            self.last_rejection_reason = f"Invalid signature from peer {share_msg.drone_id}"
            return False

        # 4. Decrypt share if encrypted
        if share_msg.is_encrypted:
            if not self.mesh_key:
                self.last_rejection_reason = "Cannot decrypt share: node has no mesh_key configured"
                return False

            try:
                nonce = bytes.fromhex(share_msg.nonce_hex)
                ciphertext = bytes.fromhex(share_msg.ciphertext_hex)
                aad = f"SHARE:{share_msg.command_id}:{share_msg.drone_id}:{share_msg.timestamp}".encode("utf-8")
                share_coords = decrypt_payload(self.mesh_key, nonce, ciphertext, aad=aad)
                share_x = int(share_coords["x"])
                share_y = int(share_coords["y"])
            except Exception as e:
                self.last_rejection_reason = f"Decryption/AEAD authentication failure for share from {share_msg.drone_id}: {e}"
                return False
        else:
            share_x = share_msg.x
            share_y = share_msg.y

        # Validate coordinate field bounds (prevents x=0 or out-of-field elements)
        if not validate_share((share_x, share_y)):
            self.last_rejection_reason = f"Invalid share coordinates ({share_x}, {share_y}) out of prime field bounds"
            return False

        # Verify SHA-256 Byzantine share commitment if GS published commitments
        expected_commit = self.trust_registry.get_share_commitment(share_msg.drone_id)
        if expected_commit and not verify_share_commitment((share_x, share_y), expected_commit, drone_id=share_msg.drone_id):
            self.last_rejection_reason = f"Byzantine share commitment mismatch from {share_msg.drone_id}"
            return False

        with self._state_lock:
            # Enforce single-share quota per contributing peer drone
            contributors = self.share_contributors.setdefault(share_msg.command_id, set())
            if share_msg.drone_id in contributors:
                self.last_rejection_reason = f"Duplicate share submission from peer {share_msg.drone_id}"
                return False

            stored = self.collected_shares.setdefault(share_msg.command_id, [])
            if any(s[0] == share_x for s in stored):
                self.last_rejection_reason = f"Duplicate share coordinate x={share_x} for command {share_msg.command_id}"
                return False

            # 5. Record verified identifier in anti-replay cache
            if share_identifier and share_msg.timestamp > 0.0:
                self.anti_replay.record_seen(share_identifier, share_msg.timestamp, current_time=current_time)

            contributors.add(share_msg.drone_id)
            stored.append((share_x, share_y))
            self.last_rejection_reason = None
            return True

    def can_release_share(self, command_id: str) -> bool:
        """Check if approval threshold ka is satisfied to release Shamir share."""
        with self._state_lock:
            approvals = self.peer_approvals.get(command_id, set())
            return len(approvals) >= self.approval_threshold

    def can_execute(self, command_id: str) -> bool:
        """Check if local execution condition is satisfied (approvals >= ka and shares >= ks)."""
        with self._state_lock:
            approvals = self.peer_approvals.get(command_id, set())
            shares = self.collected_shares.get(command_id, [])
            return len(approvals) >= self.approval_threshold and len(shares) >= self.reconstruct_threshold

    @staticmethod
    def _reconstruct_and_decrypt(
        shares_subset: List[Tuple[int, int]],
        nonce: bytes,
        ciphertext: bytes,
        aad: bytes,
    ) -> Tuple[Optional[Dict[str, Any]], float, float]:
        """Attempt Lagrange secret reconstruction and ChaCha20-Poly1305 decryption on a ks-share subset."""
        recon_start = time.perf_counter()
        reconstructed_key_int = reconstruct_secret(shares_subset)
        recon_elapsed = time.perf_counter() - recon_start
        mission_key = reconstructed_key_int.to_bytes(32, byteorder="big")
        decrypt_start = time.perf_counter()
        payload = decrypt_payload(mission_key, nonce, ciphertext, aad=aad)
        decrypt_elapsed = time.perf_counter() - decrypt_start
        return payload, recon_elapsed, decrypt_elapsed

    def execute_command(self, command_id: str) -> Optional[Dict[str, Any]]:
        """
        Reconstruct mission key locally from collected shares and decrypt the command payload.
        Uses bounded subset retry if > ks shares exist and one share was Byzantine-corrupted.
        """
        with self._state_lock:
            if self.rtl_triggered or not self.can_execute(command_id):
                return None

            command = self.known_commands.get(command_id)
            if not command:
                return None

            all_shares = list(self.collected_shares[command_id])

        nonce = bytes.fromhex(command.nonce_hex)
        ciphertext = bytes.fromhex(command.ciphertext_hex)
        aad = bytes.fromhex(command.aad_hex)
        ks = self.reconstruct_threshold

        payload: Optional[Dict[str, Any]] = None
        recon_elapsed = 0.0
        decrypt_elapsed = 0.0

        # Fast path: first ks shares; bounded fallback over subsets if Byzantine share corruption occurs
        max_attempts = 64
        for attempt_idx, subset in enumerate(itertools.combinations(all_shares, ks)):
            if attempt_idx >= max_attempts:
                break
            try:
                payload, recon_elapsed, decrypt_elapsed = self._reconstruct_and_decrypt(
                    list(subset), nonce, ciphertext, aad
                )
                break
            except Exception:
                continue

        if payload is None:
            self.last_rejection_reason = "Byzantine/corrupted share reconstruction or AEAD decryption failed"
            return None

        # Autonomous safety policy: validate geofence on decrypted mission payload
        geo_ok, geo_reason = self.validate_geofence(payload)
        if not geo_ok:
            self.last_rejection_reason = f"Execution aborted: {geo_reason}"
            return None

        exec_time = time.time()
        total_consensus_time = (exec_time - command.timestamp) * 1000
        if command_id in self.command_metrics:
            m = self.command_metrics[command_id]
            m["reconstruct_time_ms"] = round(recon_elapsed * 1000, 3)
            m["decrypt_time_ms"] = round(decrypt_elapsed * 1000, 3)
            m["total_consensus_time_ms"] = round(total_consensus_time, 2)
            m["executed_timestamp"] = exec_time
            m["approvals_count"] = len(self.peer_approvals.get(command_id, set()))
            m["shares_count"] = len(self.collected_shares.get(command_id, []))

        return payload

    def get_metrics(self, command_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve recorded performance metrics for a given command."""
        return self.command_metrics.get(command_id)

    # =========================================================================
    # Part 2: Signed Network Revocation, Heartbeat Tracking & Autonomous RTL
    # =========================================================================

    def receive_encrypted_share(self, envelope: Dict[str, str]) -> bool:
        """Decrypt and install this drone's initial/replacement Shamir share using its pairwise link key."""
        if not self.link_key or not isinstance(envelope, dict):
            self.last_rejection_reason = "No pairwise link key or malformed share envelope"
            return False
        try:
            nonce = bytes.fromhex(envelope["nonce_hex"])
            ciphertext = bytes.fromhex(envelope["ciphertext_hex"])
            aad = f"PROVISION:{self.drone_id}".encode("utf-8")
            data = decrypt_payload(self.link_key, nonce, ciphertext, aad=aad)
            if data.get("drone_id") != self.drone_id:
                self.last_rejection_reason = "Share envelope drone_id mismatch"
                return False
            share = (int(data["x"]), int(data["y"]))
            if not validate_share(share):
                self.last_rejection_reason = "Decrypted share out of prime field bounds"
                return False
            with self._state_lock:
                self.share = share
                self.last_rejection_reason = None
            return True
        except Exception as e:
            self.last_rejection_reason = f"Encrypted share decryption failed: {e}"
            return False

    def trigger_failsafe_rtl(self, reason: str) -> None:
        """
        Autonomous Return-to-Launch fail-safe: abort pending missions and
        zeroize in-memory Shamir shares, pairwise link keys, and mesh session keys.
        """
        with self._state_lock:
            self.rtl_triggered = True
            self.failsafe_reason = reason
            self.share = (0, 0)
            self.mesh_key = None
            self.link_key = None
            self.known_commands.clear()
            self.peer_approvals.clear()
            self.collected_shares.clear()
            self.share_contributors.clear()

    def process_revocation_notice(
        self,
        notice: RevocationNotice,
        current_time: Optional[float] = None,
    ) -> Tuple[bool, float]:
        """
        Verify a GS-signed RevocationNotice, eject the target drone from TrustRegistry,
        rotate the shared mesh_key if a pairwise rekey envelope is attached,
        purge the revoked drone's pending votes/shares, and evaluate self/quorum impact.
        """
        start = time.perf_counter()
        self.last_mesh_rekeyed = False
        rev_identifier = f"REVOKE:{notice.drone_id}:{notice.nonce_hex}"
        is_fresh, reason = self.anti_replay.check_freshness(
            rev_identifier, notice.timestamp, current_time=current_time
        )
        if not is_fresh:
            self.last_rejection_reason = reason
            return False, time.perf_counter() - start

        is_valid, rej_reason = self._verify_gs_authorization(
            notice.digest(), notice.signature_hex, notice.gs_signatures, issuer_id=notice.issuer_id
        )
        elapsed = time.perf_counter() - start
        if not is_valid:
            self.last_rejection_reason = rej_reason or "Invalid Ground Station signature on RevocationNotice"
            return False, elapsed

        self.anti_replay.record_seen(rev_identifier, notice.timestamp, current_time=current_time)
        with self._state_lock:
            self.trust_registry.revoke_drone(notice.drone_id)
            self.peer_heartbeats.pop(notice.drone_id, None)
            for cid in list(self.peer_approvals.keys()):
                self.peer_approvals[cid].discard(notice.drone_id)
            for cid in list(self.share_contributors.keys()):
                self.share_contributors[cid].discard(notice.drone_id)
            if notice.drone_id == self.drone_id:
                self.trigger_failsafe_rtl(f"SELF_REVOKED ({notice.reason})")
            elif notice.rekey_envelopes and self.drone_id in notice.rekey_envelopes and self.link_key:
                env = notice.rekey_envelopes[self.drone_id]
                try:
                    rekey_aad = f"REKEY:{notice.drone_id}:{notice.nonce_hex}".encode("utf-8")
                    rk = decrypt_payload(
                        self.link_key,
                        bytes.fromhex(env["nonce_hex"]),
                        bytes.fromhex(env["ciphertext_hex"]),
                        aad=rekey_aad,
                    )
                    new_mk = bytes.fromhex(rk["mesh_key_hex"])
                    if rk.get("revoked_drone_id") == notice.drone_id and len(new_mk) == 32:
                        self.mesh_key = new_mk
                        self.collected_shares.clear()
                        self.share_contributors.clear()
                        self.last_mesh_rekeyed = True
                except Exception:
                    pass
            self.last_rejection_reason = None

        return True, elapsed

    def create_heartbeat(self, status: str = "ACTIVE") -> HeartbeatMessage:
        """Create and Falcon-512 sign a peer liveness heartbeat."""
        with self._state_lock:
            now = time.time()
            self.peer_heartbeats[self.drone_id] = now
        unsigned = HeartbeatMessage(drone_id=self.drone_id, timestamp=now, status=status)
        sig = self.signer.sign(self.private_key, unsigned.digest())
        return unsigned.with_signature(sig)

    def receive_heartbeat(
        self,
        heartbeat: HeartbeatMessage,
        current_time: Optional[float] = None,
    ) -> bool:
        """Verify peer heartbeat (dropping revoked nodes prior to verification) and update liveness."""
        if self.trust_registry.is_revoked(heartbeat.drone_id):
            self.last_rejection_reason = f"Revoked drone heartbeat dropped: {heartbeat.drone_id}"
            return False
        if not self.trust_registry.is_trusted(heartbeat.drone_id):
            self.last_rejection_reason = f"Untrusted drone heartbeat: {heartbeat.drone_id}"
            return False

        now = current_time if current_time is not None else time.time()
        if abs(now - heartbeat.timestamp) > self.anti_replay.window_seconds:
            self.last_rejection_reason = "Stale peer heartbeat"
            return False

        peer_pk = self.trust_registry.get_public_key(heartbeat.drone_id)
        if not peer_pk:
            return False
        try:
            sig_bytes = bytes.fromhex(heartbeat.signature_hex)
            if not self.signer.verify(peer_pk, heartbeat.digest(), sig_bytes):
                self.last_rejection_reason = f"Invalid heartbeat signature from {heartbeat.drone_id}"
                return False
        except Exception:
            return False

        with self._state_lock:
            self.peer_heartbeats[heartbeat.drone_id] = heartbeat.timestamp
            self.last_rejection_reason = None
        return True

    def active_peer_count(
        self,
        timeout_sec: float = 15.0,
        current_time: Optional[float] = None,
    ) -> int:
        """Count active unrevoked peers (including self when unrevoked) whose heartbeat is fresh."""
        now = current_time if current_time is not None else time.time()
        with self._state_lock:
            if not self.rtl_triggered and not self.trust_registry.is_revoked(self.drone_id):
                self.peer_heartbeats[self.drone_id] = now

            count = 0
            for d_id, ts in list(self.peer_heartbeats.items()):
                if self.trust_registry.is_revoked(d_id):
                    self.peer_heartbeats.pop(d_id, None)
                    continue
                if d_id == self.drone_id or self.trust_registry.is_trusted(d_id):
                    if (now - ts) <= timeout_sec:
                        count += 1
            return count

    def check_quorum_collapse(
        self,
        timeout_sec: float = 15.0,
        current_time: Optional[float] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if active unrevoked drone count dropped below ka or ks.
        If collapsed, autonomously trigger FAILSAFE_RTL and zeroize ephemeral shares.
        """
        with self._state_lock:
            if self.rtl_triggered:
                return True, self.failsafe_reason
            n_active = self.active_peer_count(timeout_sec=timeout_sec, current_time=current_time)
            if n_active < self.approval_threshold or n_active < self.reconstruct_threshold:
                reason = (
                    f"QUORUM_COLLAPSE: active={n_active} < required "
                    f"(ka={self.approval_threshold}, ks={self.reconstruct_threshold})"
                )
                self.trigger_failsafe_rtl(reason)
                return True, reason
            return False, None

    def verify_registry_bundle(
        self,
        bundle: Dict[str, Any],
        current_time: Optional[float] = None,
    ) -> Tuple[bool, str]:
        """
        Verify Falcon-512 signature and anti-replay freshness on a GS registry bundle
        before trusting peer_registry, share_commitments, or encrypted_shares.
        """
        gs_pk = self.trust_registry.gs_public_key
        if not gs_pk:
            self.last_rejection_reason = "No pinned GS public key in trust registry"
            return False, self.last_rejection_reason

        sig_hex = bundle.get("registry_sig_hex")
        nonce_hex = bundle.get("registry_nonce_hex")
        ts = bundle.get("registry_timestamp")
        if (
            not isinstance(sig_hex, str)
            or not sig_hex
            or not isinstance(nonce_hex, str)
            or not nonce_hex
            or not isinstance(ts, (int, float))
        ):
            self.last_rejection_reason = "Unsigned or malformed registry bundle"
            return False, self.last_rejection_reason

        reg_identifier = f"REG:{nonce_hex}"
        is_fresh, reason = self.anti_replay.check_freshness(
            reg_identifier, float(ts), current_time=current_time
        )
        if not is_fresh:
            self.last_rejection_reason = reason
            return False, reason

        try:
            digest = compute_registry_digest(bundle)
            if not self.signer.verify(gs_pk, digest, bytes.fromhex(sig_hex)):
                self.last_rejection_reason = "Invalid Ground Station signature on registry bundle"
                return False, self.last_rejection_reason
        except Exception:
            self.last_rejection_reason = "Malformed Ground Station signature on registry bundle"
            return False, self.last_rejection_reason

        self.anti_replay.record_seen(reg_identifier, float(ts), current_time=current_time)
        self.last_rejection_reason = None
        return True, "OK"
