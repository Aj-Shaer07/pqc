"""Ground Station implementation generating and dispatching mission commands."""

import time
import secrets
from typing import Any, Dict, Optional, Tuple, List
from pqc_swarm.crypto.falcon import FalconSigner
from pqc_swarm.crypto.aead import encrypt_payload, generate_mission_key
from pqc_swarm.crypto.sss import compute_share_commitment, generate_replacement_share
from pqc_swarm.models.messages import CommandMessage, RevocationNotice, compute_registry_digest


class GroundStationNode:
    """The Ground Station generates cryptographic keys and signs mission commands."""

    def __init__(
        self,
        signer: Optional[FalconSigner] = None,
        keypair: Optional[Tuple[bytes, bytes]] = None,
        operators: Optional[Dict[str, Tuple[bytes, bytes]]] = None,
    ):
        self.signer = signer or FalconSigner(512)
        if keypair is not None:
            self.private_key, self.public_key = keypair
            self.keygen_time = 0.0
        else:
            start = time.perf_counter()
            self.private_key, self.public_key = self.signer.keygen()
            self.keygen_time = time.perf_counter() - start

        # Multi-operator keypairs: operator_id -> (sk, pk)
        self.operators: Dict[str, Tuple[bytes, bytes]] = operators or {}
        if "OP_COMMANDER" not in self.operators:
            self.operators["OP_COMMANDER"] = (self.private_key, self.public_key)

        # Pairwise 256-bit GS-to-drone AEAD keys (known only to GS and respective drone)
        self.drone_link_keys: Dict[str, bytes] = {}

    def register_drone_link_key(self, drone_id: str, link_key: Optional[bytes] = None) -> bytes:
        """Store or generate a unique 32-byte pairwise AEAD link key for drone provisioning and mesh rekeying."""
        key = link_key if link_key is not None else generate_mission_key()
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("link_key must be exactly 32 bytes.")
        self.drone_link_keys[drone_id] = key
        return key

    def encrypt_share_for_drone(self, drone_id: str, share: Tuple[int, int]) -> Dict[str, str]:
        """Encrypt a Shamir share coordinate under the recipient drone's pairwise link key."""
        link_key = self.drone_link_keys.get(drone_id)
        if not link_key:
            raise KeyError(f"No pairwise link key registered for {drone_id}.")
        payload = {"drone_id": drone_id, "x": int(share[0]), "y": int(share[1])}
        aad = f"PROVISION:{drone_id}".encode("utf-8")
        nonce, ciphertext = encrypt_payload(link_key, payload, aad=aad)
        return {"nonce_hex": nonce.hex(), "ciphertext_hex": ciphertext.hex()}

    def add_operator(self, operator_id: str, keypair: Optional[Tuple[bytes, bytes]] = None) -> Tuple[bytes, bytes]:
        if keypair is None:
            keypair = self.signer.keygen()
        self.operators[operator_id] = keypair
        return keypair

    def create_command(
        self,
        payload: Dict[str, Any],
        mission_key: bytes,
        command_id: Optional[str] = None,
        aad: bytes = b"swarm_command",
    ) -> Tuple[CommandMessage, float]:
        """
        Encrypts payload with mission_key using ChaCha20-Poly1305, wraps in a CommandMessage,
        and attaches a Falcon-512 digital signature.
        Returns (command_message, sign_time_seconds).
        """
        cid = command_id or secrets.token_hex(8)
        nonce, ciphertext = encrypt_payload(mission_key, payload, aad=aad)

        unsigned_cmd = CommandMessage(
            command_id=cid,
            timestamp=time.time(),
            nonce_hex=nonce.hex(),
            aad_hex=aad.hex(),
            ciphertext_hex=ciphertext.hex(),
        )

        sign_start = time.perf_counter()
        signature = self.signer.sign(self.private_key, unsigned_cmd.digest())
        sign_time = time.perf_counter() - sign_start

        signed_cmd = unsigned_cmd.with_signature(signature)
        return signed_cmd, sign_time

    def create_multi_sig_command(
        self,
        payload: Dict[str, Any],
        mission_key: bytes,
        operator_ids: List[str],
        command_id: Optional[str] = None,
        aad: bytes = b"swarm_command",
    ) -> Tuple[CommandMessage, float]:
        """
        Encrypts payload with mission_key, and attaches signatures from the specified operator_ids.
        Returns (command_message, total_sign_time).
        """
        cid = command_id or secrets.token_hex(8)
        nonce, ciphertext = encrypt_payload(mission_key, payload, aad=aad)

        unsigned_cmd = CommandMessage(
            command_id=cid,
            timestamp=time.time(),
            nonce_hex=nonce.hex(),
            aad_hex=aad.hex(),
            ciphertext_hex=ciphertext.hex(),
        )

        sign_start = time.perf_counter()
        signatures: List[Tuple[str, bytes]] = []
        for op_id in operator_ids:
            if op_id in self.operators:
                op_sk = self.operators[op_id][0]
                sig = self.signer.sign(op_sk, unsigned_cmd.digest())
                signatures.append((op_id, sig))

        sign_time = time.perf_counter() - sign_start
        signed_cmd = unsigned_cmd.with_operator_signatures(signatures)
        return signed_cmd, sign_time

    def compute_share_commitments(
        self, shares_by_drone: Dict[str, Tuple[int, int]]
    ) -> Dict[str, str]:
        """Compute quantum-safe SHA-256 commitments per drone ID to defeat Byzantine share corruption."""
        return {
            d_id: compute_share_commitment((int(share[0]), int(share[1])), drone_id=d_id)
            for d_id, share in shares_by_drone.items()
        }

    def create_revocation_notice(
        self,
        drone_id: str,
        reason: str = "COMPROMISED_OR_ROGUE",
        issuer_id: str = "GS_PRIMARY",
        new_mesh_key: Optional[bytes] = None,
        active_drone_ids: Optional[List[str]] = None,
        operator_ids: Optional[List[str]] = None,
    ) -> Tuple[RevocationNotice, float]:
        """
        Issue a Falcon-512 signed RevocationNotice to eject a compromised drone.
        Supports ``operator_ids`` for m-of-n multi-operator quorum authorization and
        ``new_mesh_key`` for pairwise ChaCha20-Poly1305 mesh rekeying.
        """
        nonce_hex = secrets.token_hex(8)
        rekey_envelopes: Optional[Dict[str, Dict[str, str]]] = None
        if new_mesh_key is not None:
            if not isinstance(new_mesh_key, bytes) or len(new_mesh_key) != 32:
                raise ValueError("new_mesh_key must be exactly 32 bytes.")
            targets = active_drone_ids if active_drone_ids is not None else list(self.drone_link_keys.keys())
            envelopes: Dict[str, Dict[str, str]] = {}
            rekey_aad = f"REKEY:{drone_id}:{nonce_hex}".encode("utf-8")
            for target_id in targets:
                if target_id == drone_id:
                    continue
                k_link = self.drone_link_keys.get(target_id)
                if k_link:
                    n_rk, ct_rk = encrypt_payload(
                        k_link,
                        {"mesh_key_hex": new_mesh_key.hex(), "revoked_drone_id": drone_id},
                        aad=rekey_aad,
                    )
                    envelopes[target_id] = {"nonce_hex": n_rk.hex(), "ciphertext_hex": ct_rk.hex()}
            if envelopes:
                rekey_envelopes = envelopes

        unsigned = RevocationNotice(
            drone_id=drone_id,
            reason=reason,
            timestamp=time.time(),
            nonce_hex=nonce_hex,
            issuer_id=issuer_id,
            rekey_envelopes=rekey_envelopes,
        )
        start = time.perf_counter()
        if operator_ids is not None:
            signatures: List[Tuple[str, bytes]] = []
            for op_id in operator_ids:
                if op_id in self.operators:
                    signatures.append((op_id, self.signer.sign(self.operators[op_id][0], unsigned.digest())))
            elapsed = time.perf_counter() - start
            return unsigned.with_operator_signatures(signatures), elapsed

        sk = self.operators[issuer_id][0] if issuer_id in self.operators else self.private_key
        sig = self.signer.sign(sk, unsigned.digest())
        elapsed = time.perf_counter() - start
        return unsigned.with_signature(sig), elapsed

    def issue_replacement_share(
        self,
        existing_shares: List[Tuple[int, int]],
        new_x: int,
    ) -> Tuple[int, int]:
        """Evaluate existing Shamir polynomial at new_x to onboard a replacement drone with zero rekeying."""
        return generate_replacement_share(existing_shares, new_x)

    def sign_registry_bundle(self, bundle: Dict[str, Any]) -> Dict[str, Any]:
        """
        Sign a Ground Station registry broadcast (peer_registry, share_commitments, encrypted_shares)
        with Falcon-512, freshness timestamp, and random nonce to block registry poisoning.
        """
        signed = dict(bundle)
        signed["registry_timestamp"] = time.time()
        signed["registry_nonce_hex"] = secrets.token_hex(8)
        digest = compute_registry_digest(signed)
        signed["registry_sig_hex"] = self.signer.sign(self.private_key, digest).hex()
        return signed
