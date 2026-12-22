"""Uniform digital signature adapters for classical and post-quantum baselines.

Every signer implements the identical 3-method contract used by ``FalconSigner``:
    keygen() -> (private_key_bytes, public_key_bytes)
    sign(private_key_bytes, message_bytes) -> signature_bytes
    verify(public_key_bytes, message_bytes, signature_bytes) -> bool

This allows direct C-to-C microbenchmarking as well as zero-modification injection
into ``GroundStationNode``, ``DroneNode``, and ``run_decentralized_simulation``.
"""

from __future__ import annotations

import ctypes
import glob
import os
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from pqc_swarm.crypto.falcon import FalconSigner

OQS_SUCCESS = 0


class _OQS_SIG(ctypes.Structure):
    """Exact ABI mirror of ``struct OQS_SIG`` in liboqs ``src/sig/sig.h``."""

    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("euf_cma", ctypes.c_bool),
        ("suf_cma", ctypes.c_bool),
        ("sig_with_ctx_support", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_signature", ctypes.c_size_t),
        ("keypair_cb", ctypes.c_void_p),
        ("sign_cb", ctypes.c_void_p),
        ("sign_with_ctx_str_cb", ctypes.c_void_p),
        ("verify_cb", ctypes.c_void_p),
        ("verify_with_ctx_str_cb", ctypes.c_void_p),
    ]


def _find_liboqs_path() -> Optional[str]:
    """Locate compiled liboqs shared library inside crypto/ or build outputs."""
    here = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.abspath(os.path.join(here, "..", "..", "..", ".."))
    candidates = [
        os.getenv("LIBOQS_PATH", ""),
        os.path.join(here, "liboqs.so"),
        os.path.join(repo_root, "build", "liboqs-build", "lib", "liboqs.so"),
        "/usr/local/lib/liboqs.so",
        "/usr/lib/liboqs.so",
    ]
    for pattern_dir in (here, os.path.join(repo_root, "build", "liboqs-build", "lib")):
        candidates.extend(sorted(glob.glob(os.path.join(pattern_dir, "liboqs.so*"))))

    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


_LIBOQS_HANDLE: Optional[ctypes.CDLL] = None


def _load_liboqs() -> ctypes.CDLL:
    """Load liboqs once and bind C function argtypes/restypes."""
    global _LIBOQS_HANDLE
    if _LIBOQS_HANDLE is not None:
        return _LIBOQS_HANDLE

    lib_path = _find_liboqs_path()
    if not lib_path:
        raise RuntimeError(
            "Native liboqs.so not found. Run './pqc-drone-swarm/build_native_pqc.sh' to build it."
        )

    lib = ctypes.CDLL(lib_path)
    lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_alg_is_enabled.restype = ctypes.c_int

    lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_new.restype = ctypes.POINTER(_OQS_SIG)

    lib.OQS_SIG_keypair.argtypes = [
        ctypes.POINTER(_OQS_SIG),
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    lib.OQS_SIG_keypair.restype = ctypes.c_int

    lib.OQS_SIG_sign.argtypes = [
        ctypes.POINTER(_OQS_SIG),
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    lib.OQS_SIG_sign.restype = ctypes.c_int

    lib.OQS_SIG_verify.argtypes = [
        ctypes.POINTER(_OQS_SIG),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    lib.OQS_SIG_verify.restype = ctypes.c_int

    lib.OQS_SIG_free.argtypes = [ctypes.POINTER(_OQS_SIG)]
    lib.OQS_SIG_free.restype = None

    _LIBOQS_HANDLE = lib
    return lib


class NativePQCSigner:
    """Native C signature wrapper backed by liboqs (e.g., ``Falcon-512``, ``ML-DSA-44``)."""

    def __init__(self, algorithm: str = "Falcon-512"):
        self.algorithm = algorithm
        self._lib = _load_liboqs()
        alg_bytes = algorithm.encode("utf-8")
        if not self._lib.OQS_SIG_alg_is_enabled(alg_bytes):
            raise RuntimeError(f"liboqs algorithm '{algorithm}' is disabled in this build.")
        self._sig = self._lib.OQS_SIG_new(alg_bytes)
        if not self._sig:
            raise RuntimeError(f"OQS_SIG_new failed for '{algorithm}'.")
        meta = self._sig.contents
        self.alg_version = (meta.alg_version or b"").decode("utf-8", errors="ignore")
        self.claimed_nist_level = int(meta.claimed_nist_level)
        self.length_public_key = int(meta.length_public_key)
        self.length_secret_key = int(meta.length_secret_key)
        self.length_signature = int(meta.length_signature)

    def __del__(self) -> None:
        if getattr(self, "_sig", None) and getattr(self, "_lib", None):
            try:
                self._lib.OQS_SIG_free(self._sig)
            except Exception:
                pass
            self._sig = None

    def keygen(self) -> Tuple[bytes, bytes]:
        """Generate a ``(private_key_bytes, public_key_bytes)`` pair."""
        pk_buf = ctypes.create_string_buffer(self.length_public_key)
        sk_buf = ctypes.create_string_buffer(self.length_secret_key)
        rc = self._lib.OQS_SIG_keypair(self._sig, pk_buf, sk_buf)
        if rc != OQS_SUCCESS:
            raise RuntimeError(f"OQS_SIG_keypair failed for {self.algorithm} (rc={rc}).")
        return bytes(sk_buf.raw), bytes(pk_buf.raw)

    generate_keypair = keygen

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        """Sign ``message`` using raw secret key bytes."""
        if not isinstance(private_key, bytes) or len(private_key) != self.length_secret_key:
            raise ValueError(
                f"Expected {self.length_secret_key}-byte secret key for {self.algorithm}."
            )
        if not isinstance(message, bytes) or len(message) == 0:
            raise ValueError("message must be non-empty bytes.")
        sig_buf = ctypes.create_string_buffer(self.length_signature)
        sig_len = ctypes.c_size_t(self.length_signature)
        rc = self._lib.OQS_SIG_sign(
            self._sig,
            sig_buf,
            ctypes.byref(sig_len),
            message,
            len(message),
            private_key,
        )
        if rc != OQS_SUCCESS:
            raise RuntimeError(f"OQS_SIG_sign failed for {self.algorithm} (rc={rc}).")
        return bytes(sig_buf.raw[: sig_len.value])

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify ``signature`` against ``message`` and raw public key bytes."""
        if not isinstance(public_key, bytes) or len(public_key) != self.length_public_key:
            return False
        if not isinstance(message, bytes) or len(message) == 0:
            return False
        if not isinstance(signature, bytes) or len(signature) == 0 or len(signature) > self.length_signature:
            return False
        rc = self._lib.OQS_SIG_verify(
            self._sig,
            message,
            len(message),
            signature,
            len(signature),
            public_key,
        )
        return rc == OQS_SUCCESS


class ECDSAP256Signer:
    """Classical NIST P-256 (secp256r1 + SHA-256) signer backed by OpenSSL C."""

    def keygen(self) -> Tuple[bytes, bytes]:
        sk = ec.generate_private_key(ec.SECP256R1())
        sk_bytes = sk.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pk_bytes = sk.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        return sk_bytes, pk_bytes

    generate_keypair = keygen

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        if not isinstance(private_key, bytes) or len(private_key) == 0:
            raise ValueError("private_key must be non-empty bytes.")
        if not isinstance(message, bytes) or len(message) == 0:
            raise ValueError("message must be non-empty bytes.")
        sk = serialization.load_der_private_key(private_key, password=None)
        return sk.sign(message, ec.ECDSA(hashes.SHA256()))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if not isinstance(public_key, bytes) or len(public_key) == 0:
            return False
        if not isinstance(message, bytes) or len(message) == 0:
            return False
        if not isinstance(signature, bytes) or len(signature) == 0:
            return False
        try:
            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
            pk.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


class Ed25519Signer:
    """Classical Ed25519 signer backed by OpenSSL C."""

    def keygen(self) -> Tuple[bytes, bytes]:
        sk = ed25519.Ed25519PrivateKey.generate()
        sk_bytes = sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pk_bytes = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return sk_bytes, pk_bytes

    generate_keypair = keygen

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        if not isinstance(private_key, bytes) or len(private_key) != 32:
            raise ValueError("Ed25519 private key must be 32 raw bytes.")
        if not isinstance(message, bytes) or len(message) == 0:
            raise ValueError("message must be non-empty bytes.")
        sk = ed25519.Ed25519PrivateKey.from_private_bytes(private_key)
        return sk.sign(message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            return False
        if not isinstance(message, bytes) or len(message) == 0:
            return False
        if not isinstance(signature, bytes) or len(signature) != 64:
            return False
        try:
            pk = ed25519.Ed25519PublicKey.from_public_bytes(public_key)
            pk.verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False


class RSA2048Signer:
    """Classical RSA-2048 (PSS + SHA-256) legacy PKI signer backed by OpenSSL C."""

    _PSS_PADDING = padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )

    def keygen(self) -> Tuple[bytes, bytes]:
        sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        sk_bytes = sk.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pk_bytes = sk.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return sk_bytes, pk_bytes

    generate_keypair = keygen

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        if not isinstance(private_key, bytes) or len(private_key) == 0:
            raise ValueError("private_key must be non-empty bytes.")
        if not isinstance(message, bytes) or len(message) == 0:
            raise ValueError("message must be non-empty bytes.")
        sk = serialization.load_der_private_key(private_key, password=None)
        return sk.sign(message, self._PSS_PADDING, hashes.SHA256())

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if not isinstance(public_key, bytes) or len(public_key) == 0:
            return False
        if not isinstance(message, bytes) or len(message) == 0:
            return False
        if not isinstance(signature, bytes) or len(signature) != 256:
            return False
        try:
            pk = serialization.load_der_public_key(public_key)
            pk.verify(signature, message, self._PSS_PADDING, hashes.SHA256())
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


__all__ = [
    "ECDSAP256Signer",
    "Ed25519Signer",
    "RSA2048Signer",
    "NativePQCSigner",
    "FalconSigner",
]
