"""Shamir's Secret Sharing over finite field GF(PRIME) using CSPRNG."""

import hashlib
import hmac
import secrets
from typing import List, Tuple

# Mersenne prime 2^521 - 1, large enough to safely contain 256-bit symmetric keys
PRIME = 2**521 - 1


def validate_share(share: Tuple[int, int], prime: int = PRIME) -> bool:
    """Validate that a share coordinate (x, y) is strictly within valid field bounds."""
    if not isinstance(share, (tuple, list)) or len(share) != 2:
        return False
    x, y = share
    if not isinstance(x, int) or not isinstance(y, int):
        return False
    # x must be in [1, prime - 1] (x=0 exposes secret), y in [0, prime - 1]
    return 1 <= x < prime and 0 <= y < prime


def compute_share_commitment(share: Tuple[int, int], drone_id: str = "") -> str:
    """Compute a quantum-safe SHA-256 commitment over (drone_id, x, y) against Byzantine corruption."""
    if not validate_share(share):
        raise ValueError(f"Cannot commit invalid share coordinate: {share}.")
    x, y = share
    material = f"SHARE_COMMIT:{drone_id}:{x}:{y}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def verify_share_commitment(
    share: Tuple[int, int], commitment_hex: str, drone_id: str = ""
) -> bool:
    """Verify a share coordinate matches its registered SHA-256 commitment in constant time."""
    if not commitment_hex or not validate_share(share):
        return False
    try:
        expected = compute_share_commitment(share, drone_id=drone_id)
        return hmac.compare_digest(expected, str(commitment_hex))
    except Exception:
        return False


def evaluate_polynomial(x: int, coefficients: List[int], prime: int = PRIME) -> int:
    """Evaluate polynomial f(x) = sum(c_p * x^p) mod prime using Horner's rule."""
    if not isinstance(x, int) or x < 0 or x >= prime:
        raise ValueError(f"Evaluation point x must be in field [0, {prime - 1}].")
    result = 0
    # Horner's method for numeric stability & efficiency
    for coeff in reversed(coefficients):
        result = (result * x + coeff) % prime
    return result


def generate_shares(
    secret: int, threshold: int, num_shares: int, prime: int = PRIME
) -> List[Tuple[int, int]]:
    """
    Split a secret into n shares with threshold k.
    Requires 1 <= k <= num_shares.
    Coefficients are chosen via cryptographically secure RNG (secrets.randbelow).
    """
    if threshold < 1:
        raise ValueError(f"Threshold must be at least 1 (got {threshold}).")
    if num_shares < threshold:
        raise ValueError(f"Total shares ({num_shares}) cannot be less than threshold ({threshold}).")
    if secret >= prime or secret < 0:
        raise ValueError(f"Secret must be in range [0, {prime - 1}].")

    # coefficients[0] is the secret constant term
    coefficients = [secret]
    # Intermediate coefficients uniformly from [0, prime - 1]
    for _ in range(threshold - 2):
        coefficients.append(secrets.randbelow(prime))
    # Highest degree coefficient a_{k-1} must be non-zero to guarantee degree k-1
    if threshold > 1:
        coefficients.append(secrets.randbelow(prime - 1) + 1)

    shares: List[Tuple[int, int]] = []
    for x in range(1, num_shares + 1):
        share_y = evaluate_polynomial(x, coefficients, prime)
        shares.append((x, share_y))

    return shares


def interpolate_polynomial_at_x(shares: List[Tuple[int, int]], x_target: int, prime: int = PRIME) -> int:
    """
    Evaluate the unique degree-(k-1) polynomial defined by k or more shares at x_target
    using Lagrange interpolation over GF(prime).
    x_target=0 reconstructs the root secret; x_target=n_new generates a replacement share.
    """
    if not shares:
        raise ValueError("Cannot interpolate polynomial from empty share list.")

    x_seen = set()
    for s in shares:
        if not validate_share(s, prime):
            raise ValueError(f"Invalid share coordinate: {s}. x must be in [1, {prime-1}], y in [0, {prime-1}].")
        if s[0] in x_seen:
            raise ValueError(f"Duplicate x-coordinate ({s[0]}) detected in share set.")
        x_seen.add(s[0])

    val = 0
    for j, (xj, yj) in enumerate(shares):
        num = 1
        den = 1
        for m, (xm, _) in enumerate(shares):
            if m != j:
                num = (num * ((x_target - xm) % prime)) % prime
                den = (den * ((xj - xm) % prime)) % prime

        lagrange_weight = (num * pow(den, -1, prime)) % prime
        val = (val + (yj * lagrange_weight) % prime) % prime

    return val


def generate_replacement_share(
    existing_shares: List[Tuple[int, int]], new_x: int, prime: int = PRIME
) -> Tuple[int, int]:
    """
    Dynamically evaluate the existing secret polynomial at a fresh index new_x
    using k or more existing shares, onboarding a replacement drone without rekeying.
    """
    if not isinstance(new_x, int) or new_x < 1 or new_x >= prime:
        raise ValueError(f"New share coordinate x must be in range [1, {prime - 1}].")
    if new_x in {s[0] for s in existing_shares}:
        raise ValueError(f"Coordinate x={new_x} already exists in active swarm.")

    new_y = interpolate_polynomial_at_x(existing_shares, x_target=new_x, prime=prime)
    return (new_x, new_y)


def reconstruct_secret(shares: List[Tuple[int, int]], prime: int = PRIME) -> int:
    """
    Reconstruct secret from k or more shares using Lagrange interpolation at x=0.
    Enforces distinct x-coordinates and valid prime field bounds.
    """
    return interpolate_polynomial_at_x(shares, x_target=0, prime=prime)
