#!/usr/bin/env python3
"""Offline Founder Ed25519 Keygen & Customer License Signer for Nuclide Workbench.

Keys are stored exclusively outside the repository (default: ~/.config/nuclide-founder/)
with strict 0600 permissions on the private signing key. Never commit private keys or
signed customer .lic files to git.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from nuclide_workbench.license import (  # noqa: E402
    DEFAULT_KEY_ID,
    LICENSE_SCHEMA,
    TIER_FEATURES,
    VALID_TIERS,
    canonical_payload_bytes,
    verify_license_file,
)

DEFAULT_FOUNDER_DIR = Path.home() / ".config" / "nuclide-founder"
PRIVATE_KEY_FILENAME = "nuclide_ed25519_signing.key"
PUBLIC_KEY_FILENAME = "nuclide_ed25519_verify.pub.b64"


def _require_cryptography() -> Any:
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise RuntimeError(
            "Ed25519 key generation and signing require the 'cryptography' package "
            "(pip install cryptography)."
        ) from exc
    return Ed25519PrivateKey, serialization


def init_keypair(key_dir: Path, force: bool = False) -> dict[str, str]:
    """Generate a new Ed25519 founder keypair outside the repository."""
    Ed25519PrivateKey, serialization = _require_cryptography()

    key_dir = key_dir.expanduser().resolve()
    # Guard against accidentally writing private keys inside the git repository.
    try:
        key_dir.relative_to(REPO_ROOT)
        raise ValueError(
            f"Refusing to write private signing keys inside repository root: {REPO_ROOT}"
        )
    except ValueError as err:
        if "Refusing to write" in str(err):
            raise

    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, stat.S_IRWXU)

    priv_path = key_dir / PRIVATE_KEY_FILENAME
    pub_path = key_dir / PUBLIC_KEY_FILENAME
    if priv_path.exists() and not force:
        pub_b64 = pub_path.read_text(encoding="utf-8").strip()
        return {
            "status": "existing",
            "key_dir": str(key_dir),
            "private_key_path": str(priv_path),
            "public_key_path": str(pub_path),
            "public_key_b64": pub_b64,
        }

    private_key = Ed25519PrivateKey.generate()
    raw_priv = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    priv_b64 = base64.b64encode(raw_priv).decode("ascii")
    pub_b64 = base64.b64encode(raw_pub).decode("ascii")

    # Write private key atomically with 0600 permissions.
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (priv_b64 + "\n").encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(priv_path, 0o600)

    pub_path.write_text(pub_b64 + "\n", encoding="utf-8")
    os.chmod(pub_path, 0o644)

    return {
        "status": "created",
        "key_dir": str(key_dir),
        "private_key_path": str(priv_path),
        "public_key_path": str(pub_path),
        "public_key_b64": pub_b64,
    }


def sign_license(
    *,
    key_dir: Path,
    customer: str,
    tier: str,
    seats: int,
    days: int | None,
    perpetual: bool,
    output_path: Path,
    license_id: str | None = None,
    key_id: str = DEFAULT_KEY_ID,
) -> dict[str, Any]:
    """Sign an offline customer .lic JSON document using the founder Ed25519 key."""
    Ed25519PrivateKey, _ = _require_cryptography()

    tier_norm = tier.strip().lower()
    if tier_norm not in VALID_TIERS:
        raise ValueError(f"Unsupported tier '{tier}'. Valid: {sorted(VALID_TIERS)}")
    if seats < 1:
        raise ValueError("seats must be >= 1")

    priv_path = key_dir.expanduser().resolve() / PRIVATE_KEY_FILENAME
    if not priv_path.is_file():
        raise FileNotFoundError(
            f"Private signing key not found at {priv_path}. Run 'nuclide_keygen.py init' first."
        )

    raw_priv = base64.b64decode(priv_path.read_text(encoding="utf-8").strip())
    private_key = Ed25519PrivateKey.from_private_bytes(raw_priv)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if perpetual:
        expires_at: str | None = None
    else:
        duration_days = days if days is not None else 365
        if duration_days < 1:
            raise ValueError("days must be >= 1 unless --perpetual is set")
        expires_at = (now + timedelta(days=duration_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    lic_id = license_id or f"NCL-{now.strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
    payload: dict[str, Any] = {
        "license_id": lic_id,
        "product": "nuclide-workbench",
        "tier": tier_norm,
        "customer": customer.strip(),
        "seats": int(seats),
        "issued_at": issued_at,
        "expires_at": expires_at,
        "perpetual": bool(perpetual),
        "features": list(TIER_FEATURES[tier_norm]),
        "issuer": "Nuclide Research",
        "key_id": key_id,
    }
    sig_bytes = private_key.sign(canonical_payload_bytes(payload))
    document = {
        "schema": LICENSE_SCHEMA,
        "payload": payload,
        "signature": base64.b64encode(sig_bytes).decode("ascii"),
    }

    output_path = output_path.expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Nuclide Workbench offline Ed25519 founder keygen and license signer."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate Ed25519 keypair outside the repository.")
    p_init.add_argument(
        "--key-dir",
        type=Path,
        default=DEFAULT_FOUNDER_DIR,
        help=f"Directory for founder keys (default: {DEFAULT_FOUNDER_DIR}).",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing keypair.")

    p_sign = sub.add_parser("sign", help="Sign a customer .lic JSON file offline.")
    p_sign.add_argument("--key-dir", type=Path, default=DEFAULT_FOUNDER_DIR)
    p_sign.add_argument("--customer", required=True, help="Customer organization or seat holder.")
    p_sign.add_argument("--tier", choices=sorted(VALID_TIERS), default="pro")
    p_sign.add_argument("--seats", type=int, default=1)
    p_sign.add_argument("--days", type=int, default=365)
    p_sign.add_argument("--perpetual", action="store_true")
    p_sign.add_argument("--license-id", default=None)
    p_sign.add_argument("--output", "-o", type=Path, required=True)

    p_ver = sub.add_parser("verify", help="Verify a signed .lic file offline.")
    p_ver.add_argument("license_file", type=Path)
    p_ver.add_argument("--pubkey-b64", default=None)
    p_ver.add_argument("--pubkey-file", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "init":
        result = init_keypair(args.key_dir, force=args.force)
        print(json.dumps(result, indent=2))
        return 0

    if args.command == "sign":
        doc = sign_license(
            key_dir=args.key_dir,
            customer=args.customer,
            tier=args.tier,
            seats=args.seats,
            days=args.days,
            perpetual=args.perpetual,
            output_path=args.output,
            license_id=args.license_id,
        )
        print(
            json.dumps(
                {
                    "status": "signed",
                    "output": str(args.output.expanduser().resolve()),
                    "license_id": doc["payload"]["license_id"],
                    "tier": doc["payload"]["tier"],
                    "customer": doc["payload"]["customer"],
                    "expires_at": doc["payload"]["expires_at"],
                },
                indent=2,
            )
        )
        return 0

    if args.command == "verify":
        pubkey_b64 = args.pubkey_b64
        if args.pubkey_file is not None:
            pubkey_b64 = args.pubkey_file.read_text(encoding="utf-8").strip()
        status = verify_license_file(args.license_file, public_key_b64=pubkey_b64)
        print(json.dumps(status, indent=2))
        return 0 if status["valid"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
