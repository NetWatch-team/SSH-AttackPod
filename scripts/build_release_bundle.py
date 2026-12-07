#!/usr/bin/env python3
"""Package and optionally Ed25519-sign a NetWatch LTS release bundle (.tar.gz).

Usage:
    python3 scripts/build_release_bundle.py \
        --version 2.4.0 \
        --sensor-type ssh \
        --arch amd64 \
        --abi ubuntu-24.04 \
        --src-dir src \
        --sshd-binary /tmp/sshd \
        --output-dir dist
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_PYTHON_FILES = (
    "monitor.py",
    "sensor_core.py",
    "release_pubkey.pem",
    "gateway.py",
    "admission_engine.py",
)


def _load_signing_key_bytes(raw_key: str) -> bytes:
    stripped = raw_key.strip()
    if stripped.startswith("-----BEGIN"):
        return stripped.encode("utf-8")
    return base64.b64decode(stripped)


def _sign_sha256_hex(sha256_hex: str, signing_key_raw: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pem_bytes = _load_signing_key_bytes(signing_key_raw)
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("NETWATCH_RELEASE_SIGNING_KEY is not an Ed25519 private key")
    signature = key.sign(sha256_hex.encode("ascii"))
    return base64.b64encode(signature).decode("ascii")


def build_bundle(
    version: str,
    sensor_type: str,
    arch: str,
    abi: str,
    src_dir: Path,
    output_dir: Path,
    python_files: tuple[str, ...] = DEFAULT_PYTHON_FILES,
    sshd_binary: Path | None = None,
    signing_key_raw: str | None = None,
) -> Path:
    """Create a deterministic release .tar.gz bundle, .sha256, and optional .sig + metadata."""
    output_dir.mkdir(parents=True, exist_ok=True)
    bundle_name = f"{sensor_type}-attackpod-{version}-linux-{arch}.tar.gz"
    bundle_path = output_dir / bundle_name

    manifest = {
        "version": version,
        "sensor_type": sensor_type,
        "arch": f"linux/{arch}" if not arch.startswith("linux/") else arch,
        "abi": abi,
        "built_at": datetime.now(UTC).isoformat(),
    }

    with tempfile.TemporaryDirectory(prefix="nw-bundle-") as tmp_str:
        stage = Path(tmp_str)
        for filename in python_files:
            src_file = src_dir / filename
            if src_file.is_file():
                shutil.copy2(src_file, stage / filename)

        if sshd_binary is not None and sshd_binary.is_file():
            bin_dir = stage / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            dest_sshd = bin_dir / "sshd"
            shutil.copy2(sshd_binary, dest_sshd)
            os.chmod(dest_sshd, 0o700)

        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        with tarfile.open(bundle_path, "w:gz") as tar:
            for item in sorted(stage.rglob("*")):
                arcname = item.relative_to(stage).as_posix()
                tar.add(item, arcname=arcname, recursive=False)

    sha256_hex = hashlib.sha256(bundle_path.read_bytes()).hexdigest().lower()
    (output_dir / f"{bundle_name}.sha256").write_text(f"{sha256_hex}  {bundle_name}\n", encoding="utf-8")

    sig_b64: str | None = None
    if signing_key_raw and signing_key_raw.strip():
        sig_b64 = _sign_sha256_hex(sha256_hex, signing_key_raw)
        (output_dir / f"{bundle_name}.sig").write_text(sig_b64 + "\n", encoding="utf-8")

    metadata = {
        **manifest,
        "artifact_name": bundle_name,
        "sha256": sha256_hex,
        "ed25519_signature": sig_b64,
    }
    (output_dir / f"{bundle_name}.metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return bundle_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and sign a NetWatch LTS release bundle.")
    parser.add_argument("--version", required=True, help="Release version (e.g. 2.4.0)")
    parser.add_argument("--sensor-type", default="ssh", help="Sensor type (default: ssh)")
    parser.add_argument("--arch", required=True, help="Target architecture (e.g. amd64, arm64, armv7)")
    parser.add_argument("--abi", default="ubuntu-24.04", help="Target OS/ABI (default: ubuntu-24.04)")
    parser.add_argument("--src-dir", default="src", help="Source directory containing Python files")
    parser.add_argument("--sshd-binary", default="", help="Optional path to compiled patched sshd binary")
    parser.add_argument("--output-dir", default="dist", help="Output directory for release artifacts")
    args = parser.parse_args()

    sshd_path = Path(args.sshd_binary) if args.sshd_binary else None
    signing_key = os.getenv("NETWATCH_RELEASE_SIGNING_KEY", "")
    bundle_path = build_bundle(
        version=args.version,
        sensor_type=args.sensor_type,
        arch=args.arch,
        abi=args.abi,
        src_dir=Path(args.src_dir),
        output_dir=Path(args.output_dir),
        sshd_binary=sshd_path,
        signing_key_raw=signing_key or None,
    )
    print(f"Built bundle: {bundle_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
