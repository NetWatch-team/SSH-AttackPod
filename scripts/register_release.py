#!/usr/bin/env python3
"""Register signed NetWatch LTS release bundle(s) with API-Gateway (/v2/admin/sensor_releases)."""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ARCH_CANONICAL_MAP = {
    "amd64": "linux/amd64",
    "x86_64": "linux/amd64",
    "linux/amd64": "linux/amd64",
    "arm64": "linux/arm64",
    "aarch64": "linux/arm64",
    "linux/arm64": "linux/arm64",
    "armv7": "linux/arm/v7",
    "armv7l": "linux/arm/v7",
    "linux/armv7": "linux/arm/v7",
    "linux/arm/v7": "linux/arm/v7",
}


def normalize_arch(raw_arch: str) -> str:
    cleaned = raw_arch.strip().lower()
    return ARCH_CANONICAL_MAP.get(cleaned, cleaned)


def register_release(
    metadata_path: Path,
    api_base_url: str,
    admin_token: str,
    repo: str,
    tag: str,
    channel: str = "lts",
    rollout_pct: int = 10,
    min_base_image: str | None = None,
) -> dict:
    meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    signature = meta.get("ed25519_signature")
    if not signature:
        raise ValueError(f"Missing ed25519_signature in {metadata_path}; refusing to register unsigned bundle.")

    artifact_name = meta["artifact_name"]
    artifact_url = f"https://github.com/{repo}/releases/download/{tag}/{artifact_name}"
    version = str(meta["version"]).lstrip("v")

    payload: dict[str, object] = {
        "sensor_type": meta["sensor_type"],
        "channel": channel,
        "version": version,
        "arch": normalize_arch(str(meta["arch"])),
        "abi": meta["abi"],
        "artifact_url": artifact_url,
        "sha256": meta["sha256"],
        "ed25519_signature": signature,
        "rollout_pct": rollout_pct,
        "release_notes": f"Automated GitHub Release {tag} ({artifact_name})",
    }
    if min_base_image:
        payload["min_base_image"] = min_base_image

    url = f"{api_base_url.rstrip('/')}/v2/admin/sensor_releases"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {admin_token}",
            "Content-Type": "application/json",
            "User-Agent": "NetWatch-Release-Registrar/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310
            body = resp.read().decode("utf-8")
            result = json.loads(body) if body else {}
            print(f"[+] Registered {artifact_name} ({payload['arch']}, v{version}, rollout={rollout_pct}%): {result}")
            return result
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"API-Gateway returned HTTP {exc.code} for {artifact_name}: {err_body}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="Register signed LTS release bundles with NetWatch API-Gateway.")
    parser.add_argument("--metadata-glob", default="dist/*.metadata.json", help="Glob matching bundle metadata JSONs")
    parser.add_argument("--repo", required=True, help="GitHub repository (e.g. NetWatch-team/SSH-AttackPod)")
    parser.add_argument("--tag", required=True, help="GitHub Release tag (e.g. v2.4.0)")
    parser.add_argument("--api-url", default=os.getenv("NETWATCH_API_URL", "https://api.netwatch.team"))
    parser.add_argument("--channel", default="lts", choices=["lts", "canary", "stable"])
    parser.add_argument("--rollout-pct", type=int, default=10)
    parser.add_argument("--min-base-image", default="")
    args = parser.parse_args()

    token = os.getenv("SENSOR_RELEASE_ADMIN_TOKEN", "").strip()
    if not token:
        print("[!] SENSOR_RELEASE_ADMIN_TOKEN is not set; skipping API-Gateway release registration.", file=sys.stderr)
        return 0

    files = sorted(glob.glob(args.metadata_glob))
    if not files:
        print(f"[!] No metadata files matched {args.metadata_glob}", file=sys.stderr)
        return 1

    for file_path in files:
        register_release(
            metadata_path=Path(file_path),
            api_base_url=args.api_url,
            admin_token=token,
            repo=args.repo,
            tag=args.tag,
            channel=args.channel,
            rollout_pct=args.rollout_pct,
            min_base_image=args.min_base_image or None,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
