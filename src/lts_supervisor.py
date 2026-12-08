"""NetWatch LTS Self-Updating Supervisor (PID 1).

Reusable across SSH-AttackPod, Telnet-AttackPod, and SMTP_IMAP_POP3-AttackPod.
Runs as an unprivileged process (appuser) inside `--target lts` containers and manages:
- First-boot seeding of `/var/lib/netwatch/current` from `/opt/netwatch/builtin`.
- Periodic jittered polling of `GET /v2/sensors/updates/manifest`.
- Cryptographic verification (SHA-256 + Ed25519 signature over SHA-256 hex digest).
- Safe tar extraction (blocking path traversal, absolute paths, symlinks, hardlinks, devices).
- Pre-flight validation (`py_compile` on all `.py` files + optional `bin/sshd -V` check).
- Atomic A/B symlink swap (`current` / `previous`) with burn-in port health monitoring
  and automatic rollback + version blacklisting on crash or failed healthcheck.
- Child process supervision with bounded restart backoff and clean SIGTERM/SIGINT forwarding.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import platform
import py_compile
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

logger = logging.getLogger("netwatch.lts_supervisor")

DEFAULT_COLLECTOR_URLS: tuple[str, ...] = (
    "https://api.netwatch.team",
    "https://api.netwatch.de",
)
DEFAULT_MAX_BUNDLE_BYTES = 50 * 1024 * 1024  # 50 MiB
DEFAULT_HTTP_TIMEOUT: tuple[float, float] = (5.0, 30.0)
DEFAULT_DOWNLOAD_TIMEOUT: tuple[float, float] = (5.0, 60.0)
DEFAULT_STOP_TIMEOUT = 15.0

_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class UpdateVerificationError(Exception):
    """Raised when an update manifest, bundle, signature, archive, or pre-flight check fails."""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def detect_arch() -> str:
    """Return normalized container/OS architecture string (e.g. linux/amd64, linux/arm64)."""
    machine = platform.machine().lower()
    mapping = {
        "x86_64": "linux/amd64",
        "amd64": "linux/amd64",
        "aarch64": "linux/arm64",
        "arm64": "linux/arm64",
        "armv7l": "linux/arm/v7",
        "armv7": "linux/arm/v7",
        "i386": "linux/386",
        "i686": "linux/386",
    }
    return mapping.get(machine, f"linux/{machine or 'unknown'}")


def resolve_collector_urls() -> list[str]:
    """Resolve ordered list of collector base URLs from environment."""
    raw_multi = os.getenv("NETWATCH_COLLECTOR_URLS", "").strip()
    if raw_multi:
        urls = [u.strip().rstrip("/") for u in raw_multi.split(",") if u.strip()]
        if urls:
            return urls
    raw_single = os.getenv("NETWATCH_COLLECTOR_URL", "").strip()
    if raw_single:
        return [raw_single.rstrip("/")]
    return list(DEFAULT_COLLECTOR_URLS)


def parse_health_ports(raw_ports: str) -> list[int]:
    """Parse comma-separated TCP port numbers for loopback health probing."""
    ports: list[int] = []
    for token in raw_ports.split(","):
        cleaned = token.strip()
        if not cleaned:
            continue
        try:
            port = int(cleaned)
        except ValueError:
            logger.warning("Ignoring invalid health port value: %s", cleaned)
            continue
        if 1 <= port <= 65535:
            ports.append(port)
    return ports


def parse_version(version: str) -> tuple[int, ...]:
    """Parse a SemVer-like string into a comparable integer tuple."""
    cleaned = version.strip().lstrip("vV")
    core = cleaned.split("-", 1)[0].split("+", 1)[0]
    parts: list[int] = []
    for part in core.split("."):
        if part.isdigit():
            parts.append(int(part))
        else:
            digits = "".join(ch for ch in part if ch.isdigit())
            parts.append(int(digits) if digits else 0)
    return tuple(parts) if parts else (0,)


def is_newer_version(candidate: str, current: str) -> bool:
    """Return True if candidate version is strictly greater than current version."""
    if candidate.strip() == current.strip():
        return False
    cand_tuple = parse_version(candidate)
    curr_tuple = parse_version(current)
    max_len = max(len(cand_tuple), len(curr_tuple))
    cand_padded = cand_tuple + (0,) * (max_len - len(cand_tuple))
    curr_padded = curr_tuple + (0,) * (max_len - len(curr_tuple))
    return cand_padded > curr_padded


def validate_version_name(version: str) -> str:
    """Validate version string to prevent directory traversal in releases/<version>/."""
    cleaned = version.strip()
    if not cleaned or ".." in cleaned or not _SAFE_VERSION_RE.match(cleaned):
        raise UpdateVerificationError(f"Invalid release version string: {version!r}")
    return cleaned


_PEM_PUBKEY_RE = re.compile(rb"-----BEGIN PUBLIC KEY-----[\s\S]*?-----END PUBLIC KEY-----")


def load_ed25519_public_keys(pubkey_path: Path) -> list[Ed25519PublicKey]:
    """Load one or more Ed25519 public keys (single key or multi-key ring) from a PEM file."""
    try:
        pem_bytes = pubkey_path.read_bytes()
    except OSError as exc:
        raise UpdateVerificationError(f"Failed to read Ed25519 public key file {pubkey_path}: {exc}") from exc

    blocks = _PEM_PUBKEY_RE.findall(pem_bytes)
    if not blocks:
        raise UpdateVerificationError(f"No PEM public key blocks found in {pubkey_path}")

    keys: list[Ed25519PublicKey] = []
    for idx, block in enumerate(blocks):
        try:
            loaded = serialization.load_pem_public_key(block)
        except ValueError as exc:
            raise UpdateVerificationError(f"Failed to parse public key #{idx + 1} in {pubkey_path}: {exc}") from exc
        if not isinstance(loaded, Ed25519PublicKey):
            raise UpdateVerificationError(f"Public key #{idx + 1} at {pubkey_path} is not an Ed25519 key")
        keys.append(loaded)
    return keys


def verify_bundle_signature(
    pubkeys: Ed25519PublicKey | list[Ed25519PublicKey],
    computed_sha256: str,
    signature_b64: str,
) -> None:
    """Verify base64-encoded Ed25519 signature against a key or dual/multi-key ring."""
    if not signature_b64 or not isinstance(signature_b64, str):
        raise UpdateVerificationError("Missing Ed25519 signature in manifest")
    try:
        sig_bytes = base64.b64decode(signature_b64.strip(), validate=True)
    except (ValueError, TypeError) as exc:
        raise UpdateVerificationError(f"Invalid base64 Ed25519 signature: {exc}") from exc

    key_ring = [pubkeys] if isinstance(pubkeys, Ed25519PublicKey) else list(pubkeys)
    if not key_ring:
        raise UpdateVerificationError("No trusted Ed25519 public keys available for signature verification")

    digest_bytes = computed_sha256.encode("ascii")
    for key in key_ring:
        try:
            key.verify(sig_bytes, digest_bytes)
            return
        except InvalidSignature:
            continue
    raise UpdateVerificationError("Ed25519 signature verification failed against all trusted keys")


def validate_artifact_url(url: str, allow_insecure: bool = False) -> str:
    """Enforce strict HTTPS artifact URLs unless insecure URLs are explicitly enabled for testing."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if not parsed.netloc:
        raise UpdateVerificationError(f"Invalid artifact_url (missing host): {url!r}")
    if parsed.scheme == "https":
        return cleaned
    if allow_insecure and parsed.scheme == "http":
        return cleaned
    raise UpdateVerificationError(f"Refusing non-HTTPS artifact_url: {url!r}")


def safe_extract_tar(
    tar_path: Path,
    dest_dir: Path,
    max_uncompressed_bytes: int = DEFAULT_MAX_BUNDLE_BYTES * 4,
) -> None:
    """Safely extract a tar archive, rejecting path traversal, absolute paths, links, and special files."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = os.path.realpath(dest_dir)
    total_written = 0

    try:
        with tarfile.open(tar_path, "r:*") as archive:
            for member in archive.getmembers():
                raw_name = member.name
                if not raw_name or "\x00" in raw_name:
                    raise UpdateVerificationError(f"Invalid archive member name: {raw_name!r}")
                if raw_name.startswith("/") or raw_name.startswith("\\"):
                    raise UpdateVerificationError(f"Absolute path rejected in archive: {raw_name!r}")

                posix_parts = PurePosixPath(raw_name.replace("\\", "/")).parts
                if ".." in posix_parts:
                    raise UpdateVerificationError(f"Path traversal rejected in archive: {raw_name!r}")

                if member.issym() or member.islnk():
                    raise UpdateVerificationError(f"Link entry rejected in archive: {raw_name!r}")
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise UpdateVerificationError(f"Special device/FIFO entry rejected in archive: {raw_name!r}")
                if not (member.isdir() or member.isreg()):
                    raise UpdateVerificationError(f"Unsupported archive member type: {raw_name!r}")

                rel_clean = os.path.normpath(raw_name.replace("\\", "/"))
                if rel_clean in (".", ""):
                    continue
                if rel_clean.startswith("..") or os.path.isabs(rel_clean):
                    raise UpdateVerificationError(f"Unsafe archive path rejected: {raw_name!r}")

                target_path = os.path.realpath(os.path.join(dest_root, rel_clean))
                if target_path != dest_root and not target_path.startswith(dest_root + os.sep):
                    raise UpdateVerificationError(f"Archive member escapes staging directory: {raw_name!r}")

                if member.isdir():
                    os.makedirs(target_path, exist_ok=True)
                    continue

                if member.size < 0 or (total_written + member.size) > max_uncompressed_bytes:
                    raise UpdateVerificationError("Uncompressed archive exceeds maximum allowed size")

                parent = os.path.dirname(target_path)
                os.makedirs(parent, exist_ok=True)

                src_stream = archive.extractfile(member)
                if src_stream is None:
                    raise UpdateVerificationError(f"Unable to read archive member: {raw_name!r}")

                with src_stream, open(target_path, "wb") as out_fh:
                    while True:
                        chunk = src_stream.read(65536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > max_uncompressed_bytes:
                            raise UpdateVerificationError("Uncompressed archive exceeds maximum allowed size")
                        out_fh.write(chunk)

                mode = 0o700 if (member.mode & 0o111) else 0o600
                os.chmod(target_path, mode)
    except tarfile.TarError as exc:
        raise UpdateVerificationError(f"Corrupt or invalid tar archive: {exc}") from exc


def preflight_validate(extract_dir: Path, entrypoint: str) -> None:
    """Validate extracted release before activation: py_compile all .py files and verify optional bin/sshd."""
    entrypoint_path = extract_dir / entrypoint
    if not entrypoint_path.is_file():
        raise UpdateVerificationError(f"Release entrypoint {entrypoint!r} not found in extracted bundle")

    py_files = sorted(extract_dir.rglob("*.py"))
    for py_file in py_files:
        try:
            py_compile.compile(str(py_file), doraise=True)
        except py_compile.PyCompileError as exc:
            raise UpdateVerificationError(f"Pre-flight py_compile failed for {py_file.name}: {exc}") from exc

    bundled_pubkey = extract_dir / "release_pubkey.pem"
    if bundled_pubkey.is_file():
        load_ed25519_public_keys(bundled_pubkey)

    sshd_path = extract_dir / "bin" / "sshd"
    if sshd_path.is_file():
        os.chmod(sshd_path, 0o700)
        try:
            result = subprocess.run(
                [str(sshd_path), "-V"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise UpdateVerificationError(f"Pre-flight sshd binary execution failed: {exc}") from exc
        if result.returncode != 0:
            raise UpdateVerificationError(
                f"Pre-flight sshd binary exited with code {result.returncode}: {result.stderr.strip()}"
            )


def atomic_symlink_swap(link_path: Path, target_path: Path) -> None:
    """Atomically create or replace a symlink pointing to target_path."""
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{link_path.name}.tmp.{os.getpid()}.{random.randint(1000, 999999)}"
    tmp_link = link_path.parent / tmp_name
    try:
        if tmp_link.exists() or tmp_link.is_symlink():
            tmp_link.unlink()
        os.symlink(str(target_path), str(tmp_link))
        os.replace(str(tmp_link), str(link_path))
    except OSError:
        try:
            if tmp_link.is_symlink() or tmp_link.exists():
                tmp_link.unlink()
        except OSError:
            pass
        raise


def probe_tcp_ports(ports: list[int], host: str = "127.0.0.1", timeout: float = 1.5) -> bool:
    """Return True if all specified TCP ports accept loopback connections."""
    if not ports:
        return True
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                continue
        except OSError:
            return False
    return True


class LTSSupervisor:
    """PID 1 self-updating A/B supervisor for NetWatch LTS AttackPod containers."""

    def __init__(
        self,
        data_dir: Path | None = None,
        builtin_dir: Path | None = None,
        pubkey_path: Path | None = None,
        sensor_type: str | None = None,
        sensor_channel: str | None = None,
        sensor_abi: str | None = None,
        health_ports: list[int] | None = None,
        entrypoint: str | None = None,
        poll_seconds: float | None = None,
        burn_in_seconds: float | None = None,
        allow_insecure_url: bool | None = None,
        collector_urls: list[str] | None = None,
        authorization: str | None = None,
        max_bundle_bytes: int | None = None,
        stop_timeout: float = DEFAULT_STOP_TIMEOUT,
        burn_in_poll_interval: float = 0.5,
        session: requests.Session | None = None,
    ) -> None:
        self.data_dir = data_dir if data_dir is not None else Path(os.getenv("NETWATCH_DATA_DIR", "/var/lib/netwatch"))
        self.builtin_dir = (
            builtin_dir if builtin_dir is not None else Path(os.getenv("NETWATCH_BUILTIN_DIR", "/opt/netwatch/builtin"))
        )
        self.pubkey_path = (
            pubkey_path
            if pubkey_path is not None
            else Path(os.getenv("NETWATCH_UPDATE_PUBKEY_PATH", "/opt/netwatch/release_pubkey.pem"))
        )
        self.sensor_type = (sensor_type if sensor_type is not None else os.getenv("SENSOR_TYPE", "ssh")).strip().lower()
        self.sensor_channel = (
            (sensor_channel if sensor_channel is not None else os.getenv("SENSOR_CHANNEL", "lts")).strip().lower()
        )
        self.sensor_abi = (
            sensor_abi or os.getenv("SENSOR_ABI") or os.getenv("NETWATCH_SENSOR_ABI") or "ubuntu-24.04"
        ).strip()
        self.health_ports = (
            list(health_ports)
            if health_ports is not None
            else parse_health_ports(os.getenv("SENSOR_HEALTH_PORTS", "2222"))
        )
        self.entrypoint = (
            entrypoint if entrypoint is not None else os.getenv("SENSOR_ENTRYPOINT", "monitor.py")
        ).strip()
        self.poll_seconds = (
            poll_seconds if poll_seconds is not None else float(os.getenv("NETWATCH_UPDATE_POLL_SECONDS", "21600"))
        )
        self.burn_in_seconds = (
            burn_in_seconds if burn_in_seconds is not None else float(os.getenv("NETWATCH_BURN_IN_SECONDS", "90"))
        )
        if allow_insecure_url is not None:
            self.allow_insecure_url = allow_insecure_url
        else:
            self.allow_insecure_url = os.getenv("NETWATCH_ALLOW_INSECURE_UPDATE_URL", "false").strip().lower() == "true"

        self.collector_urls = collector_urls if collector_urls is not None else resolve_collector_urls()
        self.authorization = (
            authorization if authorization is not None else os.getenv("NETWATCH_COLLECTOR_AUTHORIZATION", "")
        )
        self.max_bundle_bytes = (
            max_bundle_bytes
            if max_bundle_bytes is not None
            else int(os.getenv("NETWATCH_MAX_BUNDLE_BYTES", str(DEFAULT_MAX_BUNDLE_BYTES)))
        )
        self.stop_timeout = max(1.0, stop_timeout)
        self.burn_in_poll_interval = max(0.05, burn_in_poll_interval)
        self.session = session or requests.Session()

        self.releases_dir = self.data_dir / "releases"
        self.staging_dir = self.data_dir / "staging"
        self.current_link = self.data_dir / "current"
        self.previous_link = self.data_dir / "previous"
        self.state_path = self.data_dir / "update_state.json"

        self.shutdown_event = threading.Event()
        self._child: subprocess.Popen[Any] | None = None
        self._child_started_at: float = 0.0
        self._arch = detect_arch()

    def load_state(self) -> dict[str, Any]:
        """Load persistent update_state.json, returning safe defaults if missing or invalid."""
        defaults: dict[str, Any] = {
            "current_version": "0.0.0",
            "previous_version": None,
            "blacklisted_versions": [],
            "last_update_status": "idle",
            "last_update_version": None,
            "last_update_error": None,
            "last_update_at": None,
        }
        try:
            if self.state_path.is_file():
                loaded = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    defaults.update(loaded)
        except (OSError, ValueError) as exc:
            logger.warning("Unable to read %s (%s); using default state", self.state_path, exc)

        if not isinstance(defaults.get("blacklisted_versions"), list):
            defaults["blacklisted_versions"] = []
        return defaults

    def save_state(self, state: dict[str, Any]) -> None:
        """Atomically persist update_state.json to NETWATCH_DATA_DIR."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".update_state-", suffix=".tmp", dir=str(self.data_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, str(self.state_path))
        except OSError:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def _read_builtin_version(self) -> str:
        manifest_path = self.builtin_dir / "manifest.json"
        if manifest_path.is_file():
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("version"), str) and data["version"].strip():
                    return validate_version_name(data["version"])
            except (OSError, ValueError, UpdateVerificationError) as exc:
                logger.warning("Invalid builtin manifest.json (%s); using fallback version", exc)
        fallback = os.getenv("NETWATCH_BASE_IMAGE_VERSION", "2.0.0").strip() or "2.0.0"
        return validate_version_name(fallback)

    def ensure_seeded(self) -> str:
        """Seed /var/lib/netwatch/current from builtin directory on first boot if missing or broken."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.releases_dir.mkdir(parents=True, exist_ok=True)

        state = self.load_state()
        if self.current_link.is_symlink():
            resolved = Path(os.path.realpath(self.current_link))
            if resolved.is_dir() and (resolved / self.entrypoint).is_file():
                current_ver = str(state.get("current_version") or resolved.name)
                if not self.state_path.is_file():
                    state["current_version"] = current_ver
                    self.save_state(state)
                return current_ver

        if not self.builtin_dir.is_dir():
            raise RuntimeError(f"Builtin release directory not found: {self.builtin_dir}")

        builtin_version = self._read_builtin_version()
        target_release = self.releases_dir / builtin_version
        if target_release.exists():
            shutil.rmtree(target_release)
        shutil.copytree(self.builtin_dir, target_release)
        atomic_symlink_swap(self.current_link, target_release)

        state["current_version"] = builtin_version
        self.save_state(state)
        logger.info("Seeded initial LTS release %s from %s", builtin_version, self.builtin_dir)
        return builtin_version

    def _build_child_env(self, version: str, release_dir: Path) -> dict[str, str]:
        env = dict(os.environ)
        env["SENSOR_VARIANT"] = "lts"
        env["NETWATCH_SENSOR_VARIANT"] = "lts"
        env["SENSOR_VERSION"] = version
        env["NETWATCH_SENSOR_VERSION"] = version
        env["NETWATCH_UPDATE_STATE_PATH"] = str(self.state_path)
        bundled_sshd = release_dir / "bin" / "sshd"
        if bundled_sshd.is_file():
            env["SSHD_BINARY_PATH"] = str(bundled_sshd)
        return env

    def start_child(self, version: str) -> subprocess.Popen[Any]:
        """Launch the active sensor entrypoint from current symlink."""
        release_dir = Path(os.path.realpath(self.current_link))
        entrypoint_path = release_dir / self.entrypoint
        env = self._build_child_env(version, release_dir)
        logger.info("Starting sensor child (version=%s, entrypoint=%s)", version, entrypoint_path)
        proc = subprocess.Popen(
            [sys.executable, str(entrypoint_path)],
            cwd=str(release_dir),
            env=env,
        )
        self._child = proc
        self._child_started_at = time.monotonic()
        return proc

    def reap_zombies(self) -> int:
        """Reap orphaned zombie child processes when running as container PID 1.

        Returns the number of non-primary orphaned children reaped. If the
        supervised sensor child itself is reaped here, its exit status is
        recorded on ``self._child`` so ``poll()`` continues to report it.
        """
        if not hasattr(os, "waitpid") or not hasattr(os, "WNOHANG"):
            return 0

        reaped = 0
        child = self._child
        if child is not None and child.returncode is None:
            child.poll()

        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except (ChildProcessError, OSError):
                break
            if pid <= 0:
                break
            if child is not None and pid == child.pid:
                if child.returncode is None:
                    child.returncode = os.waitstatus_to_exitcode(status)
                continue
            reaped += 1

        if reaped:
            logger.debug("Reaped %d orphaned zombie child process(es)", reaped)
        return reaped

    def stop_child(self) -> None:
        """Stop running child gracefully with SIGTERM, falling back to SIGKILL after stop_timeout."""
        proc = self._child
        if proc is None:
            return
        if proc.poll() is None:
            logger.info("Stopping sensor child (pid=%s) with SIGTERM", proc.pid)
            try:
                proc.terminate()
                proc.wait(timeout=self.stop_timeout)
            except subprocess.TimeoutExpired:
                logger.warning(
                    "Sensor child (pid=%s) did not exit within %.1fs; sending SIGKILL", proc.pid, self.stop_timeout
                )
                try:
                    proc.kill()
                    proc.wait(timeout=5.0)
                except (OSError, subprocess.SubprocessError):
                    pass
            except OSError:
                pass
        self._child = None
        self.reap_zombies()

    def _clean_staging(self) -> None:
        if self.staging_dir.exists():
            shutil.rmtree(self.staging_dir, ignore_errors=True)

    def download_and_verify_bundle(self, manifest: dict[str, Any]) -> tuple[str, Path]:
        """Download, verify SHA-256 + Ed25519 signature, safely extract, and pre-flight check an update."""
        version = validate_version_name(str(manifest.get("version", "")))
        artifact_url = validate_artifact_url(
            str(manifest.get("artifact_url", "")),
            allow_insecure=self.allow_insecure_url,
        )
        expected_sha256 = str(manifest.get("sha256", "")).strip().lower()
        if not _SHA256_HEX_RE.match(expected_sha256):
            raise UpdateVerificationError("Manifest sha256 is missing or not a valid 64-char hex digest")
        signature_b64 = str(manifest.get("ed25519_signature", "")).strip()

        active_pubkey_path = self.current_link / "release_pubkey.pem"
        pubkey_source = active_pubkey_path if active_pubkey_path.is_file() else self.pubkey_path
        pubkeys = load_ed25519_public_keys(pubkey_source)

        self._clean_staging()
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        bundle_path = self.staging_dir / "bundle.tar.gz"
        extract_dir = self.staging_dir / "extracted"

        hasher = hashlib.sha256()
        total_bytes = 0
        try:
            with self.session.get(artifact_url, stream=True, timeout=DEFAULT_DOWNLOAD_TIMEOUT) as response:
                if response.status_code != 200:
                    raise UpdateVerificationError(
                        f"Download failed with HTTP {response.status_code} from {artifact_url}"
                    )
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        if int(content_length) > self.max_bundle_bytes:
                            raise UpdateVerificationError(
                                f"Bundle Content-Length {content_length} exceeds max {self.max_bundle_bytes} bytes"
                            )
                    except ValueError:
                        pass

                with open(bundle_path, "wb") as out_fh:
                    for chunk in response.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        total_bytes += len(chunk)
                        if total_bytes > self.max_bundle_bytes:
                            raise UpdateVerificationError(
                                f"Downloaded bundle exceeds max allowed size ({self.max_bundle_bytes} bytes)"
                            )
                        hasher.update(chunk)
                        out_fh.write(chunk)
        except requests.RequestException as exc:
            raise UpdateVerificationError(f"Failed downloading bundle from {artifact_url}: {exc}") from exc

        computed_sha256 = hasher.hexdigest().lower()
        if not hmac.compare_digest(computed_sha256, expected_sha256):
            raise UpdateVerificationError(f"SHA-256 mismatch: expected {expected_sha256}, computed {computed_sha256}")

        verify_bundle_signature(pubkeys, computed_sha256, signature_b64)
        safe_extract_tar(bundle_path, extract_dir, max_uncompressed_bytes=self.max_bundle_bytes * 4)
        preflight_validate(extract_dir, self.entrypoint)
        return version, extract_dir

    def _run_burn_in(self, proc: subprocess.Popen[Any]) -> tuple[bool, str | None]:
        """Monitor newly activated child during burn-in window for crashes and port health."""
        deadline = time.monotonic() + max(0.0, self.burn_in_seconds)
        ports_healthy = not self.health_ports

        while not self.shutdown_event.is_set():
            self.reap_zombies()
            rc = proc.poll()
            if rc is not None:
                return False, f"Child process exited prematurely during burn-in with code {rc}"

            if not ports_healthy and probe_tcp_ports(self.health_ports):
                ports_healthy = True
                logger.info("Burn-in health probe succeeded for ports %s", self.health_ports)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self.shutdown_event.wait(min(self.burn_in_poll_interval, remaining))

        if self.shutdown_event.is_set():
            return True, None

        rc = proc.poll()
        if rc is not None:
            return False, f"Child process exited during burn-in with code {rc}"

        if not ports_healthy and probe_tcp_ports(self.health_ports):
            ports_healthy = True

        if not ports_healthy:
            return False, f"Health ports {self.health_ports} did not become reachable during burn-in"

        return True, None

    def apply_update(self, manifest: dict[str, Any]) -> bool:
        """Execute full verified download, atomic A/B swap, burn-in verification, and auto-rollback."""
        state = self.load_state()
        old_version = str(state.get("current_version", "0.0.0"))
        target_version_raw = str(manifest.get("version", ""))

        try:
            new_version, extract_dir = self.download_and_verify_bundle(manifest)
        except Exception as exc:
            logger.error("Update verification/staging failed for %s: %s", target_version_raw, exc)
            self._clean_staging()
            state["last_update_status"] = "failed"
            state["last_update_version"] = target_version_raw or None
            state["last_update_error"] = str(exc)[:255]
            state["last_update_at"] = utc_now_iso()
            self.save_state(state)
            return False

        release_target = self.releases_dir / new_version
        if release_target.exists():
            shutil.rmtree(release_target)
        shutil.move(str(extract_dir), str(release_target))
        self._clean_staging()

        old_target = Path(os.path.realpath(self.current_link)) if self.current_link.is_symlink() else None

        logger.info("Applying verified LTS update %s -> %s", old_version, new_version)
        self.stop_child()

        if old_target is not None and old_target.is_dir():
            atomic_symlink_swap(self.previous_link, old_target)
        atomic_symlink_swap(self.current_link, release_target)

        new_proc = self.start_child(new_version)
        healthy, failure_reason = self._run_burn_in(new_proc)

        if self.shutdown_event.is_set():
            return False

        if healthy:
            state["current_version"] = new_version
            state["previous_version"] = old_version
            state["last_update_status"] = "ok"
            state["last_update_version"] = new_version
            state["last_update_error"] = None
            state["last_update_at"] = utc_now_iso()
            self.save_state(state)
            logger.info("LTS update to %s passed burn-in and is now active", new_version)
            return True

        # Burn-in failed -> automatic rollback
        logger.error("LTS update %s failed burn-in (%s); rolling back to %s", new_version, failure_reason, old_version)
        self.stop_child()

        if old_target is not None and old_target.is_dir():
            atomic_symlink_swap(self.current_link, old_target)

        blacklisted = list(state.get("blacklisted_versions", []))
        if new_version not in blacklisted:
            blacklisted.append(new_version)
        state["current_version"] = old_version
        state["blacklisted_versions"] = blacklisted
        state["last_update_status"] = "rolled_back"
        state["last_update_version"] = new_version
        state["last_update_error"] = (failure_reason or "Burn-in failed")[:255]
        state["last_update_at"] = utc_now_iso()
        self.save_state(state)

        self.start_child(old_version)
        return False

    def poll_update_manifest(self) -> dict[str, Any] | None:
        """Query backend /v2/sensors/updates/manifest across configured collector URLs."""
        state = self.load_state()
        current_version = str(state.get("current_version", "0.0.0"))
        params = {
            "sensor_type": self.sensor_type,
            "channel": self.sensor_channel,
            "arch": self._arch,
            "abi": self.sensor_abi,
            "current_version": current_version,
        }
        headers = {
            "Authorization": self.authorization,
            "User-Agent": f"NetWatch-LTS-Supervisor/{current_version}",
        }

        for base_url in self.collector_urls:
            url = f"{base_url}/v2/sensors/updates/manifest"
            try:
                response = self.session.get(url, params=params, headers=headers, timeout=DEFAULT_HTTP_TIMEOUT)
                if response.status_code == 200:
                    data = response.json()
                    if isinstance(data, dict):
                        return data
                logger.debug("Update manifest check returned HTTP %s from %s", response.status_code, url)
            except (requests.RequestException, ValueError) as exc:
                logger.debug("Update manifest check failed for %s: %s", url, exc)
        return None

    def check_and_apply_update(self) -> bool:
        """Poll for an eligible update and apply it if newer and not blacklisted."""
        manifest = self.poll_update_manifest()
        if not manifest or not manifest.get("update_available"):
            return False

        state = self.load_state()
        current_version = str(state.get("current_version", "0.0.0"))
        blacklisted = set(state.get("blacklisted_versions", []))
        candidate_version = str(manifest.get("version", "")).strip()

        if not candidate_version:
            logger.warning("Ignoring update manifest with empty version")
            return False
        if candidate_version in blacklisted:
            logger.info("Skipping blacklisted release version %s", candidate_version)
            return False
        if not is_newer_version(candidate_version, current_version):
            logger.info("Skipping non-newer release version %s (current=%s)", candidate_version, current_version)
            return False

        return self.apply_update(manifest)

    def _next_poll_deadline(self) -> float:
        jittered = max(1.0, self.poll_seconds * random.uniform(0.85, 1.15))
        return time.monotonic() + jittered

    def request_shutdown(self, _signum: int = 0, _frame: Any = None) -> None:
        """Signal handler initiating clean shutdown of supervisor and child."""
        self.shutdown_event.set()

    def run_forever(self) -> int:
        """Seed initial release, start child, supervise crashes, and poll for updates until stopped."""
        signal.signal(signal.SIGTERM, self.request_shutdown)
        signal.signal(signal.SIGINT, self.request_shutdown)

        current_version = self.ensure_seeded()
        self.start_child(current_version)
        next_poll = self._next_poll_deadline()
        restart_backoff = 1.0

        try:
            while not self.shutdown_event.is_set():
                self.reap_zombies()
                if self._child is not None:
                    rc = self._child.poll()
                    if rc is not None:
                        uptime = time.monotonic() - self._child_started_at
                        if uptime >= 60.0:
                            restart_backoff = 1.0
                        logger.warning(
                            "Sensor child exited unexpectedly (code=%s, uptime=%.1fs); restarting in %.1fs",
                            rc,
                            uptime,
                            restart_backoff,
                        )
                        if self.shutdown_event.wait(restart_backoff):
                            break
                        restart_backoff = min(restart_backoff * 2.0, 30.0)
                        current_version = str(self.load_state().get("current_version", current_version))
                        self.start_child(current_version)

                if time.monotonic() >= next_poll:
                    self.check_and_apply_update()
                    next_poll = self._next_poll_deadline()

                self.shutdown_event.wait(0.5)
        finally:
            logger.info("LTS supervisor shutting down cleanly")
            self.stop_child()
            self._clean_staging()

        return 0


def main() -> int:
    """Entry point for PID 1 LTS supervisor."""
    logging.basicConfig(
        level=os.getenv("NETWATCH_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    )
    supervisor = LTSSupervisor()
    return supervisor.run_forever()


if __name__ == "__main__":
    sys.exit(main())
