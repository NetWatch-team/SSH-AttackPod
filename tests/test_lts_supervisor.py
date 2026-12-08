"""Security and reliability tests for NetWatch LTS self-updating supervisor."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import socket
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lts_supervisor import (
    LTSSupervisor,
    UpdateVerificationError,
    is_newer_version,
    safe_extract_tar,
    validate_artifact_url,
)


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _healthy_monitor_script(port: int, marker_file: Path) -> str:
    return (
        "import json, os, signal, socket, sys, time\n"
        f"PORT = {port}\n"
        f"MARKER = {str(marker_file)!r}\n"
        "stop = False\n"
        "def _stop(_s, _f):\n"
        "    global stop\n"
        "    stop = True\n"
        "signal.signal(signal.SIGTERM, _stop)\n"
        "signal.signal(signal.SIGINT, _stop)\n"
        "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "srv.bind(('127.0.0.1', PORT))\n"
        "srv.listen(5)\n"
        "srv.settimeout(0.1)\n"
        "with open(MARKER, 'w', encoding='utf-8') as fh:\n"
        "    json.dump({\n"
        "        'version': os.getenv('SENSOR_VERSION', ''),\n"
        "        'variant': os.getenv('SENSOR_VARIANT', ''),\n"
        "        'sshd_binary_path': os.getenv('SSHD_BINARY_PATH', ''),\n"
        "    }, fh)\n"
        "while not stop:\n"
        "    try:\n"
        "        conn, _ = srv.accept()\n"
        "        conn.close()\n"
        "    except socket.timeout:\n"
        "        pass\n"
        "srv.close()\n"
    )


def _build_signed_bundle(
    dest_tar: Path,
    files: dict[str, tuple[bytes, int]],
    private_key: Ed25519PrivateKey,
) -> tuple[str, str]:
    """Build a tar.gz bundle and return (sha256_hex, base64_ed25519_sig)."""
    with tarfile.open(dest_tar, "w:gz") as tar:
        for arcname, (content, mode) in files.items():
            info = tarfile.TarInfo(name=arcname)
            info.size = len(content)
            info.mode = mode
            tar.addfile(info, io.BytesIO(content))

    sha256_hex = hashlib.sha256(dest_tar.read_bytes()).hexdigest().lower()
    sig_b64 = base64.b64encode(private_key.sign(sha256_hex.encode("ascii"))).decode("ascii")
    return sha256_hex, sig_b64


@pytest.fixture()
def ed25519_keypair(tmp_path: Path) -> tuple[Ed25519PrivateKey, Path]:
    private_key = Ed25519PrivateKey.generate()
    pubkey_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pubkey_path = tmp_path / "release_pubkey.pem"
    pubkey_path.write_bytes(pubkey_pem)
    return private_key, pubkey_path


@pytest.fixture()
def update_http_server():
    """Local HTTP server serving /v2/sensors/updates/manifest and /bundles/<name>."""
    state: dict[str, Any] = {"manifest": {"update_available": False}, "bundles": {}}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/v2/sensors/updates/manifest":
                body = json.dumps(state["manifest"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path in state["bundles"]:
                data: bytes = state["bundles"][path]
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.shutdown()
        server.server_close()


def _setup_builtin(tmp_path: Path, port: int, marker_file: Path, version: str = "1.0.0") -> Path:
    builtin_dir = tmp_path / "builtin"
    builtin_dir.mkdir(parents=True, exist_ok=True)
    (builtin_dir / "manifest.json").write_text(json.dumps({"version": version, "sensor_type": "ssh"}), encoding="utf-8")
    (builtin_dir / "monitor.py").write_text(_healthy_monitor_script(port, marker_file), encoding="utf-8")
    return builtin_dir


def test_first_boot_seeding_from_builtin(tmp_path: Path, ed25519_keypair: tuple[Ed25519PrivateKey, Path]) -> None:
    _, pubkey_path = ed25519_keypair
    port = _get_free_port()
    marker = tmp_path / "marker.json"
    builtin_dir = _setup_builtin(tmp_path, port, marker, version="1.0.0")
    data_dir = tmp_path / "data"

    sup = LTSSupervisor(
        data_dir=data_dir,
        builtin_dir=builtin_dir,
        pubkey_path=pubkey_path,
        health_ports=[port],
    )

    seeded_version = sup.ensure_seeded()
    assert seeded_version == "1.0.0"
    assert sup.current_link.is_symlink()
    assert Path(os.path.realpath(sup.current_link)) == (data_dir / "releases" / "1.0.0").resolve()
    assert (data_dir / "current" / "monitor.py").is_file()

    state = sup.load_state()
    assert state["current_version"] == "1.0.0"
    assert state["last_update_status"] == "idle"

    # Second call is idempotent
    assert sup.ensure_seeded() == "1.0.0"


def test_valid_signed_update_ab_swap_and_burn_in(
    tmp_path: Path,
    ed25519_keypair: tuple[Ed25519PrivateKey, Path],
    update_http_server: tuple[str, dict[str, Any]],
) -> None:
    private_key, pubkey_path = ed25519_keypair
    base_url, server_state = update_http_server
    port = _get_free_port()
    marker = tmp_path / "marker.json"
    builtin_dir = _setup_builtin(tmp_path, port, marker, version="1.0.0")
    data_dir = tmp_path / "data"

    bundle_tar = tmp_path / "v2.tar.gz"
    sshd_stub = b"#!/bin/sh\nexit 0\n"
    sha256_hex, sig_b64 = _build_signed_bundle(
        bundle_tar,
        {
            "monitor.py": (_healthy_monitor_script(port, marker).encode("utf-8"), 0o644),
            "manifest.json": (json.dumps({"version": "2.0.0"}).encode("utf-8"), 0o644),
            "bin/sshd": (sshd_stub, 0o755),
        },
        private_key,
    )
    server_state["bundles"]["/bundles/v2.tar.gz"] = bundle_tar.read_bytes()
    server_state["manifest"] = {
        "update_available": True,
        "version": "2.0.0",
        "artifact_url": f"{base_url}/bundles/v2.tar.gz",
        "sha256": sha256_hex,
        "ed25519_signature": sig_b64,
    }

    sup = LTSSupervisor(
        data_dir=data_dir,
        builtin_dir=builtin_dir,
        pubkey_path=pubkey_path,
        health_ports=[port],
        burn_in_seconds=1.0,
        burn_in_poll_interval=0.1,
        allow_insecure_url=True,
        collector_urls=[base_url],
    )
    try:
        sup.ensure_seeded()
        sup.start_child("1.0.0")
        assert sup.check_and_apply_update() is True

        state = sup.load_state()
        assert state["current_version"] == "2.0.0"
        assert state["previous_version"] == "1.0.0"
        assert state["last_update_status"] == "ok"
        assert state["last_update_version"] == "2.0.0"
        assert state["last_update_error"] is None
        assert Path(os.path.realpath(sup.current_link)) == (data_dir / "releases" / "2.0.0").resolve()
        assert Path(os.path.realpath(sup.previous_link)) == (data_dir / "releases" / "1.0.0").resolve()

        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        assert marker_data["version"] == "2.0.0"
        assert marker_data["variant"] == "lts"
        assert marker_data["sshd_binary_path"] == str((data_dir / "releases" / "2.0.0" / "bin" / "sshd").resolve())
    finally:
        sup.stop_child()


def test_tampered_tarball_sha256_mismatch_rejected(
    tmp_path: Path,
    ed25519_keypair: tuple[Ed25519PrivateKey, Path],
    update_http_server: tuple[str, dict[str, Any]],
) -> None:
    private_key, pubkey_path = ed25519_keypair
    base_url, server_state = update_http_server
    port = _get_free_port()
    marker = tmp_path / "marker.json"
    builtin_dir = _setup_builtin(tmp_path, port, marker, version="1.0.0")
    data_dir = tmp_path / "data"

    bundle_tar = tmp_path / "v2.tar.gz"
    sha256_hex, sig_b64 = _build_signed_bundle(
        bundle_tar,
        {"monitor.py": (_healthy_monitor_script(port, marker).encode("utf-8"), 0o644)},
        private_key,
    )
    # Tamper with bytes served over HTTP
    server_state["bundles"]["/bundles/v2.tar.gz"] = bundle_tar.read_bytes() + b"TAMPERED"
    server_state["manifest"] = {
        "update_available": True,
        "version": "2.0.0",
        "artifact_url": f"{base_url}/bundles/v2.tar.gz",
        "sha256": sha256_hex,
        "ed25519_signature": sig_b64,
    }

    sup = LTSSupervisor(
        data_dir=data_dir,
        builtin_dir=builtin_dir,
        pubkey_path=pubkey_path,
        health_ports=[port],
        burn_in_seconds=0.5,
        allow_insecure_url=True,
        collector_urls=[base_url],
    )
    sup.ensure_seeded()
    assert sup.check_and_apply_update() is False

    state = sup.load_state()
    assert state["current_version"] == "1.0.0"
    assert state["last_update_status"] == "failed"
    assert "SHA-256 mismatch" in (state["last_update_error"] or "")
    assert Path(os.path.realpath(sup.current_link)) == (data_dir / "releases" / "1.0.0").resolve()


def test_invalid_ed25519_signature_rejected(
    tmp_path: Path,
    ed25519_keypair: tuple[Ed25519PrivateKey, Path],
    update_http_server: tuple[str, dict[str, Any]],
) -> None:
    _, pubkey_path = ed25519_keypair
    wrong_key = Ed25519PrivateKey.generate()
    base_url, server_state = update_http_server
    port = _get_free_port()
    marker = tmp_path / "marker.json"
    builtin_dir = _setup_builtin(tmp_path, port, marker, version="1.0.0")
    data_dir = tmp_path / "data"

    bundle_tar = tmp_path / "v2.tar.gz"
    sha256_hex, wrong_sig = _build_signed_bundle(
        bundle_tar,
        {"monitor.py": (_healthy_monitor_script(port, marker).encode("utf-8"), 0o644)},
        wrong_key,
    )
    server_state["bundles"]["/bundles/v2.tar.gz"] = bundle_tar.read_bytes()
    server_state["manifest"] = {
        "update_available": True,
        "version": "2.0.0",
        "artifact_url": f"{base_url}/bundles/v2.tar.gz",
        "sha256": sha256_hex,
        "ed25519_signature": wrong_sig,
    }

    sup = LTSSupervisor(
        data_dir=data_dir,
        builtin_dir=builtin_dir,
        pubkey_path=pubkey_path,
        health_ports=[port],
        burn_in_seconds=0.5,
        allow_insecure_url=True,
        collector_urls=[base_url],
    )
    sup.ensure_seeded()
    assert sup.check_and_apply_update() is False

    state = sup.load_state()
    assert state["current_version"] == "1.0.0"
    assert state["last_update_status"] == "failed"
    assert "signature verification failed" in (state["last_update_error"] or "").lower()


@pytest.mark.parametrize(
    "attack_kind",
    ["path_traversal", "absolute_path", "symlink", "hardlink"],
)
def test_safe_extract_tar_blocks_malicious_archives(tmp_path: Path, attack_kind: str) -> None:
    tar_path = tmp_path / f"{attack_kind}.tar.gz"
    dest_dir = tmp_path / "staging_out"

    with tarfile.open(tar_path, "w:gz") as tar:
        if attack_kind == "path_traversal":
            info = tarfile.TarInfo(name="../../evil.py")
            data = b"print('pwned')\n"
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        elif attack_kind == "absolute_path":
            info = tarfile.TarInfo(name="/var/evil.py")
            data = b"print('pwned')\n"
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        elif attack_kind == "symlink":
            info = tarfile.TarInfo(name="escape_link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)
        elif attack_kind == "hardlink":
            info = tarfile.TarInfo(name="hard_link")
            info.type = tarfile.LNKTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)

    with pytest.raises(UpdateVerificationError):
        safe_extract_tar(tar_path, dest_dir)

    assert not (tmp_path / "evil.py").exists()


def test_oversized_bundle_rejected(
    tmp_path: Path,
    ed25519_keypair: tuple[Ed25519PrivateKey, Path],
    update_http_server: tuple[str, dict[str, Any]],
) -> None:
    private_key, pubkey_path = ed25519_keypair
    base_url, server_state = update_http_server
    port = _get_free_port()
    marker = tmp_path / "marker.json"
    builtin_dir = _setup_builtin(tmp_path, port, marker, version="1.0.0")
    data_dir = tmp_path / "data"

    bundle_tar = tmp_path / "oversized.tar.gz"
    sha256_hex, sig_b64 = _build_signed_bundle(
        bundle_tar,
        {"monitor.py": (os.urandom(4096), 0o644)},
        private_key,
    )
    server_state["bundles"]["/bundles/oversized.tar.gz"] = bundle_tar.read_bytes()
    server_state["manifest"] = {
        "update_available": True,
        "version": "2.0.0",
        "artifact_url": f"{base_url}/bundles/oversized.tar.gz",
        "sha256": sha256_hex,
        "ed25519_signature": sig_b64,
    }

    sup = LTSSupervisor(
        data_dir=data_dir,
        builtin_dir=builtin_dir,
        pubkey_path=pubkey_path,
        health_ports=[port],
        allow_insecure_url=True,
        collector_urls=[base_url],
        max_bundle_bytes=1024,
    )
    sup.ensure_seeded()
    assert sup.check_and_apply_update() is False
    state = sup.load_state()
    assert state["last_update_status"] == "failed"
    assert "exceeds max" in (state["last_update_error"] or "").lower()


def test_non_https_artifact_url_rejected_by_default() -> None:
    with pytest.raises(UpdateVerificationError, match="non-HTTPS"):
        validate_artifact_url("http://evil.example/bundle.tar.gz", allow_insecure=False)
    assert validate_artifact_url("https://releases.netwatch.team/bundle.tar.gz", allow_insecure=False).startswith(
        "https://"
    )
    assert validate_artifact_url("http://127.0.0.1:8080/bundle.tar.gz", allow_insecure=True).startswith("http://")


def test_automatic_rollback_on_crashing_release_and_blacklisting(
    tmp_path: Path,
    ed25519_keypair: tuple[Ed25519PrivateKey, Path],
    update_http_server: tuple[str, dict[str, Any]],
) -> None:
    private_key, pubkey_path = ed25519_keypair
    base_url, server_state = update_http_server
    port = _get_free_port()
    marker = tmp_path / "marker.json"
    builtin_dir = _setup_builtin(tmp_path, port, marker, version="1.0.0")
    data_dir = tmp_path / "data"

    crashing_script = b"import sys\nsys.exit(42)\n"
    bundle_tar = tmp_path / "v2_crash.tar.gz"
    sha256_hex, sig_b64 = _build_signed_bundle(
        bundle_tar,
        {"monitor.py": (crashing_script, 0o644)},
        private_key,
    )
    server_state["bundles"]["/bundles/v2_crash.tar.gz"] = bundle_tar.read_bytes()
    server_state["manifest"] = {
        "update_available": True,
        "version": "2.0.0",
        "artifact_url": f"{base_url}/bundles/v2_crash.tar.gz",
        "sha256": sha256_hex,
        "ed25519_signature": sig_b64,
    }

    sup = LTSSupervisor(
        data_dir=data_dir,
        builtin_dir=builtin_dir,
        pubkey_path=pubkey_path,
        health_ports=[port],
        burn_in_seconds=1.5,
        burn_in_poll_interval=0.1,
        allow_insecure_url=True,
        collector_urls=[base_url],
    )
    try:
        sup.ensure_seeded()
        sup.start_child("1.0.0")
        assert sup.check_and_apply_update() is False

        state = sup.load_state()
        assert state["current_version"] == "1.0.0"
        assert state["last_update_status"] == "rolled_back"
        assert state["last_update_version"] == "2.0.0"
        assert "2.0.0" in state["blacklisted_versions"]
        assert Path(os.path.realpath(sup.current_link)) == (data_dir / "releases" / "1.0.0").resolve()

        # Rolled-back v1 child should be running again
        assert sup._child is not None
        assert sup._child.poll() is None

        # Next poll must skip blacklisted version 2.0.0 without re-attempting
        assert sup.check_and_apply_update() is False
    finally:
        sup.stop_child()


def test_automatic_rollback_on_unhealthy_port_during_burn_in(
    tmp_path: Path,
    ed25519_keypair: tuple[Ed25519PrivateKey, Path],
    update_http_server: tuple[str, dict[str, Any]],
) -> None:
    private_key, pubkey_path = ed25519_keypair
    base_url, server_state = update_http_server
    port = _get_free_port()
    marker = tmp_path / "marker.json"
    builtin_dir = _setup_builtin(tmp_path, port, marker, version="1.0.0")
    data_dir = tmp_path / "data"

    # Hangs without opening the expected TCP health port
    no_port_script = b"import time\ntime.sleep(30)\n"
    bundle_tar = tmp_path / "v2_noport.tar.gz"
    sha256_hex, sig_b64 = _build_signed_bundle(
        bundle_tar,
        {"monitor.py": (no_port_script, 0o644)},
        private_key,
    )
    server_state["bundles"]["/bundles/v2_noport.tar.gz"] = bundle_tar.read_bytes()
    server_state["manifest"] = {
        "update_available": True,
        "version": "2.1.0",
        "artifact_url": f"{base_url}/bundles/v2_noport.tar.gz",
        "sha256": sha256_hex,
        "ed25519_signature": sig_b64,
    }

    sup = LTSSupervisor(
        data_dir=data_dir,
        builtin_dir=builtin_dir,
        pubkey_path=pubkey_path,
        health_ports=[port],
        burn_in_seconds=0.8,
        burn_in_poll_interval=0.1,
        allow_insecure_url=True,
        collector_urls=[base_url],
    )
    try:
        sup.ensure_seeded()
        sup.start_child("1.0.0")
        assert sup.check_and_apply_update() is False

        state = sup.load_state()
        assert state["current_version"] == "1.0.0"
        assert state["last_update_status"] == "rolled_back"
        assert "2.1.0" in state["blacklisted_versions"]
        assert "did not become reachable" in (state["last_update_error"] or "")
        assert Path(os.path.realpath(sup.current_link)) == (data_dir / "releases" / "1.0.0").resolve()

        # Verify v1 restarted and binds the port again
        time.sleep(0.3)
        assert sup._child is not None
        assert sup._child.poll() is None
    finally:
        sup.stop_child()


def test_preflight_py_compile_rejects_syntax_error_before_swap(
    tmp_path: Path,
    ed25519_keypair: tuple[Ed25519PrivateKey, Path],
    update_http_server: tuple[str, dict[str, Any]],
) -> None:
    private_key, pubkey_path = ed25519_keypair
    base_url, server_state = update_http_server
    port = _get_free_port()
    marker = tmp_path / "marker.json"
    builtin_dir = _setup_builtin(tmp_path, port, marker, version="1.0.0")
    data_dir = tmp_path / "data"

    broken_syntax = b"def broken(:\n    pass\n"
    bundle_tar = tmp_path / "v2_syntax.tar.gz"
    sha256_hex, sig_b64 = _build_signed_bundle(
        bundle_tar,
        {"monitor.py": (broken_syntax, 0o644)},
        private_key,
    )
    server_state["bundles"]["/bundles/v2_syntax.tar.gz"] = bundle_tar.read_bytes()
    server_state["manifest"] = {
        "update_available": True,
        "version": "2.2.0",
        "artifact_url": f"{base_url}/bundles/v2_syntax.tar.gz",
        "sha256": sha256_hex,
        "ed25519_signature": sig_b64,
    }

    sup = LTSSupervisor(
        data_dir=data_dir,
        builtin_dir=builtin_dir,
        pubkey_path=pubkey_path,
        health_ports=[port],
        burn_in_seconds=0.5,
        allow_insecure_url=True,
        collector_urls=[base_url],
    )
    try:
        sup.ensure_seeded()
        proc_v1 = sup.start_child("1.0.0")
        assert sup.check_and_apply_update() is False

        # v1 child was never stopped and current symlink was never touched
        assert proc_v1.poll() is None
        assert Path(os.path.realpath(sup.current_link)) == (data_dir / "releases" / "1.0.0").resolve()

        state = sup.load_state()
        assert state["current_version"] == "1.0.0"
        assert state["last_update_status"] == "failed"
        assert "py_compile" in (state["last_update_error"] or "")
    finally:
        sup.stop_child()


def test_is_newer_version_semver_comparisons() -> None:
    assert is_newer_version("2.1.0", "2.0.0") is True
    assert is_newer_version("v2.10.0", "2.2.0") is True
    assert is_newer_version("2.0.0", "2.0.0") is False
    assert is_newer_version("1.9.9", "2.0.0") is False


def test_dual_key_ring_accepts_primary_and_recovery_rejects_untrusted(tmp_path: Path) -> None:
    import base64
    import hashlib

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from lts_supervisor import load_ed25519_public_keys, verify_bundle_signature

    primary = Ed25519PrivateKey.generate()
    recovery = Ed25519PrivateKey.generate()
    untrusted = Ed25519PrivateKey.generate()

    primary_pem = primary.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    recovery_pem = recovery.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    ring_path = tmp_path / "release_pubkey.pem"
    ring_path.write_bytes(b"# Primary\n" + primary_pem + b"# Recovery\n" + recovery_pem)

    keys = load_ed25519_public_keys(ring_path)
    assert len(keys) == 2

    digest = hashlib.sha256(b"dual-key-ring-test").hexdigest()
    sig_primary = base64.b64encode(primary.sign(digest.encode("ascii"))).decode("ascii")
    sig_recovery = base64.b64encode(recovery.sign(digest.encode("ascii"))).decode("ascii")
    sig_untrusted = base64.b64encode(untrusted.sign(digest.encode("ascii"))).decode("ascii")

    verify_bundle_signature(keys, digest, sig_primary)
    verify_bundle_signature(keys, digest, sig_recovery)
    with pytest.raises(UpdateVerificationError, match="verification failed"):
        verify_bundle_signature(keys, digest, sig_untrusted)


def test_preflight_rejects_corrupt_bundled_pubkey(tmp_path: Path) -> None:
    from lts_supervisor import preflight_validate

    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "monitor.py").write_text("print('ok')\n", encoding="utf-8")
    (release_dir / "release_pubkey.pem").write_text("not a valid pem\n", encoding="utf-8")

    with pytest.raises(UpdateVerificationError, match="No PEM public key blocks"):
        preflight_validate(release_dir, "monitor.py")


def test_reap_zombies_reaps_orphans_and_preserves_child_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sup = LTSSupervisor(data_dir=tmp_path / "data", builtin_dir=tmp_path / "builtin")

    class _FakeChild:
        pid = 4242
        returncode: int | None = None

        def poll(self) -> int | None:
            return self.returncode

    fake_child = _FakeChild()
    sup._child = fake_child  # type: ignore[assignment]

    # Simulate two orphaned [sshd] zombies plus the primary child exiting with code 7.
    wait_results = iter([(9001, 0), (4242, 7 << 8), (9002, 0), (0, 0)])

    def _fake_waitpid(pid: int, options: int) -> tuple[int, int]:
        assert pid == -1
        assert options == os.WNOHANG
        return next(wait_results)

    monkeypatch.setattr(os, "waitpid", _fake_waitpid)

    reaped = sup.reap_zombies()
    assert reaped == 2
    assert fake_child.returncode == 7


def test_reap_zombies_handles_no_children(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sup = LTSSupervisor(data_dir=tmp_path / "data", builtin_dir=tmp_path / "builtin")

    def _raise_echild(_pid: int, _options: int) -> tuple[int, int]:
        raise ChildProcessError("No child processes")

    monkeypatch.setattr(os, "waitpid", _raise_echild)
    assert sup.reap_zombies() == 0
