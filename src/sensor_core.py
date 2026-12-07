"""Shared NetWatch Sensor Resilience Core.

Reusable across SSH-AttackPod, Telnet-AttackPod, and SMTP_IMAP_POP3-AttackPod.
Provides:
- AttackSpool: Persistent SQLite WAL bounded ring-buffer with drop-oldest eviction
  and automatic fallback to in-memory SQLite on read-only filesystems.
- PublicIPResolver: Non-blocking public IP discovery with disk caching and
  periodic multi-endpoint background refresh.
- ResilientForwarder: Multi-endpoint failover, per-endpoint circuit breaker,
  batch delivery with transparent 404/405 single-event fallback, full-jitter
  exponential backoff, Retry-After handling, and 401/403 long backoff.
- SensorWatchdog: Periodic loopback TCP port and worker thread/heartbeat
  supervision with bounded auto-restart and unrecoverable exit callback.
- SensorHeartbeatWorker: Periodic telemetry reporting to /v2/sensors/heartbeat.
- validate_configuration: Startup validation rejecting missing/placeholder values.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import random
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

import requests

logger = logging.getLogger(__name__)

DEFAULT_COLLECTOR_URLS: tuple[str, ...] = (
    "https://api.netwatch.team",
    "https://api.netwatch.de",
)
DEFAULT_SPOOL_PATH = "/var/lib/netwatch/spool.db"
DEFAULT_STATE_PATH = "/var/lib/netwatch/state.json"
DEFAULT_UPDATE_STATE_PATH = "/var/lib/netwatch/update_state.json"
DEFAULT_MAX_QUEUE_SIZE = 50000
DEFAULT_HTTP_TIMEOUT: tuple[float, float] = (3.0, 10.0)

TRANSIENT_HTTP_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
AUTH_ERROR_STATUS_CODES: frozenset[int] = frozenset({401, 403})
BATCH_UNSUPPORTED_STATUS_CODES: frozenset[int] = frozenset({404, 405})
DROP_CLIENT_ERROR_STATUS_CODES: frozenset[int] = frozenset({400, 422})

_PLACEHOLDER_LITERALS: frozenset[str] = frozenset(
    {
        "changeme",
        "change-me",
        "change_me",
        "replace_me",
        "replace-me",
        "placeholder",
        "todo",
        "none",
        "null",
        "example",
        "xxx",
    }
)


class ConfigurationError(ValueError):
    """Raised when mandatory sensor configuration is missing or still a placeholder."""


def is_placeholder_value(value: str) -> bool:
    """Return True if a configuration value is empty or an unreplaced template placeholder."""
    stripped = value.strip()
    if not stripped:
        return True
    if stripped.startswith("<") and stripped.endswith(">"):
        return True
    lower = stripped.lower()
    if lower.startswith("your-") or lower.startswith("your_"):
        return True
    return lower in _PLACEHOLDER_LITERALS


def validate_configuration(
    required_vars: tuple[str, ...] = ("NETWATCH_COLLECTOR_AUTHORIZATION", "SENSOR_UUID"),
    env: Mapping[str, str] | None = None,
) -> None:
    """Validate required environment variables and fail fast on missing/placeholder values."""
    source = env if env is not None else os.environ
    invalid_vars = [var for var in required_vars if is_placeholder_value(source.get(var, ""))]
    if invalid_vars:
        joined = ", ".join(invalid_vars)
        raise ConfigurationError(f"Missing or placeholder configuration for required environment variable(s): {joined}")


def resolve_collector_urls(env: Mapping[str, str] | None = None) -> list[str]:
    """Resolve ordered list of collector base URLs with backward compatibility."""
    source = env if env is not None else os.environ
    raw_multi = source.get("NETWATCH_COLLECTOR_URLS", "").strip()
    if raw_multi:
        urls = [u.strip().rstrip("/") for u in raw_multi.split(",") if u.strip()]
        if urls:
            return urls
    raw_single = source.get("NETWATCH_COLLECTOR_URL", "").strip()
    if raw_single:
        return [raw_single.rstrip("/")]
    return list(DEFAULT_COLLECTOR_URLS)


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


def detect_abi() -> str:
    """Detect OS/ABI identifier (e.g. ubuntu-24.04) or fall back to Python version."""
    override = os.getenv("NETWATCH_SENSOR_ABI", "").strip()
    if override:
        return override
    os_release_path = "/etc/os-release"
    if os.path.exists(os_release_path):
        try:
            values: dict[str, str] = {}
            with open(os_release_path, encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if "=" in line and not line.startswith("#"):
                        k, v = line.split("=", 1)
                        values[k] = v.strip().strip('"').strip("'")
            os_id = values.get("ID", "")
            version_id = values.get("VERSION_ID", "")
            if os_id and version_id:
                return f"{os_id}-{version_id}"
        except OSError:
            pass
    return f"python-{sys.version_info.major}.{sys.version_info.minor}"


def mask_payload_for_log(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow copy of an attack payload with metadata.password masked."""
    masked = dict(payload)
    meta = payload.get("metadata")
    if isinstance(meta, dict):
        masked_meta = dict(meta)
        if "password" in masked_meta:
            masked_meta["password"] = "***"
        masked["metadata"] = masked_meta
    return masked


def _parse_retry_after(header_value: str | None, max_seconds: float = 600.0) -> float | None:
    """Parse numeric Retry-After header seconds, clamped to [0, max_seconds]."""
    if not header_value:
        return None
    try:
        seconds = float(header_value.strip())
    except ValueError:
        return None
    if seconds < 0:
        return 0.0
    return min(seconds, max_seconds)


class AttackSpool:
    """Thread-safe bounded SQLite WAL spool with drop-oldest eviction."""

    def __init__(self, db_path: str | None = None, max_size: int | None = None) -> None:
        resolved_path = db_path if db_path is not None else os.getenv("NETWATCH_SPOOL_PATH", DEFAULT_SPOOL_PATH)
        resolved_max = (
            max_size if max_size is not None else int(os.getenv("NETWATCH_MAX_QUEUE_SIZE", str(DEFAULT_MAX_QUEUE_SIZE)))
        )
        self._max_size = max(1, resolved_max)
        self._lock = threading.Lock()
        self._closed = False
        self._in_memory = False
        self._db_path = resolved_path
        self._conn = self._open_connection(resolved_path)

    def _open_connection(self, path: str) -> sqlite3.Connection:
        if path != ":memory:":
            try:
                parent = os.path.dirname(os.path.abspath(path))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                conn = sqlite3.connect(path, check_same_thread=False)
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute("PRAGMA busy_timeout=5000")
                self._init_schema(conn)
                return conn
            except (OSError, sqlite3.Error) as exc:
                logger.warning(
                    "Unable to initialize disk spool at %s (%s); falling back to in-memory SQLite spool",
                    path,
                    exc,
                )

        self._in_memory = True
        self._db_path = ":memory:"
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.execute("PRAGMA busy_timeout=5000")
        self._init_schema(conn)
        return conn

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS attack_spool (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )

    @property
    def is_in_memory(self) -> bool:
        """Return True if the spool fell back to or was configured as in-memory."""
        return self._in_memory

    @property
    def db_path(self) -> str:
        """Return active SQLite path or ':memory:'."""
        return self._db_path

    def enqueue(self, payload: dict[str, Any]) -> None:
        """Persist an attack payload atomically, dropping oldest rows if capacity is exceeded."""
        serialized = json.dumps(payload, separators=(",", ":"))
        now = time.time()
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute(
                    "INSERT INTO attack_spool (created_at, payload) VALUES (?, ?)",
                    (now, serialized),
                )
                row = self._conn.execute("SELECT COUNT(*) FROM attack_spool").fetchone()
                count = int(row[0]) if row else 0
                if count > self._max_size:
                    overflow = count - self._max_size
                    self._conn.execute(
                        "DELETE FROM attack_spool WHERE id IN (SELECT id FROM attack_spool ORDER BY id ASC LIMIT ?)",
                        (overflow,),
                    )

    def peek_batch(self, limit: int = 50) -> list[tuple[int, dict[str, Any]]]:
        """Return up to `limit` oldest queued (id, payload) tuples without deleting them."""
        if limit <= 0:
            return []
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                "SELECT id, payload FROM attack_spool ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()

            results: list[tuple[int, dict[str, Any]]] = []
            corrupt_ids: list[int] = []
            for row_id, raw_payload in rows:
                try:
                    parsed = json.loads(raw_payload)
                    if isinstance(parsed, dict):
                        results.append((int(row_id), parsed))
                    else:
                        corrupt_ids.append(int(row_id))
                except (ValueError, TypeError):
                    corrupt_ids.append(int(row_id))

            if corrupt_ids:
                with self._conn:
                    self._conn.executemany(
                        "DELETE FROM attack_spool WHERE id = ?",
                        [(cid,) for cid in corrupt_ids],
                    )
            return results

    def ack_batch(self, ids: list[int]) -> None:
        """Delete acknowledged event IDs from the spool."""
        if not ids:
            return
        with self._lock:
            if self._closed:
                return
            with self._conn:
                self._conn.executemany(
                    "DELETE FROM attack_spool WHERE id = ?",
                    [(row_id,) for row_id in ids],
                )

    def depth(self) -> int:
        """Return current number of queued events in the spool."""
        with self._lock:
            if self._closed:
                return 0
            row = self._conn.execute("SELECT COUNT(*) FROM attack_spool").fetchone()
            return int(row[0]) if row else 0

    def close(self) -> None:
        """Close the underlying SQLite connection cleanly."""
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()


class PublicIPResolver:
    """Non-blocking public IP resolver with disk cache and multi-endpoint refresh."""

    def __init__(
        self,
        collector_urls: list[str] | None = None,
        state_path: str | None = None,
        refresh_seconds: float | None = None,
        static_ip: str | None = None,
        session: requests.Session | None = None,
        shutdown_event: threading.Event | None = None,
        initial_retry_backoff: float = 5.0,
        max_retry_backoff: float = 300.0,
    ) -> None:
        if static_ip is not None:
            self._static_ip: str | None = static_ip.strip() or None
        else:
            self._static_ip = os.getenv("ATTACK_POD_IP", "").strip() or None

        self._collector_urls = collector_urls if collector_urls is not None else resolve_collector_urls()
        self._state_path = (
            state_path if state_path is not None else os.getenv("NETWATCH_STATE_PATH", DEFAULT_STATE_PATH)
        )
        self._refresh_seconds = (
            refresh_seconds if refresh_seconds is not None else float(os.getenv("NETWATCH_IP_REFRESH_SECONDS", "1800"))
        )
        self._session = session or requests.Session()
        self._shutdown_event = shutdown_event or threading.Event()
        self._stop_event = threading.Event()
        self._initial_retry_backoff = max(0.05, initial_retry_backoff)
        self._max_retry_backoff = max(self._initial_retry_backoff, max_retry_backoff)

        self._lock = threading.Lock()
        self._resolved_event = threading.Event()
        self._current_ip: str | None = self._static_ip
        self._thread: threading.Thread | None = None

        if self._static_ip:
            self._resolved_event.set()
        else:
            cached = self._load_cached_ip()
            if cached:
                self._current_ip = cached
                self._resolved_event.set()
                logger.info("Loaded cached public IP %s from %s", cached, self._state_path)

    def _is_stopped(self) -> bool:
        return self._stop_event.is_set() or self._shutdown_event.is_set()

    def _wait(self, seconds: float) -> bool:
        deadline = time.monotonic() + max(0.0, seconds)
        while not self._is_stopped():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._stop_event.wait(min(remaining, 0.5))
        return True

    def _load_cached_ip(self) -> str | None:
        try:
            with open(self._state_path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                ip = data.get("ip")
                if isinstance(ip, str) and ip.strip():
                    return ip.strip()
        except (OSError, ValueError):
            pass
        return None

    def _save_cached_ip(self, ip: str) -> None:
        try:
            parent = os.path.dirname(os.path.abspath(self._state_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump({"ip": ip, "updated_at": time.time()}, fh)
                os.replace(tmp_path, self._state_path)
            except OSError:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        except OSError as exc:
            logger.warning("Unable to persist cached IP to %s: %s", self._state_path, exc)

    def get_ip(self) -> str | None:
        """Return currently known public IP, or None if not yet resolved."""
        if self._static_ip:
            return self._static_ip
        with self._lock:
            return self._current_ip

    def wait_initial(self, timeout: float = 2.0) -> str | None:
        """Wait briefly for initial IP resolution without ever blocking startup indefinitely."""
        if self._static_ip:
            return self._static_ip
        self._resolved_event.wait(timeout=max(0.0, timeout))
        return self.get_ip()

    def refresh_once(self) -> str | None:
        """Attempt to resolve public IP across all configured collector endpoints."""
        if self._static_ip:
            return self._static_ip

        for base_url in self._collector_urls:
            url = f"{base_url}/check_ip"
            try:
                response = self._session.get(url, timeout=DEFAULT_HTTP_TIMEOUT)
                if response.status_code == 200:
                    data = response.json()
                    ip = data.get("ip") if isinstance(data, dict) else None
                    if isinstance(ip, str) and ip.strip():
                        clean_ip = ip.strip()
                        with self._lock:
                            changed = clean_ip != self._current_ip
                            self._current_ip = clean_ip
                        self._resolved_event.set()
                        self._save_cached_ip(clean_ip)
                        if changed:
                            logger.info("Resolved public IP %s via %s", clean_ip, base_url)
                        return clean_ip
                else:
                    logger.warning(
                        "Non-200 status %s from %s during IP check",
                        response.status_code,
                        url,
                    )
            except (requests.RequestException, ValueError) as exc:
                logger.warning("Failed to resolve public IP via %s: %s", url, exc)
        return None

    def _run_loop(self) -> None:
        attempt = 0
        while not self._is_stopped():
            resolved = self.refresh_once()
            if resolved:
                attempt = 0
                if self._wait(self._refresh_seconds):
                    break
            else:
                cap = min(self._max_retry_backoff, self._initial_retry_backoff * (2**attempt))
                delay = random.uniform(0.0, cap)
                attempt += 1
                if self._wait(delay):
                    break

    def start(self) -> threading.Thread | None:
        """Start background IP refresh daemon thread unless static IP is configured."""
        if self._static_ip:
            return None
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="public-ip-resolver", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        """Stop background IP refresh thread."""
        self._stop_event.set()


class _EndpointCircuitBreaker:
    """Per-endpoint circuit breaker with half-open recovery probe."""

    def __init__(self, failure_threshold: int = 5, recovery_timeout: float = 30.0) -> None:
        self._failure_threshold = max(1, failure_threshold)
        self._recovery_timeout = max(0.0, recovery_timeout)
        self.consecutive_failures = 0
        self.opened_at: float | None = None

    def is_open(self, now: float | None = None) -> bool:
        if self.opened_at is None:
            return False
        current = now if now is not None else time.monotonic()
        if (current - self.opened_at) >= self._recovery_timeout:
            return False  # half-open: allow probe
        return True

    def record_success(self) -> None:
        self.consecutive_failures = 0
        self.opened_at = None

    def record_failure(self, now: float | None = None) -> None:
        self.consecutive_failures += 1
        if self.consecutive_failures >= self._failure_threshold:
            self.opened_at = now if now is not None else time.monotonic()


class ResilientForwarder:
    """Multi-endpoint resilient batch & single-event attack forwarder."""

    def __init__(
        self,
        spool: AttackSpool,
        path_fragment: str,
        sensor_type: str = "SSH",
        collector_urls: list[str] | None = None,
        authorization: str | None = None,
        sensor_version: str | None = None,
        sensor_variant: str | None = None,
        batch_size: int = 50,
        initial_backoff: float = 2.0,
        max_backoff: float = 60.0,
        auth_backoff: float = 300.0,
        circuit_failure_threshold: int = 5,
        circuit_recovery_seconds: float = 30.0,
        session: requests.Session | None = None,
        shutdown_event: threading.Event | None = None,
        ip_resolver: PublicIPResolver | None = None,
        test_mode: bool = False,
    ) -> None:
        self._spool = spool
        self._path_fragment = path_fragment.strip("/")
        self._sensor_type = sensor_type
        self._collector_urls = collector_urls if collector_urls is not None else resolve_collector_urls()
        self._authorization = (
            authorization if authorization is not None else os.getenv("NETWATCH_COLLECTOR_AUTHORIZATION", "")
        )
        self._sensor_version = (
            sensor_version if sensor_version is not None else os.getenv("NETWATCH_SENSOR_VERSION", "2.0.0")
        )
        self._sensor_variant = (
            sensor_variant if sensor_variant is not None else os.getenv("NETWATCH_SENSOR_VARIANT", "standard")
        )
        self._batch_size = max(1, min(batch_size, 100))
        self._initial_backoff = max(0.05, initial_backoff)
        self._max_backoff = max(self._initial_backoff, max_backoff)
        self._auth_backoff = max(0.0, auth_backoff)
        self._session = session or requests.Session()
        self._shutdown_event = shutdown_event or threading.Event()
        self._stop_event = threading.Event()
        self._ip_resolver = ip_resolver
        self._test_mode = test_mode

        self._breakers: dict[str, _EndpointCircuitBreaker] = {
            url: _EndpointCircuitBreaker(circuit_failure_threshold, circuit_recovery_seconds)
            for url in self._collector_urls
        }
        self._batch_supported: dict[str, bool] = {url: True for url in self._collector_urls}
        self._attempt = 0
        self.last_heartbeat: float = time.monotonic()

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": self._authorization,
            "User-Agent": f"NetWatch-{self._sensor_type}-AttackPod/{self._sensor_version}",
            "X-Sensor-Version": self._sensor_version,
            "X-Sensor-Variant": self._sensor_variant,
        }

    def _is_stopped(self) -> bool:
        return self._stop_event.is_set() or self._shutdown_event.is_set()

    def _wait(self, seconds: float) -> bool:
        deadline = time.monotonic() + max(0.0, seconds)
        while not self._is_stopped():
            self.last_heartbeat = time.monotonic()
            remaining = deadline - self.last_heartbeat
            if remaining <= 0:
                return False
            self._stop_event.wait(min(remaining, 0.5))
        return True

    def _select_endpoints(self) -> list[str]:
        now = time.monotonic()
        available = [url for url in self._collector_urls if not self._breakers[url].is_open(now)]
        if available:
            return available
        # All breakers open: pick endpoint with oldest opened_at as last-resort probe
        return sorted(self._collector_urls, key=lambda u: self._breakers[u].opened_at or 0.0)

    def _fill_missing_destination(self, batch: list[tuple[int, dict[str, Any]]]) -> bool:
        """Populate empty destination fields from PublicIPResolver if available."""
        needs_ip = any(not item.get("destination") for _, item in batch)
        if not needs_ip:
            return True
        if self._ip_resolver is None:
            return True
        resolved_ip = self._ip_resolver.get_ip()
        if not resolved_ip:
            return False
        for _, item in batch:
            if not item.get("destination"):
                item["destination"] = resolved_ip
        return True

    def _log_delivered_single(self, payload: dict[str, Any]) -> None:
        safe_log_json = json.dumps(mask_payload_for_log(payload))
        if self._test_mode:
            logger.info(
                "Reported the following JSON to the NetWatch collector IN TEST MODE ATTACK WILL NOT BE SAVED: %s",
                safe_log_json,
            )
        else:
            logger.info("Reported the following JSON to the NetWatch collector: %s", safe_log_json)

    def _try_send_batch(
        self,
        base_url: str,
        batch: list[tuple[int, dict[str, Any]]],
    ) -> tuple[str, float | None]:
        """Attempt batch submission.

        Returns (status, retry_after) where status is one of:
        'ok', 'fallback_single', 'auth_error', 'transient'.
        """
        url = f"{base_url}/v2/add_attack/batch"
        ids = [row_id for row_id, _ in batch]
        payloads = [payload for _, payload in batch]
        try:
            response = self._session.post(
                url,
                json={"attacks": payloads},
                headers=self._headers(),
                timeout=DEFAULT_HTTP_TIMEOUT,
            )
        except requests.RequestException as exc:
            logger.warning("Transient request error posting batch to %s: %s", url, exc)
            self._breakers[base_url].record_failure()
            return ("transient", None)

        code = response.status_code
        if code == 200:
            self._spool.ack_batch(ids)
            self._breakers[base_url].record_success()
            self._attempt = 0
            logger.info(
                "Reported batch of %d attack(s) to the NetWatch collector (%s)",
                len(ids),
                base_url,
            )
            return ("ok", None)

        if code in BATCH_UNSUPPORTED_STATUS_CODES:
            logger.info("Batch endpoint %s returned %s; falling back to single-event delivery", url, code)
            self._batch_supported[base_url] = False
            return ("fallback_single", None)

        if code in AUTH_ERROR_STATUS_CODES:
            logger.error(
                "Authentication error (%s) from %s; preserving %d queued event(s) and backing off %ss",
                code,
                url,
                self._spool.depth(),
                self._auth_backoff,
            )
            return ("auth_error", None)

        if code in DROP_CLIENT_ERROR_STATUS_CODES:
            logger.warning(
                "Batch endpoint %s rejected batch with %s; retrying items individually",
                url,
                code,
            )
            return ("fallback_single", None)

        if code in TRANSIENT_HTTP_STATUS_CODES:
            retry_after = _parse_retry_after(response.headers.get("Retry-After") if response.headers else None)
            logger.warning("Transient status %s from %s: %s", code, url, getattr(response, "text", ""))
            self._breakers[base_url].record_failure()
            return ("transient", retry_after)

        logger.warning("Unexpected status %s from %s; treating as transient", code, url)
        self._breakers[base_url].record_failure()
        return ("transient", None)

    def _try_send_single(
        self,
        base_url: str,
        row_id: int,
        payload: dict[str, Any],
    ) -> tuple[str, float | None]:
        """Attempt single-event submission.

        Returns (status, retry_after) where status is one of:
        'ok', 'dropped', 'auth_error', 'transient'.
        """
        url = f"{base_url}/v2/add_attack/{self._path_fragment}"
        try:
            response = self._session.post(
                url,
                json=payload,
                headers=self._headers(),
                timeout=DEFAULT_HTTP_TIMEOUT,
            )
        except requests.RequestException as exc:
            logger.warning("Transient request error posting event to %s: %s", url, exc)
            self._breakers[base_url].record_failure()
            return ("transient", None)

        code = response.status_code
        if code == 200:
            self._spool.ack_batch([row_id])
            self._breakers[base_url].record_success()
            self._attempt = 0
            self._log_delivered_single(payload)
            return ("ok", None)

        if code in DROP_CLIENT_ERROR_STATUS_CODES:
            logger.warning(
                "Permanent client error (%s) from %s; dropping malformed event id=%s: %s",
                code,
                url,
                row_id,
                getattr(response, "text", ""),
            )
            self._spool.ack_batch([row_id])
            self._breakers[base_url].record_success()
            self._attempt = 0
            return ("dropped", None)

        if code in AUTH_ERROR_STATUS_CODES:
            logger.error(
                "Authentication error (%s) from %s; preserving queued events and backing off %ss",
                code,
                url,
                self._auth_backoff,
            )
            return ("auth_error", None)

        if code in TRANSIENT_HTTP_STATUS_CODES:
            retry_after = _parse_retry_after(response.headers.get("Retry-After") if response.headers else None)
            logger.warning("Transient status %s from %s: %s", code, url, getattr(response, "text", ""))
            self._breakers[base_url].record_failure()
            return ("transient", retry_after)

        logger.warning("Unexpected status %s from %s; treating as transient", code, url)
        self._breakers[base_url].record_failure()
        return ("transient", None)

    def process_once(self) -> bool:
        """Process one batch or single event from the spool. Returns True if progress was made."""
        self.last_heartbeat = time.monotonic()
        batch = self._spool.peek_batch(limit=self._batch_size)
        if not batch:
            return False

        if not self._fill_missing_destination(batch):
            logger.debug("Waiting for public IP resolution before forwarding %d queued event(s)", len(batch))
            self._wait(1.0)
            return False

        endpoints = self._select_endpoints()
        retry_after_hint: float | None = None

        for base_url in endpoints:
            if self._is_stopped():
                return False

            if len(batch) > 1 and self._batch_supported.get(base_url, True):
                status, retry_after = self._try_send_batch(base_url, batch)
                if status == "ok":
                    return True
                if status == "auth_error":
                    self._wait(self._auth_backoff)
                    return False
                if status == "transient":
                    if retry_after is not None:
                        retry_after_hint = retry_after
                    continue
                # status == 'fallback_single' -> fall through to single-event delivery on same endpoint

            # Single-event delivery for first item in batch
            row_id, payload = batch[0]
            status, retry_after = self._try_send_single(base_url, row_id, payload)
            if status in ("ok", "dropped"):
                return True
            if status == "auth_error":
                self._wait(self._auth_backoff)
                return False
            if retry_after is not None:
                retry_after_hint = retry_after

        # All endpoints failed transiently -> backoff with full jitter or Retry-After
        if retry_after_hint is not None:
            delay = retry_after_hint
        else:
            cap = min(self._max_backoff, self._initial_backoff * (2**self._attempt))
            delay = random.uniform(0.0, cap)
            self._attempt += 1
        self._wait(delay)
        return False

    def run_forever(self) -> None:
        """Continuously drain the spool until stopped."""
        while not self._is_stopped():
            self.last_heartbeat = time.monotonic()
            progressed = self.process_once()
            if not progressed and not self._is_stopped():
                self._wait(0.25)

    def flush(self, timeout: float = 5.0) -> int:
        """Attempt to flush pending events within `timeout` seconds on shutdown."""
        deadline = time.monotonic() + max(0.0, timeout)
        saved_stop = self._stop_event.is_set()
        saved_shutdown = self._shutdown_event.is_set()
        # Temporarily allow process_once to run during graceful shutdown drain
        self._stop_event = threading.Event()
        self._shutdown_event = threading.Event()
        try:
            while time.monotonic() < deadline and self._spool.depth() > 0:
                if not self.process_once():
                    break
        finally:
            if saved_stop:
                self._stop_event.set()
            if saved_shutdown:
                self._shutdown_event.set()
        return self._spool.depth()

    def stop(self) -> None:
        """Signal the forwarder loop to stop."""
        self._stop_event.set()


class SensorWatchdog:
    """Internal watchdog supervising loopback TCP ports and worker threads."""

    def __init__(
        self,
        interval: float | None = None,
        max_restarts_per_hour: int = 5,
        max_port_failures: int = 3,
        heartbeat_timeout: float = 120.0,
        on_unrecoverable: Callable[[str], None] | None = None,
        shutdown_event: threading.Event | None = None,
    ) -> None:
        self._interval = interval if interval is not None else float(os.getenv("NETWATCH_WATCHDOG_INTERVAL", "15"))
        self._max_restarts_per_hour = max(1, max_restarts_per_hour)
        self._max_port_failures = max(1, max_port_failures)
        self._default_heartbeat_timeout = heartbeat_timeout
        self._on_unrecoverable = on_unrecoverable or self._default_unrecoverable
        self._shutdown_event = shutdown_event or threading.Event()
        self._stop_event = threading.Event()

        self._lock = threading.Lock()
        self._ports: list[dict[str, Any]] = []
        self._workers: list[dict[str, Any]] = []
        self._thread: threading.Thread | None = None

    @staticmethod
    def _default_unrecoverable(reason: str) -> None:
        logger.critical("Watchdog detected unrecoverable state: %s — exiting for container restart", reason)
        os._exit(1)

    def register_port(self, port: int, host: str = "127.0.0.1", name: str = "listener") -> None:
        """Register a local TCP port to probe periodically."""
        with self._lock:
            self._ports.append({"host": host, "port": port, "name": name, "failures": 0})

    def register_worker(
        self,
        name: str,
        get_thread: Callable[[], threading.Thread | None],
        restart: Callable[[], threading.Thread],
        get_heartbeat: Callable[[], float] | None = None,
        heartbeat_timeout: float | None = None,
    ) -> None:
        """Register a worker thread and optional monotonic heartbeat callback."""
        with self._lock:
            self._workers.append(
                {
                    "name": name,
                    "get_thread": get_thread,
                    "restart": restart,
                    "get_heartbeat": get_heartbeat,
                    "heartbeat_timeout": heartbeat_timeout or self._default_heartbeat_timeout,
                    "restarts": [],
                }
            )

    def _probe_port(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=2.0):
                return True
        except OSError:
            return False

    def check_once(self) -> bool:
        """Run one full health check across all registered ports and workers."""
        now = time.monotonic()
        with self._lock:
            ports = list(self._ports)
            workers = list(self._workers)

        for entry in ports:
            if self._probe_port(entry["host"], entry["port"]):
                entry["failures"] = 0
            else:
                entry["failures"] += 1
                logger.warning(
                    "Watchdog port check failed for %s (%s:%s) [%d/%d]",
                    entry["name"],
                    entry["host"],
                    entry["port"],
                    entry["failures"],
                    self._max_port_failures,
                )
                if entry["failures"] >= self._max_port_failures:
                    self._on_unrecoverable(
                        f"Port {entry['name']} ({entry['host']}:{entry['port']}) unreachable "
                        f"for {entry['failures']} consecutive checks"
                    )
                    return False

        for worker in workers:
            thread = worker["get_thread"]()
            unhealthy_reason: str | None = None
            if thread is None or not thread.is_alive():
                unhealthy_reason = f"worker '{worker['name']}' is not alive"
            elif worker["get_heartbeat"] is not None:
                age = now - float(worker["get_heartbeat"]())
                if age > worker["heartbeat_timeout"]:
                    unhealthy_reason = (
                        f"worker '{worker['name']}' heartbeat stale ({age:.1f}s > {worker['heartbeat_timeout']}s)"
                    )

            if unhealthy_reason is not None:
                cutoff = now - 3600.0
                worker["restarts"] = [ts for ts in worker["restarts"] if ts >= cutoff]
                if len(worker["restarts"]) >= self._max_restarts_per_hour:
                    self._on_unrecoverable(
                        f"{unhealthy_reason}; restart budget exhausted ({self._max_restarts_per_hour}/hr)"
                    )
                    return False
                logger.warning("Watchdog restarting worker: %s", unhealthy_reason)
                worker["restarts"].append(now)
                worker["restart"]()

        return True

    def _is_stopped(self) -> bool:
        return self._stop_event.is_set() or self._shutdown_event.is_set()

    def _run_loop(self) -> None:
        while not self._is_stopped():
            deadline = time.monotonic() + max(0.1, self._interval)
            while not self._is_stopped() and time.monotonic() < deadline:
                self._stop_event.wait(min(0.5, max(0.0, deadline - time.monotonic())))
            if self._is_stopped():
                break
            self.check_once()

    def start(self) -> threading.Thread:
        """Start background watchdog daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="sensor-watchdog", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        """Stop the watchdog thread."""
        self._stop_event.set()


class SensorHeartbeatWorker:
    """Periodic telemetry reporter posting to /v2/sensors/heartbeat."""

    def __init__(
        self,
        sensor_type: str,
        spool: AttackSpool,
        collector_urls: list[str] | None = None,
        authorization: str | None = None,
        sensor_version: str | None = None,
        sensor_variant: str | None = None,
        base_image_version: str | None = None,
        interval: float | None = None,
        update_state_path: str | None = None,
        session: requests.Session | None = None,
        shutdown_event: threading.Event | None = None,
    ) -> None:
        self._sensor_type = sensor_type.lower()
        self._spool = spool
        self._collector_urls = collector_urls if collector_urls is not None else resolve_collector_urls()
        self._authorization = (
            authorization if authorization is not None else os.getenv("NETWATCH_COLLECTOR_AUTHORIZATION", "")
        )
        self._sensor_version = (
            sensor_version if sensor_version is not None else os.getenv("NETWATCH_SENSOR_VERSION", "2.0.0")
        )
        self._sensor_variant = (
            sensor_variant if sensor_variant is not None else os.getenv("NETWATCH_SENSOR_VARIANT", "standard")
        )
        self._base_image_version = (
            base_image_version
            if base_image_version is not None
            else os.getenv("NETWATCH_BASE_IMAGE_VERSION", self._sensor_version)
        )
        self._interval = interval if interval is not None else float(os.getenv("NETWATCH_HEARTBEAT_INTERVAL", "900"))
        self._update_state_path = (
            update_state_path
            if update_state_path is not None
            else os.getenv("NETWATCH_UPDATE_STATE_PATH", DEFAULT_UPDATE_STATE_PATH)
        )
        self._session = session or requests.Session()
        self._shutdown_event = shutdown_event or threading.Event()
        self._stop_event = threading.Event()
        self._started_at = time.monotonic()
        self._thread: threading.Thread | None = None

    def _read_update_state(self) -> dict[str, Any]:
        try:
            with open(self._update_state_path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
        return {}

    def build_payload(self) -> dict[str, Any]:
        """Build telemetry payload for POST /v2/sensors/heartbeat."""
        update_state = self._read_update_state()
        payload: dict[str, Any] = {
            "sensor_type": self._sensor_type,
            "variant": self._sensor_variant,
            "current_version": self._sensor_version,
            "base_image_version": self._base_image_version,
            "arch": detect_arch(),
            "abi": detect_abi(),
            "queue_depth": self._spool.depth(),
            "uptime_seconds": int(max(0.0, time.monotonic() - self._started_at)),
            "last_update_status": str(update_state.get("last_update_status", "idle")),
        }
        if update_state.get("last_update_version"):
            payload["last_update_version"] = str(update_state["last_update_version"])
        if update_state.get("last_update_error"):
            payload["last_update_error"] = str(update_state["last_update_error"])
        return payload

    def send_heartbeat(self) -> bool:
        """Send one heartbeat across configured endpoints, failing silently on error."""
        payload = self.build_payload()
        headers = {
            "Authorization": self._authorization,
            "User-Agent": f"NetWatch-{self._sensor_type.upper()}-AttackPod/{self._sensor_version}",
            "X-Sensor-Version": self._sensor_version,
            "X-Sensor-Variant": self._sensor_variant,
        }
        for base_url in self._collector_urls:
            url = f"{base_url}/v2/sensors/heartbeat"
            try:
                response = self._session.post(
                    url,
                    json=payload,
                    headers=headers,
                    timeout=DEFAULT_HTTP_TIMEOUT,
                )
                if response.status_code == 200:
                    logger.debug("Sensor heartbeat acknowledged by %s", base_url)
                    return True
                logger.debug("Sensor heartbeat returned %s from %s", response.status_code, url)
            except requests.RequestException as exc:
                logger.debug("Sensor heartbeat failed for %s: %s", url, exc)
        return False

    def _is_stopped(self) -> bool:
        return self._stop_event.is_set() or self._shutdown_event.is_set()

    def _run_loop(self) -> None:
        while not self._is_stopped():
            self.send_heartbeat()
            jittered = max(1.0, self._interval * random.uniform(0.9, 1.1))
            deadline = time.monotonic() + jittered
            while not self._is_stopped() and time.monotonic() < deadline:
                self._stop_event.wait(min(0.5, max(0.0, deadline - time.monotonic())))

    def start(self) -> threading.Thread:
        """Start background heartbeat daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="sensor-heartbeat", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        """Stop background heartbeat thread."""
        self._stop_event.set()
