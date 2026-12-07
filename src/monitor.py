import ipaddress
import json
import logging
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any

import requests

from sensor_core import (
    AttackSpool,
    ConfigurationError,
    PublicIPResolver,
    ResilientForwarder,
    SensorHeartbeatWorker,
    SensorWatchdog,
    mask_payload_for_log,
    validate_configuration,
)

MAX_QUEUE_SIZE = int(os.getenv("NETWATCH_MAX_QUEUE_SIZE", "50000"))
TRANSIENT_HTTP_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
INITIAL_BACKOFF_SECONDS = 5
MAX_BACKOFF_SECONDS = 60
attack_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=MAX_QUEUE_SIZE)
shutdown_event = threading.Event()
_child_reap_requested = False
_sshd_proc_lock = threading.Lock()
_active_sshd_process: subprocess.Popen[str] | None = None

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")


def get_env(key: str, fallback: str) -> str:
    env = os.getenv(key, default=fallback)
    return env


def _check_if_in_test_mode() -> bool:
    test = get_env("NETWATCH_TEST_MODE", "false")
    logging.info("Test:" + test)
    if get_env("NETWATCH_TEST_MODE", "false") != "false":
        return True

    return False


_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def is_private_ip(ip: str) -> bool:
    """
    Check if an IP address is private/non-routable per RFC 1918 and related standards.

    This includes:
    - RFC 1918 private addresses (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
    - Loopback addresses (127.0.0.0/8)
    - Link-local addresses (169.254.0.0/16)

    Args:
        ip: IP address string to check

    Returns:
        True if IP is private/non-routable, False otherwise
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_loopback or ip_obj.is_link_local or any(ip_obj in net for net in _RFC1918_NETWORKS)
    except ValueError:
        logging.warning(f"Invalid IP address format: {ip}")
        return False


def redact_sshd_line(line: str) -> str:
    """Redacts cleartext passwords from patched sshd debug lines before logging."""
    return re.sub(r"(password ')[^']*(')", r"\1***\2", line)


def enqueue_attack(payload: dict[str, Any], target_queue: queue.Queue[dict[str, Any]] | None = None) -> None:
    """Enqueues an attack payload with drop-oldest eviction when the bounded queue is full."""
    q = target_queue if target_queue is not None else attack_queue
    try:
        q.put_nowait(payload)
    except queue.Full:
        try:
            q.get_nowait()
        except queue.Empty:
            pass
        try:
            q.put_nowait(payload)
        except queue.Full:
            pass


def get_local_ip() -> str | None:
    """Resolve local public IP via PublicIPResolver without exiting on transient failure."""
    resolver = PublicIPResolver(shutdown_event=shutdown_event)
    ip = resolver.refresh_once()
    if ip:
        logging.info(f"Got the following local IP: {ip}")
        return ip
    logging.warning("[!] Unable to resolve local IP immediately; will continue retrying in background")
    return resolver.get_ip()


def submit_attack(
    ip: str,
    user: str,
    password: str,
    evidence: str,
    ATTACKPOD_LOCAL_IP: str | None,
    source_port: int | None = None,
    ssh_client_version: str | None = None,
    auth_method: str = "password",
    pubkey_fingerprint: str | None = None,
    pubkey_algorithm: str | None = None,
    target_spool: AttackSpool | None = None,
) -> None:
    # Check if source or destination is a private/local IP (RFC 1918 filtering)
    allow_private = _check_if_in_test_mode() or get_env("NETWATCH_ALLOW_PRIVATE_IPS", "false").lower() == "true"
    dest_ip = ATTACKPOD_LOCAL_IP or ""
    if not allow_private and (is_private_ip(ip) or (dest_ip and is_private_ip(dest_ip))):
        logging.info(f"Skipping attack from/to private IP - Source: {ip}, Destination: {dest_ip}, User: {user}")
        return

    metadata: dict[str, Any] = {
        "username": user,
        "password": password,
        "auth_method": auth_method,
    }
    if source_port is not None and source_port > 0:
        metadata["source_port"] = source_port
    if ssh_client_version:
        metadata["ssh_client_version"] = ssh_client_version
    if pubkey_fingerprint:
        metadata["pubkey_fingerprint"] = pubkey_fingerprint
    if pubkey_algorithm:
        metadata["pubkey_algorithm"] = pubkey_algorithm

    json_dict = {
        "timestamp": datetime.now().isoformat(),
        "uuid": get_env("SENSOR_UUID", ""),
        "tlp": get_env("SENSOR_TLP", "CLEAR"),
        "source": ip,
        "destination": dest_ip,
        "attack_type": "SSH_BRUTE_FORCE",
        "source_type": "IP",
        "test_mode": _check_if_in_test_mode(),
        "evidence": evidence,
        "metadata": metadata,
    }

    if target_spool is not None:
        target_spool.enqueue(json_dict)
    else:
        enqueue_attack(json_dict)


class SshdLogParser:
    """Stateful parser tracking connection context across OpenSSH sshd[PID] sessions."""

    def __init__(self, max_sessions: int = 2000, session_ttl: float = 300.0):
        self.sessions: dict[str, dict[str, Any]] = {}
        self.max_sessions = max_sessions
        self.session_ttl = session_ttl

    def _prune_stale(self, now: float) -> None:
        if len(self.sessions) > self.max_sessions:
            stale_pids = [pid for pid, s in self.sessions.items() if (now - s.get("last_seen", 0.0)) > self.session_ttl]
            for pid in stale_pids:
                self.sessions.pop(pid, None)
            if len(self.sessions) > self.max_sessions:
                sorted_pids = sorted(self.sessions.keys(), key=lambda p: self.sessions[p].get("last_seen", 0.0))
                for pid in sorted_pids[: max(1, len(sorted_pids) // 5)]:
                    self.sessions.pop(pid, None)

    def parse_line(self, line: str) -> list[dict[str, Any]]:
        now = time.time()
        self._prune_stale(now)
        attacks_to_submit: list[dict[str, Any]] = []

        pid_match = re.search(r"sshd\[(\d+)\]:", line)
        pid = pid_match.group(1) if pid_match else "default"

        if pid not in self.sessions:
            self.sessions[pid] = {"last_seen": now}
        session = self.sessions[pid]
        session["last_seen"] = now

        # Software version banner
        version_match = re.search(r"client software version (.*)", line)
        if version_match:
            session["ssh_client_version"] = version_match.group(1).strip()

        # Source port / IP
        port_match = re.search(r"from (?:\[?([0-9a-fA-F:.]+)\]? )?port (\d+)", line)
        if port_match:
            if port_match.group(1):
                session["ip"] = port_match.group(1)
            try:
                session["source_port"] = int(port_match.group(2))
            except ValueError:
                pass

        # Patched debug line: Login attempt by username '...', password '...', from ip '...'
        login_match = re.findall(r"Login attempt by username '(.*)', password '(.*)', from ip '(\S+)'", line)
        if login_match:
            if session.get("pending_attempt"):
                prev = session["pending_attempt"]
                attacks_to_submit.append(
                    {
                        "ip": prev["ip"],
                        "user": prev["user"],
                        "password": prev["password"],
                        "evidence": prev.get(
                            "evidence", f"Failed password attempt for {prev['user']} from {prev['ip']}"
                        ),
                        "source_port": session.get("source_port"),
                        "ssh_client_version": session.get("ssh_client_version"),
                        "auth_method": "password",
                    }
                )
            user, password, ip = login_match[0]
            session["ip"] = ip
            session["pending_attempt"] = {"user": user, "password": password, "ip": ip}
            return attacks_to_submit

        # Official Failed line
        if "Failed" in line and "publickey" not in line:
            pending = session.get("pending_attempt")
            if pending:
                attacks_to_submit.append(
                    {
                        "ip": pending["ip"],
                        "user": pending["user"],
                        "password": pending["password"],
                        "evidence": line.rstrip("\r\n"),
                        "source_port": session.get("source_port"),
                        "ssh_client_version": session.get("ssh_client_version"),
                        "auth_method": "password",
                    }
                )
                session.pop("pending_attempt", None)
            return attacks_to_submit

        # Failed publickey attempt
        pk_match = re.search(
            r"Failed publickey for (?:invalid user )?(\S+) from (\S+) port (\d+) ssh2: (\S+) (SHA256:\S+)",
            line,
        )
        if pk_match:
            user = pk_match.group(1)
            ip = pk_match.group(2)
            port: int | None = None
            try:
                port = int(pk_match.group(3))
            except (ValueError, TypeError):
                port = session.get("source_port")
            algo = pk_match.group(4)
            fp = pk_match.group(5)
            attacks_to_submit.append(
                {
                    "ip": ip,
                    "user": user,
                    "password": "",
                    "evidence": line.rstrip("\r\n"),
                    "source_port": port,
                    "ssh_client_version": session.get("ssh_client_version"),
                    "auth_method": "publickey",
                    "pubkey_algorithm": algo,
                    "pubkey_fingerprint": fp,
                }
            )
            return attacks_to_submit

        # Connection teardown
        if "Connection closed" in line or "Disconnected from" in line or "session closed" in line:
            if session.get("pending_attempt"):
                prev = session["pending_attempt"]
                attacks_to_submit.append(
                    {
                        "ip": prev["ip"],
                        "user": prev["user"],
                        "password": prev["password"],
                        "evidence": f"Failed password attempt for {prev['user']} from {prev['ip']}",
                        "source_port": session.get("source_port"),
                        "ssh_client_version": session.get("ssh_client_version"),
                        "auth_method": "password",
                    }
                )
            self.sessions.pop(pid, None)

        return attacks_to_submit


def attack_forward_worker(attack_queue: queue.Queue[dict[str, Any]]) -> None:
    """Legacy queue-based attack forward worker preserved for backward compatibility."""
    session = requests.Session()
    backoff = INITIAL_BACKOFF_SECONDS
    while not shutdown_event.is_set():
        try:
            json_dict = attack_queue.get(timeout=1.0)
        except queue.Empty:
            continue

        url = f"{get_env('NETWATCH_COLLECTOR_URL', '')}/v2/add_attack/ssh_bruteforce"
        headers = {"Authorization": get_env("NETWATCH_COLLECTOR_AUTHORIZATION", "")}

        try:
            response = session.post(url, json=json_dict, headers=headers, timeout=5)
            if response.status_code == 200:
                backoff = INITIAL_BACKOFF_SECONDS
                safe_log_json = json.dumps(mask_payload_for_log(json_dict))
                if _check_if_in_test_mode():
                    logging.info(
                        f"Reported the following JSON to the NetWatch collector IN TEST MODE ATTACK WILL NOT BE SAVED: {safe_log_json}"
                    )
                else:
                    logging.info(f"Reported the following JSON to the NetWatch collector: {safe_log_json}")
            elif response.status_code in TRANSIENT_HTTP_STATUS_CODES:
                logging.error(
                    f"[!] Got transient status code {response.status_code} from the collector "
                    f"(re-queueing with {backoff}s backoff): {response.text}"
                )
                enqueue_attack(json_dict, attack_queue)
                shutdown_event.wait(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)
            else:
                logging.error(
                    f"[!] Got a non 200 status code from the collector: {response.status_code} with message: {response.text}"
                )

        except requests.RequestException as e:
            logging.error(f"[!] Got a request exception while submitting the attack: {e}")
            enqueue_attack(json_dict, attack_queue)
            shutdown_event.wait(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)

        except Exception as e:
            logging.error(f"[!] Got an exception while submitting the attack: {e}")
            enqueue_attack(json_dict, attack_queue)
            shutdown_event.wait(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)


def reap_children(_signum: int, _frame: Any) -> None:
    """Async-signal-safe flag setter; actual child reaping is performed outside the signal frame or via Popen.wait."""
    global _child_reap_requested
    _child_reap_requested = True


def reap_zombie_processes() -> None:
    """Safely reaps any orphaned child processes outside the signal handler context."""
    global _child_reap_requested
    if not _child_reap_requested:
        return
    _child_reap_requested = False
    try:
        while True:
            pid, _ = os.waitpid(-1, os.WNOHANG)
            if pid == 0:
                break
    except (ChildProcessError, OSError):
        pass


def handle_shutdown_signal(_signum: int, _frame: Any) -> None:
    """Re-entrant termination handler setting the shutdown event."""
    shutdown_event.set()


def register_signal_handlers() -> None:
    signal.signal(signal.SIGCHLD, reap_children)
    signal.signal(signal.SIGTERM, handle_shutdown_signal)
    signal.signal(signal.SIGINT, handle_shutdown_signal)


def terminate_active_sshd() -> None:
    """Terminate the currently running sshd subprocess if any."""
    with _sshd_proc_lock:
        proc = _active_sshd_process
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        except OSError:
            pass


def run_sshd(
    on_line: Callable[[str], None] | None = None,
    sshd_binary: str | None = None,
    on_heartbeat: Callable[[], None] | None = None,
) -> None:
    """Run sshd in foreground with stderr piped directly into Python (no unbounded log file)."""
    global _active_sshd_process
    binary = sshd_binary or get_env("SSHD_BINARY_PATH", "/usr/sbin/sshd")

    while not shutdown_event.is_set():
        process: subprocess.Popen[str] | None = None
        try:
            process = subprocess.Popen(
                [binary, "-D", "-e"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            with _sshd_proc_lock:
                _active_sshd_process = process

            if process.stderr is not None:
                for line in process.stderr:
                    reap_zombie_processes()
                    if on_heartbeat is not None:
                        on_heartbeat()
                    logging.debug("Captured a new line from sshd: %s", redact_sshd_line(line.rstrip("\r\n")))
                    if on_line is not None:
                        on_line(line)
                    if shutdown_event.is_set():
                        break

            if shutdown_event.is_set() and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
            else:
                rc = process.wait()
                if not shutdown_event.is_set():
                    logging.warning("sshd exited unexpectedly with code %s; restarting", rc)
                    shutdown_event.wait(1)
        except Exception as e:
            logging.error(f"Error while running sshd: {e}")
            shutdown_event.wait(1)
        finally:
            if process is not None and process.stderr is not None:
                try:
                    process.stderr.close()
                except OSError:
                    pass
            with _sshd_proc_lock:
                if _active_sshd_process is process:
                    _active_sshd_process = None


def rotate_sshd_keys() -> None:
    for key_file in (
        "/etc/ssh/ssh_host_rsa_key",
        "/etc/ssh/ssh_host_rsa_key.pub",
        "/etc/ssh/ssh_host_ecdsa_key",
        "/etc/ssh/ssh_host_ecdsa_key.pub",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssh/ssh_host_ed25519_key.pub",
    ):
        try:
            if os.path.exists(key_file):
                os.remove(key_file)
        except OSError:
            pass
    subprocess.run(
        ["ssh-keygen", "-t", "rsa", "-b", "3072", "-f", "/etc/ssh/ssh_host_rsa_key", "-N", ""],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["ssh-keygen", "-t", "ecdsa", "-b", "521", "-f", "/etc/ssh/ssh_host_ecdsa_key", "-N", ""],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _run_low_interaction_mode() -> None:
    register_signal_handlers()
    logging.info("[+] Starting NetWatch Attackpod in LOW-INTERACTION mode")

    test_mode = _check_if_in_test_mode()
    allow_private = get_env("NETWATCH_ALLOW_PRIVATE_IPS", "false").lower() == "true"

    try:
        validate_configuration()
    except ConfigurationError as exc:
        if test_mode or allow_private:
            logging.warning("[!] Configuration validation warning (allowed in test/private mode): %s", exc)
        else:
            logging.critical("[!] Startup aborted due to invalid configuration: %s", exc)
            sys.exit(1)

    if test_mode:
        logging.info("################################")
        logging.info("################################")
        logging.info("###   !Sensor in test mode!   ##")
        logging.info("### Attacks will be submitted ##")
        logging.info("###       but NOT SAVED       ##")
        logging.info("################################")
        logging.info("################################")

    spool = AttackSpool()
    logging.info(
        "[+] Initialized attack spool at %s (in_memory=%s, pending=%d)",
        spool.db_path,
        spool.is_in_memory,
        spool.depth(),
    )

    ip_resolver = PublicIPResolver(shutdown_event=shutdown_event)
    ip_resolver.start()
    initial_ip = ip_resolver.wait_initial(timeout=2.0)
    if initial_ip:
        logging.info("[+] Resolved initial local IP: %s", initial_ip)
    else:
        logging.warning("[!] Local IP not yet resolved; starting sshd non-blocking and retrying in background")

    logging.info("[+] Rotating SSHD Keys")
    rotate_sshd_keys()

    forwarder = ResilientForwarder(
        spool=spool,
        path_fragment="ssh_bruteforce",
        sensor_type="SSH",
        shutdown_event=shutdown_event,
        ip_resolver=ip_resolver,
        test_mode=test_mode,
    )

    log_parser = SshdLogParser()

    def handle_sshd_line(line: str) -> None:
        attacks = log_parser.parse_line(line)
        current_local_ip = ip_resolver.get_ip() or ""
        for att in attacks:
            submit_attack(
                ip=att["ip"],
                user=att["user"],
                password=att["password"],
                evidence=att.get("evidence", ""),
                ATTACKPOD_LOCAL_IP=current_local_ip,
                source_port=att.get("source_port"),
                ssh_client_version=att.get("ssh_client_version"),
                auth_method=att.get("auth_method", "password"),
                pubkey_fingerprint=att.get("pubkey_fingerprint"),
                pubkey_algorithm=att.get("pubkey_algorithm"),
                target_spool=spool,
            )

    def start_forwarder_thread() -> threading.Thread:
        t = threading.Thread(target=forwarder.run_forever, name="attack-forwarder", daemon=True)
        t.start()
        return t

    def start_sshd_thread() -> threading.Thread:
        t = threading.Thread(
            target=run_sshd,
            kwargs={"on_line": handle_sshd_line},
            name="sshd-runner",
            daemon=True,
        )
        t.start()
        return t

    logging.info("[+] Starting resilient attack forwarder")
    forwarder_thread = start_forwarder_thread()

    logging.info("[+] Starting SSHD (pipe-based stderr logging)")
    sshd_thread = start_sshd_thread()

    heartbeat_worker = SensorHeartbeatWorker(
        sensor_type="ssh",
        spool=spool,
        shutdown_event=shutdown_event,
    )
    heartbeat_worker.start()

    ssh_port = int(get_env("SSH_LISTEN_PORT", "2222"))
    watchdog = SensorWatchdog(shutdown_event=shutdown_event)
    watchdog.register_port(ssh_port, host="127.0.0.1", name="sshd")

    def restart_forwarder() -> threading.Thread:
        nonlocal forwarder_thread
        forwarder_thread = start_forwarder_thread()
        return forwarder_thread

    def restart_sshd() -> threading.Thread:
        nonlocal sshd_thread
        sshd_thread = start_sshd_thread()
        return sshd_thread

    watchdog.register_worker(
        name="attack-forwarder",
        get_thread=lambda: forwarder_thread,
        restart=restart_forwarder,
        get_heartbeat=lambda: forwarder.last_heartbeat,
    )
    watchdog.register_worker(
        name="sshd-runner",
        get_thread=lambda: sshd_thread,
        restart=restart_sshd,
    )
    watchdog.start()

    try:
        while not shutdown_event.is_set():
            reap_zombie_processes()
            shutdown_event.wait(0.5)
    finally:
        logging.info("[+] Shutting down NetWatch SSH-AttackPod gracefully")
        watchdog.stop()
        heartbeat_worker.stop()
        ip_resolver.stop()
        forwarder.stop()
        terminate_active_sshd()
        remaining = forwarder.flush(timeout=5.0)
        logging.info("[+] Shutdown flush complete (%d event(s) persisted in spool)", remaining)
        spool.close()


if __name__ == "__main__":
    mode = os.getenv("NETWATCH_MODE", "lowint").lower()
    if mode == "gateway":
        logging.info("[+] Starting NetWatch Attackpod in GATEWAY mode")
        import gateway

        gateway.main()
        sys.exit(0)

    _run_low_interaction_mode()
