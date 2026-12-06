import queue
from unittest.mock import MagicMock, patch

import pytest
import requests

import monitor


def _sample_payload(source: str = "203.0.113.10") -> dict:
    return {
        "timestamp": "2026-12-06T12:00:00",
        "uuid": "test-sensor-uuid",
        "tlp": "CLEAR",
        "source": source,
        "destination": "198.51.100.5",
        "attack_type": "SSH_BRUTE_FORCE",
        "source_type": "IP",
        "test_mode": True,
        "evidence": "Failed password for root from 203.0.113.10 port 54321 ssh2",
        "metadata": {"username": "root", "password": "secret", "auth_method": "password"},
    }


def _make_response(status_code: int, text: str = "") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    return resp


@pytest.fixture(autouse=True)
def _reset_shutdown_event():
    monitor.shutdown_event.clear()
    yield
    monitor.shutdown_event.clear()


@pytest.mark.parametrize("status_code", [429, 500, 502, 503, 504])
def test_transient_status_requeues_and_backs_off(status_code):
    q: queue.Queue = queue.Queue(maxsize=10)
    payload = _sample_payload()
    q.put(payload)

    wait_calls: list[float] = []

    def fake_wait(timeout=None):
        wait_calls.append(timeout)
        monitor.shutdown_event.set()
        return True

    mock_session = MagicMock()
    mock_session.post.return_value = _make_response(status_code, "Service Unavailable")

    with (
        patch.object(monitor.requests, "Session", return_value=mock_session),
        patch.object(monitor.shutdown_event, "wait", side_effect=fake_wait),
    ):
        monitor.attack_forward_worker(q)

    assert wait_calls == [monitor.INITIAL_BACKOFF_SECONDS]
    assert q.qsize() == 1
    assert q.get_nowait() == payload


@pytest.mark.parametrize("status_code", [400, 401, 403, 422])
def test_permanent_4xx_drops_without_retry_or_backoff(status_code):
    q: queue.Queue = queue.Queue(maxsize=10)
    q.put(_sample_payload())

    def fake_post(*args, **kwargs):
        monitor.shutdown_event.set()
        return _make_response(status_code, "Client Error")

    mock_session = MagicMock()
    mock_session.post.side_effect = fake_post

    with (
        patch.object(monitor.requests, "Session", return_value=mock_session),
        patch.object(monitor.shutdown_event, "wait") as mock_wait,
    ):
        monitor.attack_forward_worker(q)

    assert q.empty()
    mock_wait.assert_not_called()


def test_exponential_backoff_caps_and_resets_after_success():
    q: queue.Queue = queue.Queue(maxsize=10)
    payload1 = _sample_payload("203.0.113.1")
    payload2 = _sample_payload("203.0.113.2")
    q.put(payload1)

    responses = [
        _make_response(503, "NOSRV"),  # wait 5
        _make_response(503, "NOSRV"),  # wait 10
        _make_response(503, "NOSRV"),  # wait 20
        _make_response(503, "NOSRV"),  # wait 40
        _make_response(503, "NOSRV"),  # wait 60
        _make_response(503, "NOSRV"),  # wait 60 (capped)
        _make_response(200, "OK"),  # delivers payload1, resets backoff to 5
        _make_response(502, "Bad Gateway"),  # wait 5 on payload2
    ]
    call_index = 0

    def fake_post(*args, **kwargs):
        nonlocal call_index
        resp = responses[call_index]
        call_index += 1
        if resp.status_code == 200:
            q.put(payload2)
        return resp

    wait_calls: list[float] = []

    def fake_wait(timeout=None):
        wait_calls.append(timeout)
        if call_index >= len(responses):
            monitor.shutdown_event.set()
        return False

    mock_session = MagicMock()
    mock_session.post.side_effect = fake_post

    with (
        patch.object(monitor.requests, "Session", return_value=mock_session),
        patch.object(monitor.shutdown_event, "wait", side_effect=fake_wait),
    ):
        monitor.attack_forward_worker(q)

    assert wait_calls == [5, 10, 20, 40, 60, 60, 5]
    assert q.qsize() == 1
    assert q.get_nowait() == payload2


def test_request_exception_requeues_and_backs_off():
    q: queue.Queue = queue.Queue(maxsize=10)
    payload = _sample_payload()
    q.put(payload)

    wait_calls: list[float] = []

    def fake_wait(timeout=None):
        wait_calls.append(timeout)
        monitor.shutdown_event.set()
        return True

    mock_session = MagicMock()
    mock_session.post.side_effect = requests.ConnectionError("connection refused")

    with (
        patch.object(monitor.requests, "Session", return_value=mock_session),
        patch.object(monitor.shutdown_event, "wait", side_effect=fake_wait),
    ):
        monitor.attack_forward_worker(q)

    assert wait_calls == [monitor.INITIAL_BACKOFF_SECONDS]
    assert q.qsize() == 1
    assert q.get_nowait() == payload
