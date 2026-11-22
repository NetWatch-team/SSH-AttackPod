import json
import logging
import os
import re
import socket
import time

import docker
import paramiko
import psutil
import pytest
import requests

REPORT_LOG_MESSAGE_PATTERN = r".*Reported .* to the NetWatch collector.*"

DOCKER_IMAGE_FQN = os.getenv("DOCKER_IMAGE_FQN", "netwatch_ssh-attackpod:latest")
logging.basicConfig(level=logging.INFO)

logging.info(msg=f'the value of DOCKER_IMAGE_FQN is "{DOCKER_IMAGE_FQN}"')


def container_port(container, port_name, retries=10, delay=1):
    """Helper function to wait for a specific port to be available in a container."""
    retries_left = retries
    while retries_left > 0:
        container.reload()
        ports = container.attrs.get("NetworkSettings", {}).get("Ports", {})
        if port_name in ports and ports[port_name]:
            return ports[port_name][0]["HostPort"]
        retries_left -= 1
        time.sleep(delay)
    raise Exception(f"Container did not expose port {port_name} within the retry limit.")


def wait_for_log_message(container, message, expected_count=1, retries=10, delay=2):
    """Wait for a specific log message to appear in the container logs a specified number of times."""
    for _ in range(retries):
        logs = container.logs().decode("utf-8")
        match_count = len(re.findall(message, logs))
        if match_count >= expected_count:
            logging.info(f"Found '{message}' {match_count} times.")
            return
        logging.info(f"Current match count: {match_count}. Waiting for more matches...")
        time.sleep(delay)

    logging.error(f"Failed to find '{message}' {expected_count} times after {retries} retries.")
    raise Exception("Timeout reached while waiting for log message matches.")


@pytest.fixture(scope="session")
def mock_server():
    """Start MockServer in Docker on a dynamic port within a netwatch_ssh_attackpod_ci_network and return the base URL."""
    client = docker.from_env()

    # Create a custom network
    custom_network = client.networks.create("netwatch_ssh_attackpod_ci_network", driver="bridge")

    # Start the MockServer container in the netwatch_ssh_attackpod_ci_network
    container = client.containers.run(
        "mockserver/mockserver",
        name="mockserver-pytest",
        detach=True,
        auto_remove=True,
        ports={"1080/tcp": None},
        network="netwatch_ssh_attackpod_ci_network",
    )

    try:
        port = container_port(container, port_name="1080/tcp")
        base_url = f"http://localhost:{port}"

        wait_for_log_message(container, ".*started on port: 1080.*")

        setup_expectations(base_url)

        yield base_url  # Yield the base URL for use in tests

    finally:
        # Cleanup: Stop the container and remove the network after tests
        container.stop()
        custom_network.remove()


def setup_expectations(mock_server):
    """Configure MockServer expectations to handle requests."""
    # Expectation for GET /check_ip
    requests.put(
        f"{mock_server}/mockserver/expectation",
        json={
            "httpRequest": {"method": "GET", "path": "/check_ip"},
            "httpResponse": {
                "statusCode": 200,
                "headers": {"Content-Type": "application/json"},
                "body": '{"ip": "111.222.33.44"}',
            },
        },
    )

    # Expectation for POST /v2/add_attack/ssh_bruteforce
    requests.put(
        f"{mock_server}/mockserver/expectation",
        json={
            "httpRequest": {"method": "POST", "path": "/v2/add_attack/ssh_bruteforce"},
            "httpResponse": {"statusCode": 200, "headers": {"Content-Type": "application/json"}, "body": "{}"},
        },
    )


@pytest.fixture(scope="module")
def docker_container(mock_server):
    client = docker.from_env()

    # Run the container with a dynamically assigned host port for SSH in the netwatch_ssh_attackpod_ci_network
    container = client.containers.run(
        DOCKER_IMAGE_FQN,
        detach=True,
        auto_remove=True,
        ports={"2222/tcp": None},
        environment={"NETWATCH_COLLECTOR_URL": "http://mockserver-pytest:1080", "NETWATCH_ALLOW_PRIVATE_IPS": "true"},
        network="netwatch_ssh_attackpod_ci_network",
    )

    try:
        ssh_host_port = container_port(container, port_name="2222/tcp")
        wait_for_log_message(container, ".*\\[\\+\\] Starting SSHD.*")

        yield container, ssh_host_port
    finally:
        container.stop()
        logging.info(f"Container {container.id} stopped.")


@pytest.fixture(scope="module")
def docker_container_in_test_mode(mock_server):
    client = docker.from_env()

    # Run the container with a dynamically assigned host port for SSH in the netwatch_ssh_attackpod_ci_network
    container = client.containers.run(
        DOCKER_IMAGE_FQN,
        detach=True,
        auto_remove=True,
        ports={"2222/tcp": None},
        environment={"NETWATCH_COLLECTOR_URL": "http://mockserver-pytest:1080", "NETWATCH_TEST_MODE": "true"},
        network="netwatch_ssh_attackpod_ci_network",
    )

    try:
        time.sleep(2)

        container.reload()
        ssh_host_port = container.attrs["NetworkSettings"]["Ports"]["2222/tcp"][0]["HostPort"]

        logging.info(f"Docker container is exposing SSH on port {ssh_host_port} on the host.")

        yield container, ssh_host_port
    finally:
        container.stop()
        logging.info(f"Container {container.id} stopped.")


def get_machine_ip_addresses():
    ip_addresses = []
    for interface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and addr.address != "127.0.0.1":
                ip_addresses.append(addr.address)
    return ip_addresses


def match_value(actual_value, expected_value):
    """Helper function to match actual_value against expected_value (which can be a regex pattern)."""
    # Check if expected_value is a regex pattern (starts with ^, ends with $)
    if isinstance(expected_value, str) and expected_value.startswith("^"):
        return bool(re.match(expected_value, actual_value))
    return actual_value == expected_value  # Direct comparison for other types


def load_container_host_keys(ssh_client, container, hostname, port, retries=10, delay=1):
    """Load the ephemeral container's generated SSH host public keys for strict verification."""
    server_hostkey_name = hostname if int(port) == 22 else f"[{hostname}]:{port}"
    key_paths = (
        "/etc/ssh/ssh_host_rsa_key.pub",
        "/etc/ssh/ssh_host_ecdsa_key.pub",
        "/etc/ssh/ssh_host_ed25519_key.pub",
    )
    for _ in range(retries):
        loaded = 0
        for key_path in key_paths:
            exit_code, output = container.exec_run(["cat", key_path])
            if exit_code != 0:
                continue
            pub_line = output.decode("utf-8").strip()
            if not pub_line:
                continue
            entry = paramiko.hostkeys.HostKeyEntry.from_line(f"{server_hostkey_name} {pub_line}")
            if entry is not None:
                ssh_client.get_host_keys().add(server_hostkey_name, entry.key.get_name(), entry.key)
                loaded += 1
        if loaded > 0:
            return
        time.sleep(delay)
    raise RuntimeError(f"Failed to load SSH host keys from container {container.id}")


def ssh_connect_and_validate(mock_server, docker_container, username, password, expected_payload):
    """Helper function to perform SSH connection and validate MockServer logs."""
    container, ssh_port = docker_container
    container_ip = "localhost"

    logging.info(f"Attempting SSH connection to container at {container_ip}:{ssh_port} with username '{username}'")

    ssh_client = paramiko.SSHClient()
    ssh_client.set_missing_host_key_policy(paramiko.RejectPolicy())
    load_container_host_keys(ssh_client, container, container_ip, ssh_port)

    initial_matches = len(re.findall(REPORT_LOG_MESSAGE_PATTERN, container.logs().decode("utf-8")))
    try:
        ssh_client.connect(container_ip, username=username, password=password, port=int(ssh_port))
    except paramiko.ssh_exception.AuthenticationException:
        logging.info(f"SSH authentication failed as expected for user '{username}'")
    except paramiko.ssh_exception.SSHException as exc:
        if "not found in known_hosts" in str(exc) or isinstance(exc, paramiko.ssh_exception.BadHostKeyException):
            raise
        logging.info(f"SSH connection failed as expected for user '{username}'")
    finally:
        ssh_client.close()

    wait_for_log_message(container, REPORT_LOG_MESSAGE_PATTERN, expected_count=initial_matches + 1)

    # Retrieve logged requests from MockServer
    response = requests.put(f"{mock_server}/mockserver/retrieve", params={"type": "REQUESTS"})
    response.raise_for_status()
    logged_requests = response.json()
    logging.debug(f"Logged requests: {json.dumps(logged_requests, indent=2)}")

    # Filter for POST requests to /v2/add_attack/ssh_bruteforce
    post_requests = [
        req
        for req in logged_requests
        if req.get("method") == "POST" and req.get("path") == "/v2/add_attack/ssh_bruteforce"
    ]

    assert len(post_requests) > 0, "No POST request to /v2/add_attack/ssh_bruteforce was logged."
    last_post_request = post_requests[-1]

    # Check the payload of the first POST request
    request_payload = last_post_request.get("body", {}).get("json", {})
    logging.debug(f"Request payload: {request_payload}")

    for key, expected_value in expected_payload.items():
        actual_value = request_payload.get(key)

        if isinstance(expected_value, dict):
            assert actual_value == expected_value, (
                f"Expected value for '{key}' to be '{expected_value}', but got '{actual_value}'"
            )
        elif isinstance(expected_value, str) and expected_value.startswith("^"):
            if not re.match(expected_value, str(actual_value)):
                pytest.fail(f"Expected value for '{key}' to match '{expected_value}', but got '{actual_value}'")
        else:
            if str(actual_value) != str(expected_value):
                pytest.fail(f"Expected value for '{key}' to be '{expected_value}', but got '{actual_value}'")

    # Validate headers
    request_headers = last_post_request.get("headers", {})
    expected_headers = {"Content-Type": "application/json"}

    for key, value in expected_headers.items():
        header_value = request_headers.get(key, [None])[0]
        assert header_value == value, f"Expected header '{key}: {value}', but got '{header_value}'"


def generate_expected_payload(username, password):
    """Helper function to generate the expected payload with common fields."""
    source_ips = get_machine_ip_addresses()
    ip_pattern = r"|".join([re.escape(ip) for ip in source_ips])

    return {
        "source": rf"^{ip_pattern}$",
        "destination": "111.222.33.44",
        "attack_type": "SSH_BRUTE_FORCE",
        "test_mode": False,
        "metadata": {"username": username, "password": password},
    }


def test_ssh_connect_root(mock_server, docker_container):
    """Test SSH connection attempt with root user."""
    expected_payload = generate_expected_payload(username="root", password="aBruteForcePassword123")
    evidence = rf"^Failed password for root from ({'|'.join(get_machine_ip_addresses())}) port \d+ ssh2$"
    expected_payload["evidence"] = evidence
    ssh_connect_and_validate(
        mock_server,
        docker_container,
        username="root",
        password="aBruteForcePassword123",
        expected_payload=expected_payload,
    )


def test_ssh_connect_non_existent_user(mock_server, docker_container):
    """Test SSH connection attempt with non-existing user."""
    expected_payload = generate_expected_payload(username="nonExistingUser", password="aBruteForcePassword456")
    evidence = rf"^Failed password for invalid user nonExistingUser from ({'|'.join(get_machine_ip_addresses())}) port \d+ ssh2$"
    expected_payload["evidence"] = evidence
    ssh_connect_and_validate(
        mock_server,
        docker_container,
        username="nonExistingUser",
        password="aBruteForcePassword456",
        expected_payload=expected_payload,
    )


def test_ssh_connect_existent_user(mock_server, docker_container):
    """Test SSH connection attempt with non-existing user."""
    expected_payload = generate_expected_payload(username="appuser", password="aBruteForcePassword789")
    evidence = rf"^Failed password for appuser from ({'|'.join(get_machine_ip_addresses())}) port \d+ ssh2$"
    expected_payload["evidence"] = evidence
    ssh_connect_and_validate(
        mock_server,
        docker_container,
        username="appuser",
        password="aBruteForcePassword789",
        expected_payload=expected_payload,
    )


def test_payload_contains_test_mode(mock_server, docker_container_in_test_mode):
    """Test if the POST payload contains test_mode true."""
    expected_payload = {"test_mode": True}
    ssh_connect_and_validate(
        mock_server,
        docker_container_in_test_mode,
        username="anyUser",
        password="anyPassword",
        expected_payload=expected_payload,
    )
