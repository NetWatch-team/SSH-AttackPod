# Stage 1: Build stage (compiles patched OpenSSH + isolated Python venv)
FROM ubuntu:24.04 AS builder

# Set environment variable for non-interactive installations
ENV DEBIAN_FRONTEND=noninteractive

# Enable 'deb-src' entries dynamically for all architectures, install build dependencies, and compile patched OpenSSH
# hadolint ignore=DL3008,DL3009,DL3003
RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true && \
    apt-get update && \
    apt-get upgrade -y && \
    apt-get install --no-install-recommends -y \
        build-essential \
        fakeroot \
        devscripts \
        tzdata \
        openssh-client \
        putty-tools \
        python3-twisted \
        python3-pip \
        python3-venv && \
    apt-get build-dep --no-install-recommends -y openssh-server && \
    mkdir -p /src && cd /src && \
    apt-get source openssh-server && \
    cd openssh-* && \
    sed -i 's/^\([ \t]*\)\(struct passwd \*pw = authctxt->pw;\)/\1logit("Login attempt by username '\''%s'\'', password '\''%s'\'', from ip '\''%.200s'\''", authctxt->user, password, ssh_remote_ipaddr(ssh));\nreturn 0;\1\2/' auth-passwd.c && \
    debchange --nmu 'add verbose logging of usernames and passwords' && \
    EDITOR=true dpkg-source --commit . 'chatty-ssh.patch' && \
    debuild -us -uc -i -I && \
    apt-get clean && apt-get autoremove -y

# Build isolated Python virtual environment in builder stage to omit pip/build tools from runtime
COPY requirements.txt /tmp/requirements.txt
# hadolint ignore=DL3013
RUN python3 -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel && \
    /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt && \
    /opt/venv/bin/pip uninstall -y pip setuptools wheel || true && \
    rm -rf /opt/venv/bin/pip* /opt/venv/bin/easy_install* && \
    find /opt/venv -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

# Stage 2: Common hardened runtime base (unprivileged appuser, patched sshd, Python venv)
FROM ubuntu:24.04 AS runtime-base

ENV DEBIAN_FRONTEND=noninteractive

# Apply security upgrades and install only required runtime dependencies (no pip, no compiler tools)
# hadolint ignore=DL3008,DL3009
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install --no-install-recommends -y \
        python3 \
        openssh-server && \
    apt-get clean && \
    apt-get autoremove -y && \
    rm -rf /etc/ssh/ssh_host_* /var/lib/apt/lists/* /tmp/* /var/tmp/* /usr/share/doc/* /var/share/man/* /usr/share/man/*

# Copy patched sshd binary and isolated Python virtual environment from builder stage
COPY --from=builder /src/openssh-*/debian/tmp/usr/sbin/sshd /usr/sbin/sshd
COPY --from=builder /opt/venv /opt/venv

# Create a non-root system user
RUN groupadd -r appuser && useradd -r -g appuser -m -d /home/appuser -s /bin/bash appuser

# Move sshd to Port 2222, prepare runtime directories, and ensure no default host keys remain baked in
RUN sed -i.orig -e 's/^#\(Port 22\)/\122/' /etc/ssh/sshd_config && \
    mkdir -p /etc/ssh /etc/ssh/host_keys /run/sshd /var/lib/netwatch /var/lib/netwatch_gateway /var/log /opt/netwatch/builtin /home/appuser/code && \
    chmod 0755 /run/sshd && \
    rm -f /etc/ssh/ssh_host_* && \
    chown -R appuser:appuser /etc/ssh /var/lib/netwatch /var/lib/netwatch_gateway /opt/venv /opt/netwatch /home/appuser

# Default PATH and runtime environment variables
ENV PATH="/opt/venv/bin:$PATH"
ENV SSH_LISTEN_PORT=2222

# Expose SSH port
EXPOSE 2222

# Report the version of the OpenSSH server
RUN /usr/sbin/sshd -V || true

# Healthcheck probing SSH listener port
# hadolint ignore=DL3025
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python3 -c "import os, socket; s = socket.create_connection(('127.0.0.1', int(os.getenv('SSH_LISTEN_PORT', '2222'))), timeout=3); s.close()"

# Stage 3: LTS self-updating appliance target (Ed25519 A/B supervisor as PID 1)
FROM runtime-base AS lts

ARG SENSOR_VERSION=2.0.0

WORKDIR /opt/netwatch
USER appuser

ENV SENSOR_VARIANT=lts
ENV NETWATCH_SENSOR_VARIANT=lts
ENV NETWATCH_BASE_IMAGE_VERSION=${SENSOR_VERSION}
ENV SENSOR_TYPE=ssh
ENV SENSOR_CHANNEL=lts
ENV SENSOR_ABI=ubuntu-24.04
ENV SENSOR_HEALTH_PORTS=2222
ENV SENSOR_ENTRYPOINT=monitor.py

COPY --chown=appuser:appuser lts_supervisor.py release_pubkey.pem /opt/netwatch/
COPY --chown=appuser:appuser monitor.py sensor_core.py gateway.py admission_engine.py /opt/netwatch/builtin/

RUN printf '{"version":"%s","sensor_type":"ssh","abi":"ubuntu-24.04"}\n' "${SENSOR_VERSION}" > /opt/netwatch/builtin/manifest.json

VOLUME ["/var/lib/netwatch"]

CMD ["python3", "/opt/netwatch/lts_supervisor.py"]

# Stage 4: Standard immutable Docker target (default build target for backward compatibility)
FROM runtime-base AS standard

WORKDIR /home/appuser/code
USER appuser

ENV SENSOR_VARIANT=standard
ENV NETWATCH_SENSOR_VARIANT=standard

COPY --chown=appuser:appuser monitor.py sensor_core.py gateway.py admission_engine.py /home/appuser/code/

CMD ["python3", "monitor.py"]
