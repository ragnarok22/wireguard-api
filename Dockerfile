# syntax=docker/dockerfile:1

FROM ghcr.io/astral-sh/uv:0.13.16@sha256:492bbd8e3e2c99944a4c1d7b27710e89394d969552b744997797029223094c09 AS uv

FROM lscr.io/linuxserver/wireguard:1.0.20260223-r0-ls133@sha256:cec2e8d6ea0502079f8f175e5bfe07f4d89511cd036a3536fe2a5e3d117df4cb

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    VIRTUAL_ENV=/app/.venv \
    PATH="/app/.venv/bin:$PATH"

# Use Alpine's interpreter and wheels; no cross-distribution venv copying.
RUN apk add --no-cache python3 curl ca-certificates \
    && python3 -c 'import sys; assert sys.version_info >= (3, 14), sys.version'

# The pinned base's init-wireguard-confs generates/migrates wg-quick configs;
# svc-wireguard activates them and deletes the default route when none exist.
# Remove these owners and CoreDNS/module-loading from the s6-rc graph, including
# init-config-end's dependency. API bootstrap is the sole interface owner.
# Kernel WireGuard support is supplied by the host; /init and legacy services stay.
RUN rm -rf /etc/s6-overlay/s6-rc.d/init-wireguard-confs \
        /etc/s6-overlay/s6-rc.d/init-wireguard-module \
        /etc/s6-overlay/s6-rc.d/svc-wireguard \
        /etc/s6-overlay/s6-rc.d/svc-coredns \
    && rm /etc/s6-overlay/s6-rc.d/user/contents.d/init-wireguard-confs \
        /etc/s6-overlay/s6-rc.d/user/contents.d/init-wireguard-module \
        /etc/s6-overlay/s6-rc.d/user/contents.d/svc-wireguard \
        /etc/s6-overlay/s6-rc.d/user/contents.d/svc-coredns \
        /etc/s6-overlay/s6-rc.d/init-config-end/dependencies.d/init-wireguard-confs

WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
    --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project --python=/usr/bin/python3

COPY api.py routes.py health.py metrics.py wireguard.py storage.py settings.py \
    models.py service.py errors.py keys.py configuration.py version.py bootstrap.py \
    storage_lock.py storage_schema.py storage_usage.py storage_psk.py legacy.py \
    stats.py cgroups.py system_info.py \
    telemetry.py psk.py counters.py peer_metadata.py \
    network_metrics.py networking.py commands.py admin.py backup.py backup_crypto.py \
    doctor.py ./
COPY --chmod=755 service_run /etc/services.d/api/run

EXPOSE 51820/udp 8008/tcp

# S6 and the /init entrypoint are inherited from the WireGuard base image.
