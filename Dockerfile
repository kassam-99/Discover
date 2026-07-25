# Discover — interactive network discovery CLI (scapy-based)
#
# Docker here provides reproducible dependencies, NOT isolation: the tool needs
# host network visibility and raw-socket capabilities to function. Run with:
#   docker run --rm -it --net=host \
#     --cap-add=NET_RAW --cap-add=NET_ADMIN discover
#
# Multi-stage build: netifaces has no prebuilt wheel for many Python versions
# and must be compiled, so build tools live only in the builder stage.

# ---------- builder ----------
FROM python:3.12-slim AS builder

# Build toolchain for compiling C extensions (netifaces, and any sdist-only dep).
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        python3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /wheels
COPY requirements.txt .
RUN pip wheel --wheel-dir=/wheels -r requirements.txt

# ---------- runtime ----------
FROM python:3.12-slim

# Runtime system dependencies:
#   libpcap0.8    - packet capture library used by scapy
#   iproute2      - ip(8) utilities
#   iputils-ping  - ping(8), used by the ICMP discovery paths
#   net-tools     - ifconfig(8), used by MAC-change operations
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        iproute2 \
        iputils-ping \
        net-tools \
    && rm -rf /var/lib/apt/lists/*

# Install Python deps from the prebuilt wheels (no compiler in this stage).
COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt \
    && rm -rf /wheels requirements.txt

# Application code lives in /app; bundled data files (MAC.CSV, Discover.txt)
# are resolved relative to the script, so the working directory is free to be a
# writable reports location.
WORKDIR /app
COPY . /app

# Non-root user. Raw-socket operations still work when the container is granted
# NET_RAW/NET_ADMIN capabilities at run time.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /data /app
USER appuser

# Reports are written to the current working directory; point it at /data so
# output can be bind- or volume-mounted out of the container.
WORKDIR /data

# Unbuffered output so the interactive menu renders promptly.
ENV PYTHONUNBUFFERED=1 \
    MPLBACKEND=Agg

ENTRYPOINT ["python3", "/app/Discover.py"]
