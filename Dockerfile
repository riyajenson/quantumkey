# syntax=docker/dockerfile:1
# Reproducible Linux environment: optimized (Release) liboqs plus the full test suite.
#
# Behind a TLS-inspecting proxy or antivirus, pass its root certificate as a build secret:
#   docker build --secret id=extra_ca,src=<root-ca.pem> -t quantumkey:dev .
# The certificate is trusted only by the download steps below and is not stored in the image.
# The base image is pinned by digest (python:3.12-slim-bookworm, pulled 2026-12-21).
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS base
ARG LIBOQS_VERSION=0.16.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake ninja-build git ca-certificates libssl-dev \
      libegl1 libgl1 libxkbcommon0 libfontconfig1 libglib2.0-0 libdbus-1-3 \
 && rm -rf /var/lib/apt/lists/*
# Prints the CA bundle for HTTPS downloads: the system bundle, plus the extra_ca secret if given.
RUN printf '%s\n' '#!/bin/sh' \
      'cat /etc/ssl/certs/ca-certificates.crt' \
      '[ -s /run/secrets/extra_ca ] && cat /run/secrets/extra_ca' \
      'exit 0' > /usr/local/bin/qk-ca-bundle \
 && chmod +x /usr/local/bin/qk-ca-bundle
RUN --mount=type=secret,id=extra_ca,required=false \
    qk-ca-bundle > /tmp/ca.pem \
 && GIT_SSL_CAINFO=/tmp/ca.pem git clone --depth 1 --branch ${LIBOQS_VERSION} \
      https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
 && rm /tmp/ca.pem \
 && cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON \
      -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release \
 && cmake --build /tmp/liboqs/build \
 && cmake --install /tmp/liboqs/build \
 && ldconfig \
 && rm -rf /tmp/liboqs
WORKDIR /app
COPY pyproject.toml README.md ./
COPY phase2/requirements.lock.txt ./phase2/
COPY quantumkey ./quantumkey
# Exactly the locked versions: --no-deps everywhere, then pip check fails the
# build if the lockfile misses a dependency.
RUN --mount=type=secret,id=extra_ca,required=false \
    qk-ca-bundle > /tmp/ca.pem \
 && PIP_CERT=/tmp/ca.pem pip install --no-cache-dir --no-deps -r phase2/requirements.lock.txt \
 && pip install --no-cache-dir --no-deps -e . \
 && pip check \
 && rm /tmp/ca.pem
COPY . .
# The token firmware core built for the host (Phase 8): the contract tests in
# tests/firmware run it next to the Python token.
RUN make -C firmware/token
ENV QK_C_TOKEN=/app/firmware/token/build/qk-token-host
CMD ["python", "-m", "pytest", "-q"]
