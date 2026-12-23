# OpenSSL 3.5's own ML-DSA implementation, used as a second implementation for
# experiment E-03 (scripts/crosscheck_openssl.py). Base image pinned by digest.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /work
ENTRYPOINT ["openssl"]
