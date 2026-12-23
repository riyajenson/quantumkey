# syntax=docker/dockerfile:1
# Tamarin prover for docs/formal/quantumkey.spthy (plan C1), with a Maude
# version Tamarin supports. Both downloads are pinned by SHA-256.
#
#   docker build -t quantumkey-tamarin docs/formal
#   docker run --rm -v "$PWD/docs/formal:/model" quantumkey-tamarin --prove quantumkey.spthy
#
# Behind a TLS-inspecting proxy, add --secret id=extra_ca,src=<root-ca.pem> to the build.
FROM ubuntu:24.04
ARG TAMARIN_VERSION=1.12.0
ARG TAMARIN_SHA256=201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6
ARG MAUDE_VERSION=3.5.1
ARG MAUDE_SHA256=72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*
RUN --mount=type=secret,id=extra_ca,required=false \
    cat /etc/ssl/certs/ca-certificates.crt > /tmp/ca.pem \
 && { [ -s /run/secrets/extra_ca ] && cat /run/secrets/extra_ca >> /tmp/ca.pem || true; } \
 && curl --cacert /tmp/ca.pem -sSfL -o /tmp/tamarin.tgz \
      "https://github.com/tamarin-prover/tamarin-prover/releases/download/${TAMARIN_VERSION}/tamarin-prover-${TAMARIN_VERSION}-linux64-ubuntu.tar.gz" \
 && curl --cacert /tmp/ca.pem -sSfL -o /tmp/maude.zip \
      "https://github.com/maude-lang/Maude/releases/download/Maude${MAUDE_VERSION}/Maude-${MAUDE_VERSION}-linux-x86_64.zip" \
 && echo "${TAMARIN_SHA256}  /tmp/tamarin.tgz" | sha256sum -c - \
 && echo "${MAUDE_SHA256}  /tmp/maude.zip" | sha256sum -c - \
 && tar -xzf /tmp/tamarin.tgz -C /usr/local/bin tamarin-prover \
 && mkdir -p /opt/maude && unzip -q /tmp/maude.zip -d /opt/maude \
 && chmod +x /opt/maude/maude && ln -s /opt/maude/maude /usr/local/bin/maude \
 && rm /tmp/tamarin.tgz /tmp/maude.zip /tmp/ca.pem
# Tamarin prints Unicode (for example the universal quantifier).
ENV MAUDE_LIB=/opt/maude LANG=C.UTF-8 LC_ALL=C.UTF-8
WORKDIR /model
ENTRYPOINT ["tamarin-prover"]
