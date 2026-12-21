ARG BUILD_FROM=ghcr.io/home-assistant/base:3.22
# Checks the signature of the scan catalog. Multi-arch, pinned by digest.
FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d AS cosign

FROM ${BUILD_FROM}

# Leave empty to install the latest release. Pin both for reproducible builds.
ARG GRYPE_VERSION=""
ARG TRIVY_VERSION=""

RUN apk add --no-cache python3 py3-yaml curl ca-certificates \
    && curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
        | sh -s -- -b /usr/local/bin ${GRYPE_VERSION:+v$GRYPE_VERSION} \
    && curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin ${TRIVY_VERSION:+v$TRIVY_VERSION}

COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
COPY scanner /opt/secureshield/scanner
COPY run.sh /run.sh
RUN chmod a+x /run.sh
WORKDIR /opt/secureshield
CMD ["/run.sh"]
