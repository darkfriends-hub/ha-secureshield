ARG BUILD_FROM=ghcr.io/home-assistant/base:3.22
FROM ${BUILD_FROM}

# Leave empty to install the latest release. Pin both for reproducible builds.
ARG GRYPE_VERSION=""
ARG TRIVY_VERSION=""

RUN apk add --no-cache python3 py3-yaml curl ca-certificates \
    && curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
        | sh -s -- -b /usr/local/bin ${GRYPE_VERSION:+v$GRYPE_VERSION} \
    && curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin ${TRIVY_VERSION:+v$TRIVY_VERSION}

COPY scanner /opt/secureshield/scanner
COPY run.sh /run.sh
RUN chmod a+x /run.sh
WORKDIR /opt/secureshield
CMD ["/run.sh"]
