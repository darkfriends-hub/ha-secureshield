#!/usr/bin/with-contenv bashio
export PYTHONPATH=/opt/secureshield
export SCANNER_DATA=/data
export GRYPE_DB_CACHE_DIR=/data/cache/grype
export TRIVY_CACHE_DIR=/data/cache/trivy
export TUF_ROOT=/data/cache/sigstore
mkdir -p "$GRYPE_DB_CACHE_DIR" "$TRIVY_CACHE_DIR" "$TUF_ROOT"
bashio::log.info "Starting SecureShield"
cd /opt/secureshield
export SCANNER_LOW_RESOURCE=$(bashio::config "low_resource")
case "$SCANNER_LOW_RESOURCE" in false) SCANNER_LOW_RESOURCE=0;; *) SCANNER_LOW_RESOURCE=1;; esac
exec python3 -u -m scanner serve
