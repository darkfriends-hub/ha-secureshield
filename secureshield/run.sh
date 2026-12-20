#!/usr/bin/with-contenv bashio
export PYTHONPATH=/opt/secureshield
export SCANNER_DATA=/data
export GRYPE_DB_CACHE_DIR=/data/cache/grype
export TRIVY_CACHE_DIR=/data/cache/trivy
mkdir -p "$GRYPE_DB_CACHE_DIR" "$TRIVY_CACHE_DIR"
bashio::log.info "Starting SecureShield"
cd /opt/secureshield
exec python3 -u -m scanner serve
