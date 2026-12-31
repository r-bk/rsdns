#!/usr/bin/env bash
#
# Runs the tests of tests/interop.rs against real servers in containers:
# BIND serves the zones of this directory, PowerDNS Authoritative the zone
# example, and dnsmasq forwards to BIND what its cache does not hold. Every
# server runs from an image pinned by digest, dnsmasq at a pinned version,
# and the tests reach it at its address on the Docker bridge network, on
# port 53 over UDP and TCP, from the environment variable
# RSDNS_INTEROP_<SERVER>. The host reaches that network with rootful Docker
# on Linux alone, and the image of BIND is for amd64.
#
# Usage: tests/interop/run.sh

set -euo pipefail

bind_image=internetsystemsconsortium/bind9:9.20@sha256:1b79cac9c1f83c459a0171dd62130f2b195807afa192e9b4287cb67f07b84aed
pdns_image=powerdns/pdns-auth-51:5.1.8@sha256:4818a2084b014ac8c2e137a2c16a05ee7e42dc7af062f833ee9d253009bea758
alpine_image=alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
dir=$(cd "$(dirname "$0")" && pwd)
run=rsdns-interop-$$

# Serve a copy of the configuration, since BIND drops a secondary zone whose
# file is older than the expire time of the zone, and remove the containers
# and the copy on exit.
conf=$(mktemp -d)
cp "$dir"/*.conf "$dir"/*.zone "$conf"
chmod -R a+rX "$conf"
trap 'docker rm -f -v "$run-bind" "$run-pdns" "$run-dnsmasq" >/dev/null 2>&1 || true
    rm -rf "$conf"' EXIT

docker run -d --name "$run-bind" --cpus=1 --memory=256m \
    -v "$conf:/etc/bind:ro" "$bind_image" -g -c /etc/bind/named.conf >/dev/null

# Replace the whole configuration of PowerDNS, since that of the image
# sets options of a backend that pdns.conf does not load.
docker run -d --name "$run-pdns" --cpus=1 --memory=256m \
    -v "$conf:/zones:ro" -v "$conf/pdns.conf:/etc/powerdns/pdns.conf:ro" \
    "$pdns_image" >/dev/null

# Prints the address of a container on the bridge network.
address() {
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}

RSDNS_INTEROP_BIND=$(address "$run-bind")
RSDNS_INTEROP_PDNS=$(address "$run-pdns")

# Install dnsmasq when its container starts, since it has no official image.
docker run -d --name "$run-dnsmasq" --cpus=1 --memory=128m "$alpine_image" \
    sh -c "apk add --no-cache 'dnsmasq~2.93' >/dev/null && exec dnsmasq \
        --keep-in-foreground --log-facility=- --no-resolv --no-hosts \
        --server=$RSDNS_INTEROP_BIND" >/dev/null
RSDNS_INTEROP_DNSMASQ=$(address "$run-dnsmasq")

# Waits until a container logs a line, or fails after thirty seconds.
wait_for() {
    local container=$1 line=$2
    for _ in $(seq 150); do
        if [[ $(docker logs "$container" 2>&1) == *"$line"* ]]; then
            return
        fi
        sleep 0.2
    done
    echo "$container did not log: $line"
    docker logs "$container"
    exit 1
}

wait_for "$run-bind" 'all zones loaded'
wait_for "$run-pdns" 'ready to distribute questions'
wait_for "$run-dnsmasq" 'started, version'

export RSDNS_INTEROP_BIND RSDNS_INTEROP_PDNS RSDNS_INTEROP_DNSMASQ

cargo test --all-features --test interop -- --ignored
