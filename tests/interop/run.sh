#!/usr/bin/env bash
#
# Runs the tests of tests/interop.rs against real servers in containers:
# BIND serves the zones of this directory. Every server runs from an image
# pinned by digest, and the tests reach it at its address on the Docker
# bridge network, on port 53 over UDP and TCP, from the environment
# variable RSDNS_INTEROP_<SERVER>. The host reaches that network with
# rootful Docker on Linux alone, and the image of BIND is for amd64.
#
# Usage: tests/interop/run.sh

set -euo pipefail

bind_image=internetsystemsconsortium/bind9:9.20@sha256:1b79cac9c1f83c459a0171dd62130f2b195807afa192e9b4287cb67f07b84aed
dir=$(cd "$(dirname "$0")" && pwd)
run=rsdns-interop-$$

# Serve a copy of the configuration, since BIND drops a secondary zone whose
# file is older than the expire time of the zone, and remove the containers
# and the copy on exit.
conf=$(mktemp -d)
cp "$dir"/named.conf "$dir"/*.zone "$conf"
chmod -R a+rX "$conf"
trap 'docker rm -f -v "$run-bind" >/dev/null 2>&1 || true; rm -rf "$conf"' EXIT

docker run -d --name "$run-bind" --cpus=1 --memory=256m \
    -v "$conf:/etc/bind:ro" "$bind_image" -g -c /etc/bind/named.conf >/dev/null

# Prints the address of a container on the bridge network.
address() {
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}

# Waits until a container logs a line, or fails after ten seconds.
wait_for() {
    local container=$1 line=$2
    for _ in $(seq 50); do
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

RSDNS_INTEROP_BIND=$(address "$run-bind")
export RSDNS_INTEROP_BIND

cargo test --all-features --test interop -- --ignored
