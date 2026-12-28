#!/bin/bash

set -euo pipefail

# Without HTTPS certificates enabled on the tailnet, "tailscale serve" prints a
# link and waits for someone to follow it, so it is given a deadline
SERVE_TIMEOUT_SECONDS=60

print_usage() {
    echo "Usage:"
    echo "  $0 serve <protocol> <tailnet_port> <local_port>"
    echo "  $0 unserve <protocol> <tailnet_port>"
    echo
    echo "Protocols:"
    echo "  https          HTTPS on the tailnet, in front of a plain HTTP service"
    echo "  https-backend  HTTPS on the tailnet, in front of a service with its own certificate"
    echo "  tcp            Raw TCP"
    exit 1
}

check_port_number() {
    local port="$1"
    if ! [[ "$port" =~ ^[0-9]{1,5}$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        echo "Error: Invalid port number '$port'. Must be between 1 and 65535."
        exit 1
    fi
}

# Set LISTENER and BACKEND, the tailscale flag and local scheme of a protocol
select_protocol() {
    case "$1" in
        https)
            LISTENER="https"
            BACKEND="http"
            ;;
        https-backend)
            LISTENER="https"
            BACKEND="https+insecure"
            ;;
        tcp)
            LISTENER="tcp"
            BACKEND="tcp"
            ;;
        *)
            echo "Error: Invalid protocol '$1'."
            print_usage
            ;;
    esac
}

# Publish a loopback port to the tailnet only; never "funnel", which is
# Tailscale's way of publishing to the internet
serve_port() {
    local tailnet_port="$2"
    local local_port="$3"
    select_protocol "$1"
    check_port_number "$tailnet_port"
    check_port_number "$local_port"

    if ! timeout "$SERVE_TIMEOUT_SECONDS" \
        tailscale serve --bg "--$LISTENER=$tailnet_port" "$BACKEND://127.0.0.1:$local_port"; then
        echo "Error: Tailscale could not serve port $tailnet_port."
        echo "Check that MagicDNS and HTTPS certificates are enabled for the tailnet:"
        echo "  https://login.tailscale.com/admin/dns"
        exit 1
    fi
    echo "Serving port $local_port on tailnet port $tailnet_port."
}

unserve_port() {
    local tailnet_port="$2"
    select_protocol "$1"
    check_port_number "$tailnet_port"

    if tailscale serve "--$LISTENER=$tailnet_port" off; then
        echo "Stopped serving tailnet port $tailnet_port."
    else
        echo "Warning: Tailnet port $tailnet_port was not being served."
    fi
}

case "${1:-}" in
    serve)
        if [ $# -ne 4 ]; then
            print_usage
        fi
        serve_port "$2" "$3" "$4"
        ;;
    unserve)
        if [ $# -ne 3 ]; then
            print_usage
        fi
        unserve_port "$2" "$3"
        ;;
    *)
        echo "Error: Invalid operation '${1:-}'."
        print_usage
        ;;
esac
