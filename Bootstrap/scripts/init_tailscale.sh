#!/usr/bin/env bash

set -euo pipefail

# Check common functions
BASE_DIR="$(dirname "$0")"
if [[ ! -r "$BASE_DIR/common.sh" ]]; then
    echo "Error: Cannot find or read $BASE_DIR/common.sh"
    exit 1
fi

# Load common functions
source "$BASE_DIR/common.sh"
ensure_bash_shell
ensure_root_user

# Print usage
print_usage() {
    echo "Usage: $0 --hostname NAME --auth-key-file PATH"
    echo
    echo "Installs Tailscale and joins this server to your tailnet as tag:server."
    echo
    echo "Example:"
    echo "  $0 --hostname joybox --auth-key-file /root/tailscale.key"
    exit 1
}

# Parse arguments
TAILNET_HOSTNAME=""
AUTH_KEY_FILE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --hostname)
            TAILNET_HOSTNAME="$2"
            shift 2
            ;;
        --auth-key-file)
            AUTH_KEY_FILE="$2"
            shift 2
            ;;
        -*)
            echo "Unknown option: $1"
            print_usage
            ;;
        *)
            break
            ;;
    esac
done

# Validate required args
if [[ -z "$TAILNET_HOSTNAME" || -z "$AUTH_KEY_FILE" ]]; then
    echo "Error: --hostname and --auth-key-file are required."
    print_usage
fi
if [[ ! -s "$AUTH_KEY_FILE" ]]; then
    echo "Error: $AUTH_KEY_FILE is missing or empty."
    exit 1
fi

# Setup tailscale
install_tailscale
join_tailnet "$TAILNET_HOSTNAME" "$AUTH_KEY_FILE"
