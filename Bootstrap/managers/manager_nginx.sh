#!/bin/bash

set -euo pipefail

NGINX_SITES_AVAILABLE="/etc/nginx/sites-available"
NGINX_SITES_ENABLED="/etc/nginx/sites-enabled"
NGINX_STREAMS_AVAILABLE="/etc/nginx/streams-available"
NGINX_STREAMS_ENABLED="/etc/nginx/streams-enabled"
NGINX_SNIPPETS="/etc/nginx/snippets"
HTML_DIR="/var/www/html"
ACME_CHALLENGE_DIR="/var/www/html/.well-known/acme-challenge"

print_usage() {
    echo "Usage:"
    echo "  $0 install_conf <absolute_path_to_conf>"
    echo "  $0 link_conf <conf_filename>"
    echo "  $0 remove_conf <conf_filename>"
    echo "  $0 install_stream_conf <absolute_path_to_conf>"
    echo "  $0 link_stream_conf <conf_filename>"
    echo "  $0 remove_stream_conf <conf_filename>"
    echo "  $0 open_port <port_number>"
    echo "  $0 close_port <port_number>"
    echo "  $0 install_snippet <absolute_path_to_conf>"
    echo "  $0 remove_snippet <conf_filename>"
    echo "  $0 copy_html <absolute_path_to_html_files>"
    echo "  $0 systemctl <reload|restart|status>"
    exit 1
}

# Enable a configuration only if nginx still accepts the whole set; a link
# it rejects would stop every later reload, not just this site
link_and_test() {
    local target="$1"
    local link="$2"
    local was_linked=false
    [ -L "$link" ] && was_linked=true

    ln -sf "$target" "$link"
    if ! nginx -t; then
        if [ "$was_linked" = false ]; then
            rm -f "$link"
            echo "Error: nginx rejected the configuration; $link was not enabled."
        else
            echo "Error: nginx rejects the configuration with $link enabled."
        fi
        exit 1
    fi
}

check_path() {
    local path=$1
    if [ ! -e "$path" ]; then
        echo "Error: Path $path does not exist."
        exit 1
    fi
}

# Source files are staged by the installers under /tmp before being copied
# into place. Anything else is rejected: this script runs as root with
# unrestricted arguments, so the allowlist is the only containment.
ALLOWED_SOURCE_PREFIXES=("/tmp/" "/var/tmp/")

sanitize_path() {
    local path="$1"
    if [[ "$path" != /* ]]; then
        echo "Error: Path must be absolute."
        exit 1
    fi

    local abs_path
    abs_path=$(realpath -m "$path")

    local prefix
    for prefix in "${ALLOWED_SOURCE_PREFIXES[@]}"; do
        if [[ "$abs_path" == "$prefix"* ]]; then
            return 0
        fi
    done

    echo "Error: Path '$abs_path' is outside the allowed source directories (${ALLOWED_SOURCE_PREFIXES[*]})."
    exit 1
}

check_directory_traversal() {
    local filename="$1"
    if [[ "$filename" == *".."* || "$filename" == */* ]]; then
        echo "Error: Directory traversal or path separators are not allowed in filename."
        exit 1
    fi
}

check_port_number() {
    local port="$1"
    if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        echo "Error: Invalid port number '$port'. Must be between 1 and 65535."
        exit 1
    fi
}

if [ $# -lt 2 ]; then
    print_usage
fi

case "$1" in
    install_conf)
        sanitize_path "$2"
        check_path "$2"

        cp -R "$2" "$NGINX_SITES_AVAILABLE/"
        echo "Configuration file installed in $NGINX_SITES_AVAILABLE."
        ;;

    link_conf)
        check_directory_traversal "$2"

        local_path="$NGINX_SITES_AVAILABLE/$2"
        if [ ! -e "$local_path" ]; then
            echo "Error: Configuration file '$2' does not exist in $NGINX_SITES_AVAILABLE."
            exit 1
        fi

        link_and_test "$local_path" "$NGINX_SITES_ENABLED/$2"
        echo "Configuration file linked from sites-available to sites-enabled."
        ;;

    remove_conf)
        check_directory_traversal "$2"

        # -e is false for a link whose target is already gone
        local_path="$NGINX_SITES_ENABLED/$2"
        rm -f "$local_path"

        local_path="$NGINX_SITES_AVAILABLE/$2"
        [ -e "$local_path" ] && rm -f "$local_path"

        echo "Configuration files removed from sites-available and sites-enabled."
        ;;

    install_stream_conf)
        sanitize_path "$2"
        check_path "$2"

        mkdir -p "$NGINX_STREAMS_AVAILABLE"
        mkdir -p "$NGINX_STREAMS_ENABLED"

        cp -R "$2" "$NGINX_STREAMS_AVAILABLE/"
        echo "Stream configuration file installed in $NGINX_STREAMS_AVAILABLE."
        ;;

    link_stream_conf)
        check_directory_traversal "$2"

        stream_path="$NGINX_STREAMS_AVAILABLE/$2"
        if [ ! -e "$stream_path" ]; then
            echo "Error: Stream configuration file '$2' does not exist in $NGINX_STREAMS_AVAILABLE."
            exit 1
        fi

        mkdir -p "$NGINX_STREAMS_ENABLED"

        link_and_test "$stream_path" "$NGINX_STREAMS_ENABLED/$2"
        echo "Stream configuration file linked from streams-available to streams-enabled."
        ;;

    remove_stream_conf)
        check_directory_traversal "$2"

        enabled_path="$NGINX_STREAMS_ENABLED/$2"
        rm -f "$enabled_path"

        available_path="$NGINX_STREAMS_AVAILABLE/$2"
        [ -e "$available_path" ] && rm -f "$available_path"

        echo "Stream configuration files removed from streams-available and streams-enabled."
        ;;

    open_port)
        if [ $# -ne 2 ]; then
            echo "Usage: $0 open_port <port_number>"
            exit 1
        fi

        port_number="$2"
        check_port_number "$port_number"

        echo "Opening firewall port $port_number..."
        if command -v ufw >/dev/null && grep -q "Status: active" <<< "$(ufw status)"; then
            if ufw allow "$port_number"; then
                echo "Port $port_number opened successfully."
            else
                echo "Error: Failed to open port $port_number."
                exit 1
            fi
        else
            echo "UFW is not active or not installed. Skipping firewall configuration."
        fi
        ;;

    close_port)
        if [ $# -ne 2 ]; then
            echo "Usage: $0 close_port <port_number>"
            exit 1
        fi

        port_number="$2"
        check_port_number "$port_number"

        echo "Closing firewall port $port_number..."
        if command -v ufw >/dev/null && grep -q "Status: active" <<< "$(ufw status)"; then
            if ufw delete allow "$port_number"; then
                echo "Port $port_number closed successfully."
            else
                echo "Warning: Failed to close port $port_number. Rule may not exist."
            fi
        else
            echo "UFW is not active or not installed. Skipping firewall configuration."
        fi
        ;;

    install_snippet)
        sanitize_path "$2"
        check_path "$2"

        mkdir -p "$NGINX_SNIPPETS"
        cp -R "$2" "$NGINX_SNIPPETS/"
        echo "Snippet installed to $NGINX_SNIPPETS."
        ;;

    remove_snippet)
        check_directory_traversal "$2"

        if [ -e "$NGINX_SNIPPETS/$2" ]; then
            rm -f "$NGINX_SNIPPETS/$2"
            echo "Snippet $2 removed."
        else
            echo "Snippet $2 not found, nothing to remove."
        fi
        ;;

    copy_html)
        sanitize_path "$2"
        check_path "$2"

        mkdir -p "$HTML_DIR" "$ACME_CHALLENGE_DIR"
        cp -R "$2" "$HTML_DIR/"
        echo "Files copied to $HTML_DIR."
        ;;

    systemctl)
        case "$2" in
            reload|restart|status|start|stop|enable|disable)
                if ! systemctl "$2" nginx; then
                    echo "Error: Failed to execute systemctl $2 nginx."
                    exit 1
                fi
                echo "Systemd command executed: systemctl $2 nginx."
                ;;
            *)
                echo "Error: Invalid systemctl command."
                print_usage
                ;;
        esac
        ;;

    *)
        echo "Error: Invalid operation '$1'."
        print_usage
        ;;
esac
