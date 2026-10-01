#!/bin/sh
set -eu

certificate=/etc/letsencrypt/live/scanme/fullchain.pem
# TLS Nginx starts only after first issuance, so the initial file should exist.
# Remember its timestamp and reload gracefully when Certbot replaces the cert.
last_modified=$(stat -L -c %Y "$certificate")
sleep_pid=""

nginx -g 'daemon off;' &
nginx_pid=$!

shutdown() {
    if [ -n "$sleep_pid" ]; then
        kill "$sleep_pid" 2>/dev/null || true
    fi
    # QUIT asks Nginx to finish active requests before the container exits.
    kill -QUIT "$nginx_pid" 2>/dev/null || true
    wait "$nginx_pid" 2>/dev/null || true
    exit 0
}

trap shutdown INT TERM

while kill -0 "$nginx_pid" 2>/dev/null; do
    # Certbot writes to a shared volume; periodic polling keeps this helper
    # small and notices renewals without coupling the containers together.
    sleep 30 &
    sleep_pid=$!
    wait "$sleep_pid" || true
    sleep_pid=""

    current_modified=$(stat -L -c %Y "$certificate" 2>/dev/null || printf '0')
    if [ "$current_modified" != 0 ] && [ "$current_modified" != "$last_modified" ]; then
        nginx -s reload
        last_modified=$current_modified
    fi
done

wait "$nginx_pid"
