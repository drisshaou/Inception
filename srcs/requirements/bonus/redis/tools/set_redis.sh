#!/bin/sh

set -e

INIT_MARK="/etc/redis/.initialized"

if [ ! -f "$INIT_MARK" ]; then

    sed -i "s|^appendonly no|appendonly yes|" /etc/redis/redis.conf
    sed -i "s|^protected-mode yes|protected-mode no|" /etc/redis/redis.conf
    sed -i "s|^daemonize yes|daemonize no|" /etc/redis/redis.conf
    sed -i "s|^bind .*$|bind 0.0.0.0|" /etc/redis/redis.conf
    sed -i "s|^dir .*$|dir /etc/redis|" /etc/redis/redis.conf

    if [ -n "$REDIS_PASSWORD" ]; then
        sed -i "s|^# requirepass .*$|requirepass ${REDIS_PASSWORD}|" /etc/redis/redis.conf
    fi

    echo "[INFO] Redis not initialized, running setup..."
    touch "$INIT_MARK"
else
    echo "[INFO] Redis already initialized, skipping setup."
fi

echo "[INFO] Starting redis with command: $*"

exec "$@"