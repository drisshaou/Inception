#!/bin/sh

set -e

# chown -R www-data:www-data /var/www/html

echo "[INFO] Starting static_site with command: $*"

exec "$@"
