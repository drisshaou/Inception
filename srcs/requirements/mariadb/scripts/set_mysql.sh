#!/bin/sh

set -e

INIT_MARK="/var/lib/mysql/.initialized"

__mysql_config()
{
    # Starting mysqld_safe in background mode
    /usr/bin/mysqld_safe --skip-networking &

    # Waiting MySQL to be ready
    until mysqladmin -h localhost ping --silent; do
        echo "[INFO] Waiting for MariaDB to be ready..."
        sleep 2
    done

    # Define root password
    mysqladmin -h localhost -u root password "${MYSQL_ROOT_PASSWORD}"

    # Create user
    mysql -h localhost -u root -p"${MYSQL_ROOT_PASSWORD}" -e "\
    CREATE USER IF NOT EXISTS '${MYSQL_USER}'@'%' IDENTIFIED BY '${MYSQL_PASSWORD}'; \
    GRANT ALL PRIVILEGES ON *.* TO '${MYSQL_USER}'@'%' WITH GRANT OPTION; \
    FLUSH PRIVILEGES;"

    # Shutdown temp mysqld
    mysqladmin -h localhost -u root -p"${MYSQL_ROOT_PASSWORD}" shutdown
    echo "[INFO] Shutdown mysqld root and user with passwords created"
}

if [ ! -f "$INIT_MARK" ]; then
    echo "[INFO] Database not initialized, running setup..."
    __mysql_config
    touch "$INIT_MARK"
else
    echo "[INFO] Database already initialized, skipping setup."
fi


echo "[INFO] Starting mariadb with command: $*"
exec "$@"