#!/bin/sh

set -e

INIT_MARK="/var/lib/mysql/.initialized"

# It is permissible to grant privileges to user (MYSQL_USER)
# without creating wordpress (WORDPRESS_DB_NAME) database
# it is a just pre record until wordpress create its database
SQL_COMMANDS=$(cat <<EOF
FLUSH PRIVILEGES;
ALTER USER 'root'@'localhost' IDENTIFIED BY '${MYSQL_ROOT_PASSWORD}';
CREATE USER IF NOT EXISTS '${MYSQL_USER}'@'%' IDENTIFIED BY '${MYSQL_PASSWORD}';
GRANT ALL PRIVILEGES ON \`${WORDPRESS_DB_NAME}\`.* TO '${MYSQL_USER}'@'%';
FLUSH PRIVILEGES;
EOF
)


__mysql_config()
{
    # Initialize the data directory
    mysql_install_db --user=mysql --datadir=/var/lib/mysql > /dev/null

    # Temporarily start mariadbd in bootstrap mode to execute SQL commands
    echo "$SQL_COMMANDS" | mysqld --user=mysql --bootstrap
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