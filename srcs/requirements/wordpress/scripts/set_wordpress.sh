#!/bin/sh

set -e

INIT_MARK="/var/www/html/.initialized"

WP_CONF="/var/www/html/wp-config.php"

ANCHOR="\|^/\* That's all, stop editing! Happy publishing\. \*/|i\\"

CMD0="$ANCHOR
define('WP_REDIS_HOST', 'redis');\\
define('WP_REDIS_PORT', 6379);\\
define('WP_REDIS_DATABASE', 0);\\
define('WP_REDIS_CLIENT', 'phpredis');\\
"

CMD1="$ANCHOR
define('WP_REDIS_PASSWORD', '$REDIS_PASSWORD');\\
"


__wordpress_config()
{
    cd /var/www/html
    if [ ! -f "$WP_CONF" ]; then
        # Download the latest version of WordPress (in French) into the current directory
        wp core download --locale=fr_FR --allow-root

        # Create the wp-config.php file with the provided database credentials and table prefix
        wp config create \
        --dbname=${WORDPRESS_DB_NAME} \
        --dbuser=${MYSQL_USER} \
        --dbpass=${MYSQL_PASSWORD} \
        --dbhost=${MYSQL_HOST} \
        --dbprefix=${WORDPRESS_TABLE_PREFIX} \
        --allow-root

        # Create the MySQL database if it doesn't exist
        wp db create --allow-root

        # Install WordPress with the specified site URL, title, and admin credentials
        wp core install \
        --url="https://${LOGIN}.42.fr" \
        --title="Inception procject" \
        --admin_user=${WORDPRESS_ADMIN} \
        --admin_password=${WORDPRESS_ADMIN_PASSWORD} \
        --admin_email=${WORDPRESS_ADMIN_EMAIL} \
        --skip-email \
        --allow-root

        # Create a new WordPress user with the "author" role and credentials
        wp user create \
        ${WORDPRESS_AUTHOR} \
        ${WORDPRESS_AUTHOR_EMAIL} \
        --user_pass=${WORDPRESS_AUTHOR_PASSWORD} \
        --role=author \
        --allow-root

        # Set ownership of all files in /var/www/html/ to the web server user (www-data)
        chown -R www-data:www-data /var/www/html/
    fi
}

__redis_config()
{
    cd /var/www/html
    # Check if the WordPress configuration file exists
    if [ -f "$WP_CONF" ]; then
        # Check if the Redis plugin has already been initialized (marker file not present)
        if [ ! -f "$INIT_MARK" ]; then

            # Install the Redis Object Cache plugin
            wp plugin install redis-cache --allow-root

            # Inject configuration line(s) into wp-config.php (e.g., for Redis host/connection)
            sed -i "$CMD0" "$WP_CONF"

            # If a Redis password is set, inject additional config for authentication
            if [ -n "$REDIS_PASSWORD" ]; then
                sed -i "$CMD1" "$WP_CONF"
            fi

            # Create a marker file to avoid reinitializing next time
            touch "$INIT_MARK"
        fi

        # If Redis usage is enabled (USE_REDIS=true)
        if [ "$USE_REDIS" = "true" ]; then

            # Wait until Redis responds with PONG using the provided password
            until redis-cli -h redis -a "$REDIS_PASSWORD" ping 2>/dev/null | grep -q PONG; do
                echo "⏳ Waiting Redis..."
                sleep 2
            done

            # Activate the Redis plugin
            wp plugin activate redis-cache --allow-root

            # Enable object cache using Redis
            wp redis enable --allow-root

        else
            # If Redis plugin is active but USE_REDIS is false, disable it
            if wp plugin is-active redis-cache --allow-root; then
                wp redis disable --allow-root
                wp plugin deactivate redis-cache --allow-root
            fi
        fi
    else
        # wp-config.php file not found, display info
        echo "[INFO] File $WP_CONF not found."
    fi
}

__wordpress_config
sleep 2
__redis_config

echo "[INFO] Starting wordpress with command: $*"

exec "$@"
