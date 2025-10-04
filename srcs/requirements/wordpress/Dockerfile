# From debian bookworm
FROM debian:bookworm

ARG DEBIAN_FRONTEND=noninteractive

# Make update, install, all php stuf, curl, tar
RUN		apt-get update \
		&& apt-get install -y --no-install-recommends \
		php8.2 php8.2-fpm php8.2-mysql php8.2-gd \
		php8.2-curl php8.2-xml php8.2-zip php8.2-mbstring php8.2-soap php8.2-dom \
		php8.2-redis \
		redis-tools \
		mariadb-client \
		tar \
		nano \
		curl \
		# procps \
		ca-certificates \
		&& update-ca-certificates \
		&& apt-get clean \
		&& rm -rf /var/lib/apt/lists/*

# Install wp-cli
RUN		cd /tmp \
		&& curl -O https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar \
		&& chmod +x wp-cli.phar \
		&& mv wp-cli.phar /usr/local/bin/wp \
		&& rm -f /tmp/wp-cli.phar

# Change listen value to 9000
RUN		sed -i 's|listen = /run/php/php8.2-fpm.sock|listen = 9000|g' \
		/etc/php/8.2/fpm/pool.d/www.conf

# Create diretory for php8.2-fpm.pid
RUN		mkdir -p /run/php

# Add tools directory into tmp
ADD		./tools /tmp/tools

# Give execution permission to file
RUN		chmod +x /tmp/tools/set_wordpress.sh

# Expose php-fpm port
EXPOSE	9000

ENTRYPOINT ["/tmp/tools/set_wordpress.sh"]

CMD ["/usr/sbin/php-fpm8.2", "-F", "-R"]