# From debian bullseye
FROM debian:bullseye

ARG DEBIAN_FRONTEND=noninteractive

# Make update, install, all php stuf, curl, tar
RUN		apt-get update \
		&& apt-get install -y --no-install-recommends \
		php7.4 php7.4-fpm php7.4-mysql php7.4-gd \
		php7.4-curl php7.4-xml php7.4-zip php7.4-mbstring php7.4-soap php7.4-dom \
		php7.4-redis \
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
RUN		sed -i 's|listen = /run/php/php7.4-fpm.sock|listen = 9000|g' \
		/etc/php/7.4/fpm/pool.d/www.conf

# Create diretory for php7.4-fpm.pid
RUN		mkdir -p /run/php

# Add scripts directory into tmp
ADD		./scripts /tmp/scripts

# Give execution permission to file
RUN		chmod +x /tmp/scripts/set_wordpress.sh

# Expose php-fpm port
EXPOSE	9000

ENTRYPOINT ["/tmp/scripts/set_wordpress.sh"]

CMD ["/usr/sbin/php-fpm7.4", "-F", "-R"]