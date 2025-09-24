# From debian bullseye
FROM debian:bullseye

ARG DEBIAN_FRONTEND=noninteractive

# Make update, install, php, wget, nano 
RUN		apt-get update \
		&& apt-get install -y --no-install-recommends \
		php7.4 php7.4-mysql \
		# wget \
		nano \
		# procps \
		&& apt-get clean \
		&& rm -rf /var/lib/apt/lists/*

COPY 	./tools/adminer.php /var/www/html/index.php

RUN		cd /var/www/html \
		&& rm -rf index.html \
		&& chown -R www-data:www-data /var/www/html/index.php \
		&& chmod 755 /var/www/html/index.php

# Expose php-fpm port
EXPOSE	8081

CMD	[ "php", "-S", "[::]:8081", "-t", "/var/www/html" ]