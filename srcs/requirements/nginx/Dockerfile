# From debian bullseye
FROM debian:bullseye

ARG DEBIAN_FRONTEND=noninteractive

# Make update, install, nginx, openssl, nano, curl
RUN		apt-get update \
		&& apt-get install -y --no-install-recommends \
		nano \
		curl \
		nginx \
		openssl \
		# procps \
		&& apt-get clean \
		&& rm -rf /var/lib/apt/lists/*

# Copy nginx directives file into nginx sites-available
COPY	./conf /etc/nginx/sites-available/

# Add script directory into tmp
ADD		./scripts /tmp/scripts

# Give execution permission to file
RUN		chmod +x /tmp/scripts/set_nginx.sh

# Remove and make a new nginx directives symbolic link, rename index.nginx-debian.html to index.html
RUN		rm /etc/nginx/sites-enabled/default \
		&& ln -fs /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default

# # Expose http port
# EXPOSE	80

# Expose https port
EXPOSE	443

ENTRYPOINT ["/tmp/scripts/set_nginx.sh"]

CMD ["nginx", "-g", "daemon off;"]