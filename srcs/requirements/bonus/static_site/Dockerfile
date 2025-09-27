FROM debian:bullseye

ARG DEBIAN_FRONTEND=noninteractive

# Make update, install, apache2, nano
RUN 	apt-get update \
		&& apt-get install -y --no-install-recommends \
		apache2 \
		nano \
		&& apt-get clean \
		&& rm -rf /var/lib/apt/lists/*

# Add script directory into tmp
ADD		./tools /tmp/tools

# Give execution permission to file
RUN		chmod +x /tmp/tools/set_static_site.sh

# Copy all files and directories needed for the static web site
COPY	./html /var/www/html/

# Expose port
EXPOSE 	80

ENTRYPOINT ["/tmp/tools/set_static_site.sh"]

CMD ["apache2ctl", "-D", "FOREGROUND"]
