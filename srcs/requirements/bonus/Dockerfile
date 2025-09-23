# From debian bullseye
FROM debian:bullseye

ARG DEBIAN_FRONTEND=noninteractive

# Install Redis and clean up
RUN		apt-get update \
		&& apt-get install -y --no-install-recommends \
		nano \
		redis-server redis-tools \
		# procps \
		&& apt-get clean \
		&& rm -rf /var/lib/apt/lists/*

# Add scripts directory into tmp
ADD		./scripts /tmp/scripts

# Give execution permission to file
RUN		chmod +x /tmp/scripts/set_redis.sh

# Create and change owner of directory
RUN		mkdir -p /var/lib/redis && chown redis:redis /var/lib/redis

# Expose redis port
EXPOSE 	6379

ENTRYPOINT ["/tmp/scripts/set_redis.sh"]

CMD ["redis-server", "/etc/redis/redis.conf"]
