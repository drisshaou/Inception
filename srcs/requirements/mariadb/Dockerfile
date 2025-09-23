# From debian bullseye
FROM debian:bullseye

ARG DEBIAN_FRONTEND=noninteractive

# Make update, install, mariadb, nano, curl
RUN		apt-get update \
		&& apt-get install -y --no-install-recommends \
		nano \
		mariadb-server \
		# procps \
		curl \
		&& apt-get clean \
		&& rm -rf /var/lib/apt/lists/*

# Change bind-address to 0.0.0.0 to listen on all ip
RUN		sed -i "s/bind-address            = 127.0.0.1/bind-address            = 0.0.0.0/" \
		/etc/mysql/mariadb.conf.d/50-server.cnf

# Add scripts directory into tmp
ADD		./scripts /tmp/scripts

# Give execution permission to file
RUN		chmod +x /tmp/scripts/set_mysql.sh

# Create and change owner of directory
RUN		mkdir -p /run/mysqld && chown -R mysql:mysql /run/mysqld


# Expose mariadb port
EXPOSE	3306

ENTRYPOINT ["/tmp/scripts/set_mysql.sh"]

CMD ["mysqld"]
