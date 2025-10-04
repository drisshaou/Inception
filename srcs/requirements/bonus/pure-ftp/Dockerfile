FROM debian:bookworm

# Build variables (received via docker-compose)
ARG FTP_USER
ARG FTP_PASSWORD

# Transform to ENV to make them accessibles in image
ENV FTP_USER=${FTP_USER}
ENV FTP_PASSWORD=${FTP_PASSWORD}


RUN     apt-get update \
        && apt-get install -y pure-ftpd passwd \
        && apt-get clean \
        && rm -rf /var/lib/apt/lists/*

RUN     echo "5" > /etc/pure-ftpd/conf/MaxClientsNumber \
        && echo "5" > /etc/pure-ftpd/conf/MaxClientsPerIP \
        # && echo "yes" > /etc/pure-ftpd/conf/NoFXP \
        && echo "yes" > /etc/pure-ftpd/conf/ChrootEveryone \
        && echo "yes" > /etc/pure-ftpd/conf/CreateHomeDir \
        && echo "30000 30009" > /etc/pure-ftpd/conf/PassivePortRange \
        && echo "0.0.0.0,2121" > /etc/pure-ftpd/conf/Bind \
        && echo "localhost" > /etc/pure-ftpd/conf/ForcePassiveIP \
        && adduser ${FTP_USER} --disabled-password --gecos "" \
        && usermod --shell /usr/sbin/nologin ${FTP_USER} \
        && echo "${FTP_USER}:${FTP_PASSWORD}" | chpasswd \
        # Inserting ftp user in www-data group
        && usermod -aG www-data ${FTP_USER}

RUN     adduser --system --no-create-home --shell /usr/sbin/nologin ftp


# Copy vsftpd conf file into /etc
COPY    ./conf /etc/

        # Add script directory into tmp
ADD	./tools /tmp/tools

# Give execution permission to file
RUN	chmod +x /tmp/tools/set_ftp.sh

EXPOSE 2121 30000-30009

ENTRYPOINT ["/tmp/tools/set_ftp.sh"]


CMD ["/usr/sbin/pure-ftpd"]