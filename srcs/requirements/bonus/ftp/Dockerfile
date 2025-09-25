FROM debian:bullseye

RUN     apt-get update \
        && apt-get install -y vsftpd passwd \
        && apt-get clean \
        && rm -rf /var/lib/apt/lists/*

# Copy vsftpd conf file into /etc
# RUN     rm -f /etc/vsftpd.conf
COPY    ./conf /etc/

# Add script directory into tmp
ADD		./tools /tmp/tools

# Give execution permission to file
RUN		chmod +x /tmp/tools/set_ftp.sh

EXPOSE 21 30000-30009

ENTRYPOINT ["/tmp/tools/set_ftp.sh"]

CMD ["/usr/sbin/vsftpd", "/etc/vsftpd.conf"]
