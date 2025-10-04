# From debian bookworm
FROM debian:bookworm

ARG DEBIAN_FRONTEND=noninteractive

# Make update, install, vsftpd passwd
RUN     apt-get update \
        && apt-get install -y vsftpd passwd \
        # procps \
        && apt-get clean \
        && rm -rf /var/lib/apt/lists/*
        
# Copy vsftpd conf file into /etc
COPY    ./conf /etc/

        # Add script directory into tmp
ADD	./tools /tmp/tools

# Give execution permission to file
RUN	chmod +x /tmp/tools/set_ftp.sh

EXPOSE  21 30000-30009

ENTRYPOINT ["/tmp/tools/set_ftp.sh"]

# CMD ["/usr/sbin/vsftpd", "-obackground=NO", "/etc/vsftpd.conf"]
CMD ["/usr/sbin/vsftpd", "/etc/vsftpd.conf"]
