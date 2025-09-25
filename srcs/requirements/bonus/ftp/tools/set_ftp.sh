#!/bin/sh

set -e

# Create user only if not exist
if ! id "$FTP_USER" >/dev/null 2>&1; then
	adduser "$FTP_USER" --disabled-password --gecos ""
	echo "$FTP_USER:$FTP_PASSWORD" | chpasswd
    echo "$FTP_USER" | tee -a /etc/vsftpd.userlist
fi

mkdir -p /var/www/html
chown -R "$FTP_USER":"$FTP_USER" /var/www/html

# Needed for secure_chroot_dir
mkdir -p /var/run/vsftpd/empty


exec "$@"
