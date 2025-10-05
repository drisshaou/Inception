#!/bin/sh

set -e

# Create folder for mounting volume.
mkdir -p /var/www/html

# Needed for secure_chroot_dir
mkdir -p /var/run/vsftpd/empty
chmod 755 /var/run/vsftpd/empty

# Create user only if not exist
if ! id "$FTP_USER" >/dev/null 2>&1; then
    adduser "$FTP_USER" --shell /bin/bash --disabled-password --gecos ""
    echo "$FTP_USER:$FTP_PASSWORD" | chpasswd
    echo "$FTP_USER" | tee -a /etc/vsftpd.userlist
    # Inserting ftp user in www-data group
    usermod -aG www-data "$FTP_USER"
    sed -i "s|#nopriv_user=ftpsecure|nopriv_user=${FTP_USER}|" /etc/vsftpd.conf
fi

# Wait WordPress init
# to prevent race condition (wordpress and ftp writing in the same time)
while [ ! -f /var/www/html/.initialized ]; do
    echo "[INFO][FTP] Waiting for WordPress initialization..."
    sleep 2
done

echo "[DEBUG] chown for $FTP_USER done at every entrypoint"
chown -R "$FTP_USER":www-data /var/www/html

# Debug: print user and groups infos
echo "[DEBUG] User information for $FTP_USER:"
id "$FTP_USER"
groups "$FTP_USER"
getent passwd "$FTP_USER"
getent group www-data || true

echo "[DEBUG] Home directory permissions:"
ls -ld /var/www/html
stat -c "%U:%G %n" /var/www/html || true


exec "$@"
