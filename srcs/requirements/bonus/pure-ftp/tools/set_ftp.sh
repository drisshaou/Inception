#!/bin/sh

set -e

# # Needed for secure_chroot_dir
# mkdir -p /var/run/vsftpd/empty
# chmod 755 /var/run/vsftpd/empty

# # Create user only if not exist
# if ! id "$FTP_USER" >/dev/null 2>&1; then
#     adduser "$FTP_USER" --disabled-password --gecos ""
#     echo "$FTP_USER:$FTP_PASSWORD" | chpasswd
#     echo "$FTP_USER" | tee -a /etc/vsftpd.userlist
#     # Inserting ftp user in www-data group
#     usermod -aG www-data "$FTP_USER"
#     # Change ftp user home to /var/www/html to chroot
#     usermod -d /var/www/html "$FTP_USER"
# fi

# # give permmissions to user and group 
# chmod -R 775 /var/www/html

# # Force PAM/group to update
# id "$FTP_USER" >/dev/null
# getent passwd "$FTP_USER" >/dev/null
# getent group ftpusers >/dev/null || true


mkdir -p /var/www/html

# give permmissions to user and group
chmod -R 775 /var/www/html
# Change ftp user home to /var/www/html to chroot
usermod -d /var/www/html "$FTP_USER"

# echo "$FTP_PASSWORD
# $FTP_PASSWORD" | pure-pw useradd $FTP_USER -u $FTP_USER -d /var/www/html -m

if ! pure-pw show $FTP_USER >/dev/null 2>&1; then
    printf "%s\n%s\n" "$FTP_PASS" "$FTP_PASS" \
    | pure-pw useradd $FTP_USER -u $FTP_USER -d /var/www/html -m
else
    echo "[INFO] Virtual user $FTP_USER already exists, skipping."
fi



exec "$@"
