#!/bin/sh

set -e

__create_certificate()
{
    CRT="/etc/ssl/certs/${LOGIN}.42.fr.crt"
    KEY="/etc/ssl/certs/${LOGIN}.42.fr.key"
    if [ ! -f "$CRT" ] || [ ! -f "$KEY" ]; then
        cd /tmp
        
        # Generate a passphrase
        openssl rand -base64 48 > passphrase.txt

        # Generate a Private Key
        openssl genrsa -aes128 -passout file:passphrase.txt -out server.key 2048
        
        # Generate a CSR (Certificate Signing Request)
        openssl req -new -passin file:passphrase.txt -key server.key -out server.csr \
        -subj "/C=FR/O=42school/OU=Inception procject/CN=${LOGIN}.42.fr"
        
        # Remove Passphrase from Key
        cp server.key server.key.org
        openssl rsa -in server.key.org -passin file:passphrase.txt -out server.key
        
        # Generating a Self-Signed Certificate for 100 years
        openssl x509 -req -days 36500 -in server.csr -signkey server.key -out server.crt
        
        # Move files to /etc/ssl/certs
        mv server.crt /etc/ssl/certs/${LOGIN}.42.fr.crt
        mv server.key /etc/ssl/certs/${LOGIN}.42.fr.key
        
        # Remove useless files
        rm passphrase.txt server.csr server.key.org
        
        # Change certificate permissions
        chmod 600 /etc/ssl/certs/${LOGIN}.42.fr*
        echo "[INFO] Certificate generated: $CRT / $KEY"
    else
        echo "[INFO] Certificate $CRT / $KEY already exists, skipping."
    fi
}

__set_nginx_default()
{
    CONF="/etc/nginx/sites-available/default"
    if [ -f "$CONF" ]; then
        echo "[INFO] Updating nginx config $CONF"
        # Replace all localhost by domain
        sed -i "s|localhost|${LOGIN}.42.fr|" "$CONF"
    else
        echo "[WARN] Nginx config file not found, skipping sed."
    fi
}

__create_certificate
__set_nginx_default

echo "[INFO] Starting nginx with command: $*"
exec "$@"
