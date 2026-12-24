#!/bin/sh
# Copies a certificate of Let's Encrypt to certs/, now and after each renewal:
#
#   certbot certonly --standalone -d dns.example.com --deploy-hook /path/to/routedns-rs/deploy/copy-certs.sh
#
# The server notices the new files by itself.
set -eu
cd "$(dirname "$0")/../certs"
for file in privkey.pem fullchain.pem; do
  # The container runs as this user, and can't read files of root.
  install -o 1000 -g 1000 -m 600 "$RENEWED_LINEAGE/$file" "$file.new"
  mv "$file.new" "$file"
done
