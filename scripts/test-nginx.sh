#!/usr/bin/env bash
# Checks Nginx configs with `nginx -t`: builds a throwaway prefix with a self-signed
# certificate standing in for Let's Encrypt and the snakeoil files.
#
#   scripts/test-nginx.sh <dir with conf.d/ and sites/> [nginx binary]
set -euo pipefail

src="$(cd "${1:?usage: $0 <config dir> [nginx]}" && pwd)"
nginx_bin="${2:-nginx}"
prefix="$(mktemp -d)"
trap 'rm -rf -- "$prefix"' EXIT

mkdir -p "$prefix"/{conf.d,sites,certs,logs,acme}
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=test" \
  -keyout "$prefix/certs/key.pem" -out "$prefix/certs/cert.pem" 2>/dev/null

# Some CI containers have no IPv6; drop [::] listeners there so the test still binds.
drop_ipv6='/^$/!b'
[[ -e /proc/net/if_inet6 ]] || drop_ipv6='/listen \[::\]/d'

# Point certificate, log and webroot paths at the throwaway prefix.
for f in "$src"/conf.d/*.conf "$src"/sites/*.conf; do
  sed -E \
    -e "s#/etc/letsencrypt/live/[^/]+/fullchain.pem#$prefix/certs/cert.pem#" \
    -e "s#/etc/letsencrypt/live/[^/]+/privkey.pem#$prefix/certs/key.pem#" \
    -e "s#/etc/ssl/certs/ssl-cert-snakeoil.pem#$prefix/certs/cert.pem#" \
    -e "s#/etc/ssl/private/ssl-cert-snakeoil.key#$prefix/certs/key.pem#" \
    -e "s#/var/log/nginx/#$prefix/logs/#" \
    -e "s#/var/www/acme#$prefix/acme#" \
    -e "$drop_ipv6" \
    "$f" > "$prefix/$(basename "$(dirname "$f")")/$(basename "$f")"
done

cat > "$prefix/nginx.conf" <<CONF
pid $prefix/nginx.pid;
error_log $prefix/logs/error.log;
events {}
http {
    access_log $prefix/logs/access.log;
    client_body_temp_path $prefix/tmp_body;
    proxy_temp_path $prefix/tmp_proxy;
    include $prefix/conf.d/*.conf;
    include $prefix/sites/*.conf;
}
CONF

"$nginx_bin" -t -p "$prefix" -c "$prefix/nginx.conf"
