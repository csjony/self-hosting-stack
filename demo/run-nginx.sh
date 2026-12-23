#!/usr/bin/env bash
# Runs the Nginx config that the Ansible role renders (tests/render-nginx.yml), with a
# self-signed certificate in place of Let's Encrypt and a tiny local app as the upstream,
# then sends real requests to it and writes what happened to a transcript.
#
#   sudo demo/run-nginx.sh <rendered config dir> <transcript file>
set -euo pipefail

src="$(cd "${1:?usage: $0 <config dir> <transcript>}" && pwd)"
out="$2"
prefix="$(mktemp -d)"
mkdir -p "$prefix"/{conf.d,sites,certs,logs,acme}
# A throwaway certificate authority and a certificate for the sites, in place of Let's
# Encrypt, so a TLS scanner can trust the chain and grade the server's own settings.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Demo CA" \
  -keyout "$prefix/certs/ca.key" -out "$prefix/certs/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=www.example.com" \
  -keyout "$prefix/certs/key.pem" -out "$prefix/certs/site.csr" 2>/dev/null
openssl x509 -req -in "$prefix/certs/site.csr" -CA "$prefix/certs/ca.pem" -CAkey "$prefix/certs/ca.key" \
  -CAcreateserial -days 1 -out "$prefix/certs/leaf.pem" \
  -extfile <(printf 'subjectAltName=DNS:www.example.com,DNS:app.example.com\nextendedKeyUsage=serverAuth\n') 2>/dev/null
cat "$prefix/certs/leaf.pem" "$prefix/certs/ca.pem" > "$prefix/certs/cert.pem"

# The upstream app: answers every request with a short JSON body.
python3 -c '
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"app": "ok", "path": self.path}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_HEAD(self):
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 3000), H).serve_forever()
' &
app_pid=$!
trap 'kill "$app_pid" 2>/dev/null || true; [[ -f "$prefix/nginx.pid" ]] && kill "$(cat "$prefix/nginx.pid")" 2>/dev/null || true' EXIT

for f in "$src"/conf.d/*.conf "$src"/sites/*.conf; do
  sed -E \
    -e "s#/etc/letsencrypt/live/[^/]+/fullchain.pem#$prefix/certs/cert.pem#" \
    -e "s#/etc/letsencrypt/live/[^/]+/privkey.pem#$prefix/certs/key.pem#" \
    -e "s#/etc/ssl/certs/ssl-cert-snakeoil.pem#$prefix/certs/cert.pem#" \
    -e "s#/etc/ssl/private/ssl-cert-snakeoil.key#$prefix/certs/key.pem#" \
    -e "s#/var/log/nginx/#$prefix/logs/#" \
    -e "s#/var/www/acme#$prefix/acme#" \
    -e "s#10\.0\.10\.12:[0-9]+#127.0.0.1:3000#" \
    -e '/listen \[::\]/d' \
    -e 's/listen 443 /listen 8443 /; s/listen 443;/listen 8443;/; s/listen 80;/listen 8080;/; s/listen 80 /listen 8080 /' \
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

nginx -p "$prefix" -c "$prefix/nginx.conf"
sleep 1

# The server listens on 8080 and 8443 so nothing else on the machine gets in the way;
# --connect-to keeps the real names and ports in every request and redirect.
site=(--noproxy '*' --connect-to www.example.com:80:127.0.0.1:8080 --connect-to www.example.com:443:127.0.0.1:8443 -k -s)
{
  echo "\$ nginx -v"
  nginx -v 2>&1
  echo
  echo "\$ curl -I http://www.example.com/pricing?plan=pro"
  curl "${site[@]}" -I "http://www.example.com/pricing?plan=pro" | tr -d '\r' | grep -iE '^(HTTP|location)'
  echo
  echo "\$ curl -I https://www.example.com/"
  curl "${site[@]}" -I "https://www.example.com/" | tr -d '\r' | grep -iE '^(HTTP|server|strict|x-content|x-frame|referrer)'
  echo
  echo "\$ curl https://www.example.com/hello"
  curl "${site[@]}" "https://www.example.com/hello"
  echo
  echo
  echo "\$ curl https://www.example.com/ -H 'CF-Connecting-IP: 203.0.113.50'   # forged, not from Cloudflare"
  curl "${site[@]}" -o /dev/null -w '%{http_code}\n' "https://www.example.com/" -H 'CF-Connecting-IP: 203.0.113.50'
  echo "access log line:"
  tail -n 1 "$prefix/logs/www.example.com.access.log"
  echo
  echo "\$ for i in \$(seq 60); do curl https://www.example.com/; done   # 60 requests at once"
  codes="$(for _ in $(seq 60); do curl "${site[@]}" -o /dev/null -w '%{http_code}\n' "https://www.example.com/" & done; wait)"
  echo "$codes" | sort | uniq -c | sed -E 's/^ +//; s/^([0-9]+) ([0-9]+)/\2: \1 requests/'
  echo
  echo "\$ curl https://www.example.com/nginx_status   # from the server itself; anyone else gets 403"
  curl -s --noproxy '*' --connect-to www.example.com:443:127.0.0.1:8443 -k "https://www.example.com/nginx_status"
} > "$out" 2>&1

cat "$out"

# With TESTSSL_JSON set, also scan the HTTPS site the way an outside TLS checker would.
if [[ -n "${TESTSSL_JSON:-}" ]]; then
  rm -f "$TESTSSL_JSON"
  testssl --quiet --color 0 --warnings off --ip 127.0.0.1 --add-ca "$prefix/certs/ca.pem" \
    --jsonfile-pretty "$TESTSSL_JSON" https://www.example.com:8443/ > "${TESTSSL_JSON%.json}.txt" 2>&1 || true
  grep -E 'Overall Grade|Grade cap' "${TESTSSL_JSON%.json}.txt" || true
fi
