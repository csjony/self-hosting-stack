#!/usr/bin/env bash
# Runs the real playbooks (ansible/bootstrap.yml, then site.yml) over SSH against a fresh
# Ubuntu 24.04 container that has only root, and records the evidence: a Lynis audit before and after, a second run that must change
# nothing, a certificate issued and renewed by a test certificate authority, the admin's way
# in, the firewall, the effective SSH settings, an SSH audit, a backup that is deleted and
# restored, the alarm when a backup fails, a password-guessing attack that fail2ban has to
# stop, and a reboot after which all of it must still stand.
#
#   tests/converge.sh <out dir>
set -euo pipefail

out="${1:?usage: $0 <out dir>}"
mkdir -p "$out"
image=geerlingguy/docker-ubuntu2404-ansible:latest
pebble_image=ghcr.io/letsencrypt/pebble:2.10
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

docker rm -f target attacker office pebble >/dev/null 2>&1 || true
docker network rm trusted internet >/dev/null 2>&1 || true
docker network create --subnet 172.30.0.0/24 internet >/dev/null
# SSH is open only to 10.0.0.0/8, so the office and the attacker sit on a 10.x network.
docker network create --subnet 10.89.0.0/24 trusted >/dev/null

# IPv6 on, as on a real server: the Nginx sites listen on [::] too.
docker run -d --name target --privileged --cgroupns=host --network internet --ip 172.30.0.10 \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw "$image" >/dev/null
docker network connect --ip 10.89.0.10 trusted target
booted() {
  for _ in $(seq 60); do
    # "degraded" is fine: a container can't run auditd. The command fails for it, hence || true.
    state="$(docker exec target systemctl is-system-running 2>/dev/null || true)"
    [[ "$state" == running || "$state" == degraded ]] && return
    sleep 1
  done
  echo "the server didn't finish booting" >&2
  return 1
}
booted

listening() { # port on the server's loopback: a stand-in started in the background needs a moment
  docker exec target bash -c "for _ in \$(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && exit; sleep .2; done; exit 1"
}

audit() { # name
  docker exec target lynis audit system --quick --no-colors --quiet >/dev/null 2>&1 || true
  docker exec target cat /var/log/lynis-report.dat > "$out/lynis-$1.dat"
  grep '^hardening_index=' "$out/lynis-$1.dat"
}

docker exec target bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq lynis ssh-audit >/dev/null'
echo "before: $(audit before)"

# ---- A certificate authority to ask: Pebble, with www.example.com pointing at the server ----
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Pebble API CA" \
  -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=pebble" -keyout "$work/key.pem" -out "$work/req.pem" 2>/dev/null
openssl x509 -req -in "$work/req.pem" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
  -extfile <(echo 'subjectAltName=DNS:pebble') -out "$work/cert.pem" 2>/dev/null
cat > "$work/pebble.json" <<'JSON'
{"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000",
  "certificate": "/ci/cert.pem", "privateKey": "/ci/key.pem", "httpPort": 80, "tlsPort": 443}}
JSON
chmod -R a+rX "$work"
docker run -d --name pebble --network internet --ip 172.30.0.20 -v "$work:/ci:ro" \
  --add-host www.example.com:172.30.0.10 -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 "$pebble_image" -config /ci/pebble.json >/dev/null
docker cp -q "$work/ca.crt" target:/usr/local/share/ca-certificates/pebble-api.crt
docker exec target update-ca-certificates >/dev/null 2>&1

# As on a new VPS: SSH is open and the customer's key is on root, and there's nobody else.
ssh-keygen -q -t ed25519 -N '' -C office -f "$work/admin"
docker exec target bash -c 'DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server >/dev/null && systemctl start ssh && install -d -m 700 /root/.ssh'
docker cp -q "$work/admin.pub" target:/root/.ssh/authorized_keys
docker exec target chown root:root /root/.ssh/authorized_keys
ssh-keyscan -T 10 10.89.0.10 > "$work/known_hosts" 2>/dev/null

export ANSIBLE_CONFIG="$PWD/ansible/ansible.cfg" ANSIBLE_FORCE_COLOR=0 ANSIBLE_NOCOLOR=1
export ANSIBLE_PRIVATE_KEY_FILE="$work/admin" ANSIBLE_SSH_COMMON_ARGS="-o UserKnownHostsFile=$work/known_hosts"
playbook() { # file, variables
  ansible-playbook -i tests/container.yml -e @tests/server.yml -e "$2" "ansible/$1"
}
with_key="{\"certbot_email\": \"ops@example.com\", \"admin_ssh_keys\": [\"$(cat "$work/admin.pub")\"]}"

# ---- Forgetting the key must stop the run, not lock everyone out ----
if playbook bootstrap.yml '{}' > "$out/no-key.txt" 2>&1; then
  echo "a run without any admin key should have stopped" >&2
  exit 1
fi
grep -q 'you.d be locked out' "$out/no-key.txt"
docker exec target test ! -e /etc/ssh/sshd_config.d/10-hardening.conf

# ---- Root hands over to the admin, and the admin does the rest ----
playbook bootstrap.yml "$with_key" | tee "$out/bootstrap.txt"
if ! playbook site.yml "$with_key" | tee "$out/converge-1.txt"; then
  docker exec target nginx -t || true
  docker exec target journalctl -u nginx --no-pager -n 20 || true
  docker logs pebble 2>&1 | tail -20
  exit 1
fi
# Run again: a correct role changes nothing the second time.
playbook site.yml "$with_key" | tee "$out/converge-2.txt"
grep -qE 'target +: ok=[0-9]+ +changed=0 +unreachable=0 +failed=0' "$out/converge-2.txt"

echo "after: $(audit after)"

{
  echo '$ ufw status verbose'
  docker exec target ufw status verbose
  echo
  echo '$ sshd -T   # the settings sshd actually runs with'
  docker exec target sshd -T | grep -E '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|x11forwarding|allowtcpforwarding|maxauthtries|logingracetime|allowusers) '
  echo
  echo '$ fail2ban-client status sshd'
  docker exec target fail2ban-client status sshd
  echo
  echo '$ nginx -t'
  docker exec target nginx -t 2>&1
  echo
  echo '$ curl http://127.0.0.1:8081/nginx_status   # what the monitoring agent reads, on the server itself'
  docker exec target curl -sS --noproxy '*' http://127.0.0.1:8081/nginx_status
  echo
  echo "\$ nc -zv -w 3 <server> 22   # from outside the trusted network"
  nc -zv -w 3 172.30.0.10 22 2>&1 || echo "(no answer: the firewall dropped it)"
} > "$out/checks.txt" 2>&1
cat "$out/checks.txt"
grep -q 'no answer' "$out/checks.txt"

docker exec target ssh-audit --no-colors localhost > "$out/ssh-audit.txt" 2>&1 || true
tail -n 25 "$out/ssh-audit.txt"

# ---- The way in: the admin, with the key, from the office network; nobody else ----
docker run -d --name office --network trusted --ip 10.89.0.20 --entrypoint sleep "$image" 3600 >/dev/null
docker exec office bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client >/dev/null'
docker cp -q "$work/admin" office:/root/admin
docker exec office bash -c 'chown root:root /root/admin && chmod 600 /root/admin'
from_office() { # user, command
  docker exec office ssh -i /root/admin -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$1@10.89.0.10" "$2" 2>&1 | grep -v '^Authorised' || true
}
{
  echo "\$ ssh admin@<server> 'whoami; sudo -n whoami'   # from the office, with the admin's key"
  from_office admin 'whoami; sudo -n whoami'
  echo
  echo "\$ ssh root@<server>   # same key, same place"
  from_office root whoami
} > "$out/login.txt"
cat "$out/login.txt"
[[ "$(sed -n 2,3p "$out/login.txt")" == $'admin\nroot' ]]
grep -q 'Permission denied' "$out/login.txt"

# ---- The certificate: issued during the run, then renewed, and Nginx serves the new one ----
docker exec target bash -c "mkdir -p /var/www/shop && printf '<h1>Order history</h1>\n' > /var/www/shop/index.html"
docker exec -d target python3 -m http.server 3000 --bind 127.0.0.1 --directory /var/www/shop
listening 3000
curl -sk --noproxy '*' --retry 5 --retry-connrefused https://172.30.0.20:15000/roots/0 > "$work/root.pem"
served() {
  openssl s_client -connect 172.30.0.10:443 -servername www.example.com </dev/null 2>/dev/null |
    openssl x509 -noout -issuer -serial -ext subjectAltName | sed -E 's/^ +//' | grep -v 'X509v3'
}
{
  echo '$ openssl s_client -connect <server>:443 -servername www.example.com | openssl x509 -noout -issuer -serial'
  served
  echo
  echo "\$ curl --cacert test-ca.pem https://www.example.com/   # the chain is checked, not skipped"
  curl -sS --noproxy '*' --cacert "$work/root.pem" --resolve www.example.com:443:172.30.0.10 https://www.example.com/
  echo
  echo '$ certbot renew --force-renewal   # what the timer does when 30 days are left'
  docker exec target certbot renew --force-renewal --no-random-sleep-on-renew 2>&1 | grep -E 'success|fail' | sed -E 's/^ +//'
  sleep 2
  echo
  echo '$ openssl s_client ...   # Nginx reloaded by itself: a new serial number'
  served
  echo
  echo "\$ curl -k https://<server's address>/   # without naming a site"
  curl -skS --noproxy '*' https://172.30.0.10/ 2>&1 || true
} > "$out/certificate.txt"
cat "$out/certificate.txt"
grep -q 'Order history' "$out/certificate.txt"
[[ "$(grep -c '^serial=' "$out/certificate.txt")" == 2 && "$(grep '^serial=' "$out/certificate.txt" | sort -u | wc -l)" == 2 ]]

# ---- Backups: back up, lose the site, restore it, and prove it's the same ----
# A stand-in for the monitor: it writes down who called.
docker exec -d target python3 -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        open("/root/monitor.log", "a").write(self.path + "\n")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 9100), H).serve_forever()'
listening 9100
{
  run() { echo "\$ $1"; docker exec target bash -c "$1" 2>&1 | sed -E 's/^/  /'; echo; }
  run "sha256sum /var/www/shop/index.html | tee /root/site.sha256"
  run "systemctl list-timers restic-backup.timer --no-pager | head -2"
  run "systemctl start restic-backup.service && journalctl -u restic-backup.service --no-pager -o cat | grep -E 'Files:|Added to the repository|snapshot .* saved|no errors were found'"
  run "set -a; . /etc/restic/restic.env; restic snapshots --compact"
  run "rm -rf /var/www/shop   # an accident"
  run "set -a; . /etc/restic/restic.env; restic restore latest --include /var/www/shop --target / | tail -1"
  run "sha256sum -c /root/site.sha256"
} > "$out/backup.txt" 2>&1
cat "$out/backup.txt"
grep -q ': OK' "$out/backup.txt"

# ---- A backup that fails must be heard about ----
{
  run() { echo "\$ $1"; docker exec target bash -c "$1" 2>&1 | sed -E 's/^/  /'; echo; }
  run "cat /root/monitor.log   # what the monitor heard after the good backup"
  run "mv /etc/restic/password /etc/restic/password.gone   # break it: the key is missing"
  run "systemctl start restic-backup.service; systemctl is-failed restic-backup.service"
  run "tail -n 1 /root/monitor.log   # and now"
  docker exec target mv /etc/restic/password.gone /etc/restic/password
} > "$out/backup-alarm.txt" 2>&1
cat "$out/backup-alarm.txt"
docker exec target tail -n 1 /root/monitor.log | grep -qx '/ping/ci/fail'
docker exec target systemctl start restic-backup.service

# ---- An attack: guess at SSH from inside the trusted network until fail2ban steps in ----
docker run -d --name attacker --network trusted --ip 10.89.0.66 --entrypoint sleep "$image" 900 >/dev/null
docker exec attacker bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client >/dev/null'
{
  echo "attacker 10.89.0.66 -> server 10.89.0.10, port 22"
  start=$(date +%s)
  for user in root admin oracle ubuntu test postgres deploy git; do
    t=$(( $(date +%s) - start ))
    result=$(docker exec attacker ssh -o BatchMode=yes -o ConnectTimeout=4 -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null "$user@10.89.0.10" true 2>&1 | grep -vE '^Warning|^Authorised' | tail -1 || true)
    printf '%3ss  ssh %-9s %s\n' "$t" "$user" "${result:-no answer}"
    sleep 1
  done
  echo
  echo '$ fail2ban-client status sshd'
  docker exec target fail2ban-client status sshd
} > "$out/attack.txt" 2>&1
cat "$out/attack.txt"
grep -q '10.89.0.66' <(sed -n '/Banned IP list/p' "$out/attack.txt")

# ---- A reboot: everything has to come back by itself ----
docker restart target >/dev/null
booted
{
  echo '$ reboot'
  echo
  echo '$ systemctl is-active ufw fail2ban nginx ssh.socket restic-backup.timer certbot.timer'
  docker exec target bash -c 'for u in ufw fail2ban nginx ssh.socket restic-backup.timer certbot.timer; do printf "%-20s %s\n" "$u" "$(systemctl is-active "$u")"; done'
  echo
  echo '$ ufw status | head -1'
  docker exec target ufw status | head -1
  echo
  echo "\$ ssh admin@<server> whoami   # from the office"
  from_office admin whoami
  echo
  echo "\$ nc -zv -w 3 <server> 22   # from outside the trusted network"
  nc -zv -w 3 172.30.0.10 22 2>&1 || echo "(no answer: the firewall dropped it)"
  echo
  echo "\$ ssh root@<server>   # the attacker, still banned"
  docker exec attacker ssh -o BatchMode=yes -o ConnectTimeout=4 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR root@10.89.0.10 true 2>&1 | tail -1 || true
} > "$out/reboot.txt" 2>&1
cat "$out/reboot.txt"
[[ "$(grep -cE '^[a-z0-9.-]+ +active$' "$out/reboot.txt")" == 6 ]]
grep -q '^Status: active' "$out/reboot.txt"
grep -qx 'admin' "$out/reboot.txt"
grep -q 'no answer' "$out/reboot.txt"
docker rm -f attacker office pebble >/dev/null
