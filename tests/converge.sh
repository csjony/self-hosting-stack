#!/usr/bin/env bash
# Converges a fresh Ubuntu 24.04 container with the Ansible roles and records the
# evidence: a Lynis audit before and after, a second run that must change nothing, the
# firewall, the effective SSH settings, fail2ban, and an SSH audit.
#
#   tests/converge.sh <out dir>
set -euo pipefail

out="${1:?usage: $0 <out dir>}"
mkdir -p "$out"
image=geerlingguy/docker-ubuntu2404-ansible:latest

docker rm -f target >/dev/null 2>&1 || true
# IPv6 on, as on a real server: the Nginx sites listen on [::] too.
docker run -d --name target --privileged --cgroupns=host \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw "$image" >/dev/null
for _ in $(seq 30); do
  docker exec target systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break
  sleep 1
done

audit() { # name
  docker exec target lynis audit system --quick --no-colors --quiet >/dev/null 2>&1 || true
  docker exec target cat /var/log/lynis-report.dat > "$out/lynis-$1.dat"
  grep '^hardening_index=' "$out/lynis-$1.dat"
}

docker exec target bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq lynis ssh-audit >/dev/null'
echo "before: $(audit before)"

export ANSIBLE_ROLES_PATH="$PWD/ansible/roles" ANSIBLE_FORCE_COLOR=0 ANSIBLE_NOCOLOR=1
if ! ansible-playbook -i tests/container.yml tests/converge.yml | tee "$out/converge-1.txt"; then
  docker exec target nginx -t || true
  docker exec target journalctl -u nginx --no-pager -n 20 || true
  exit 1
fi
# Run again: a correct role changes nothing the second time.
ansible-playbook -i tests/container.yml tests/converge.yml | tee "$out/converge-2.txt"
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
  ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' target)"
  echo "\$ nc -zv -w 3 <server> 22   # from outside the trusted network"
  nc -zv -w 3 "$ip" 22 2>&1 || echo "(no answer: the firewall dropped it)"
} > "$out/checks.txt" 2>&1
cat "$out/checks.txt"

docker exec target ssh-audit --no-colors localhost > "$out/ssh-audit.txt" 2>&1 || true
tail -n 25 "$out/ssh-audit.txt"
