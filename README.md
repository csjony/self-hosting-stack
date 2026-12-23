# self-hosting-stack

A small self-hosted setup, written as code from the hypervisor up: **Proxmox VE** virtual machines on **KVM/QEMU**, **Nginx** as the reverse proxy with **Let's Encrypt** certificates from **Certbot**, **Cloudflare** in front (DNS, proxy, TLS settings and a tunnel), and **Datadog** for metrics and logs.

> Portfolio project, built with AI-assisted engineering. Every value here (addresses, domains, ids) is an example.

**[See it run](https://csjony.github.io/self-hosting-stack/)**: CI applies the real Ansible roles to a fresh Ubuntu 24.04 server (a systemd container), audits it with Lynis before and after, and runs the roles a second time to prove they change nothing. It renders the Nginx config, scans its TLS with testssl.sh (grade A+, every known TLS attack checked), and sends real requests: the HTTPS redirect, security headers, the rate limit, the JSON access log and a forged client IP being ignored.

## What it shows

- **Proxmox VE / KVM.** `scripts/make-cloudinit-template.sh` turns an Ubuntu cloud image into a VM template with `qm` (q35, VirtIO SCSI, QEMU guest agent). Terraform (`bpg/proxmox`) clones it into the web, app and database VMs with static addresses and SSH keys through cloud-init. `scripts/backup-vms.sh` takes nightly `vzdump` snapshots of tagged VMs and keeps the last N.
- **Cloudflare.** Terraform sets proxied DNS records, Full (strict) TLS, HTTPS-only and TLS 1.2+ on the zone, and a Cloudflare Tunnel that publishes internal tools with no open ports. The web host's firewall accepts HTTP(S) only from Cloudflare's published ranges, so nobody can go around the proxy.
- **Nginx.** One template per site: HTTP to HTTPS redirect, HTTP/2, HSTS and security headers, per-IP rate limits, WebSocket upgrades, keep-alive upstreams, JSON access logs, real client IPs from Cloudflare, and a local-only status page for monitoring.
- **SSL with Certbot.** Certificates through the HTTP-01 webroot. Nginx starts on a self-signed placeholder, switches once the certificate exists, and reloads after each automatic renewal.
- **Hardening.** Ansible's `base` role: key-only SSH with no root login, no forwarding and short timeouts (checked with `sshd -t` before it's applied), UFW deny-by-default with SSH only from trusted networks, fail2ban reading the systemd journal (Ubuntu 24.04 has no auth.log), automatic security updates.
- **TLS that grades A+.** Mozilla's intermediate profile: TLS 1.2 and 1.3 only, AEAD ciphers with forward secrecy, HSTS, and security headers including a Permissions-Policy.
- **Proven on a real server.** CI converges a fresh Ubuntu container with the roles, checks the result (firewall, effective SSH settings, fail2ban, `nginx -t`, an SSH audit, and that SSH from an untrusted network gets no answer), and fails if a second run changes anything.
- **Datadog.** The agent with host metrics, the Nginx integration and Nginx log collection, its API key kept in Ansible Vault.
- **Checked in CI.** `terraform validate` for both modules, `ansible-lint` (production profile) and a syntax check, yamllint, ShellCheck, and `nginx -t` on both the sample config and the config the Ansible templates actually render.

## How it fits together

```
Internet ─▶ Cloudflare (DNS, proxy, WAF, TLS) ─▶ web VM: Nginx + Certbot ─▶ app VM
                         │                                                    │
                         └─ Tunnel ◀─ cloudflared on web VM (internal tools)  db VM
All VMs: Proxmox VE (KVM), hardened by Ansible, reporting to Datadog
```

## Use it

1. On the Proxmox host: `scripts/make-cloudinit-template.sh 9000 local-lvm`.
2. `terraform/proxmox`: copy `terraform.tfvars.example` to `terraform.tfvars`, set `PROXMOX_VE_API_TOKEN`, then `terraform init && terraform apply`.
3. `terraform/cloudflare`: same, with `CLOUDFLARE_API_TOKEN` scoped to this zone.
4. `ansible`: put the addresses from `terraform output addresses` in an inventory, keep `datadog_api_key` and `cloudflared_tunnel_token` in Ansible Vault, then `ansible-playbook site.yml --ask-vault-pass`.

Check everything locally:

```bash
pip install -r requirements.txt
yamllint . && (cd ansible && ansible-lint)
(cd tests && ansible-playbook render-nginx.yml) && scripts/test-nginx.sh build/nginx
shellcheck scripts/*.sh
```

## Layout

```
scripts/                 Proxmox template and backup scripts
terraform/proxmox/       KVM VMs from the cloud-init template
terraform/cloudflare/    DNS, zone TLS settings, tunnel
ansible/roles/base       SSH, firewall, fail2ban, updates, guest agent
ansible/roles/nginx      reverse proxy sites
ansible/roles/certbot    Let's Encrypt certificates and renewals
ansible/roles/datadog    agent, Nginx metrics and logs
ansible/roles/cloudflared  the tunnel service
nginx/                   a rendered example of the Nginx config
tests/                   renders the Nginx templates for `nginx -t`
```
