<div align="center">

# Self-hosting stack

**Servers as code from the hypervisor up: Proxmox VMs from Terraform, hardened by Ansible, Nginx with Let's Encrypt behind Cloudflare, audited on every push.**

<p><a href="https://csjony.github.io/self-hosting-stack/"><img alt="See it run" src="https://img.shields.io/badge/See%20it%20run-audited%20in%20CI-1e293b?style=for-the-badge"></a></p>

<p><a href="https://github.com/csjony/self-hosting-stack/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/csjony/self-hosting-stack/actions/workflows/ci.yml/badge.svg"></a>
<a href="https://github.com/csjony/self-hosting-stack/actions/workflows/pages.yml"><img alt="Demo site build" src="https://github.com/csjony/self-hosting-stack/actions/workflows/pages.yml/badge.svg"></a><br>
<img alt="Ansible" src="https://img.shields.io/badge/Ansible-EE0000?style=flat-square&logo=ansible&logoColor=white">
<img alt="Terraform" src="https://img.shields.io/badge/Terraform-844FBA?style=flat-square&logo=terraform&logoColor=white">
<img alt="Proxmox VE" src="https://img.shields.io/badge/Proxmox%20VE-E57000?style=flat-square&logo=proxmox&logoColor=white">
<img alt="Nginx" src="https://img.shields.io/badge/Nginx-009639?style=flat-square&logo=nginx&logoColor=white">
<img alt="Cloudflare" src="https://img.shields.io/badge/Cloudflare-F38020?style=flat-square&logo=cloudflare&logoColor=white">
<img alt="Lynis" src="https://img.shields.io/badge/Lynis-1F2937?style=flat-square">
<img alt="testssl.sh" src="https://img.shields.io/badge/testssl.sh-1F2937?style=flat-square">
<img alt="license MIT" src="https://img.shields.io/badge/license%20MIT-64748b?style=flat-square"></p>

</div>

> Portfolio project, built with AI-assisted engineering. I designed it, reviewed every file and can walk through any part of it. Every value here (addresses, domains, ids) is an example.

![Self-hosting stack walkthrough: the scorecard, the hardened server, the TLS scan and real requests](docs/walkthrough.gif)

On every push CI applies the real Ansible roles to a fresh Ubuntu 24.04 server, audits it with Lynis before and after, runs the roles again to prove they change nothing, checks SSH with ssh-audit, and scans the Nginx TLS setup with testssl.sh.

## For reviewers

**What it shows, in 30 seconds**

- Hardening you can verify: keys-only SSH with modern algorithms only, a default-deny firewall, fail2ban and automatic security updates, with before-and-after Lynis scores.
- Idempotent Ansible that passes ansible-lint's production profile; a second run must report zero changes.
- Nginx with TLS 1.2 and 1.3 only, HSTS and security headers, real client IPs only from Cloudflare's ranges, rate limits and JSON access logs.
- Terraform for Proxmox VMs from a cloud-init template and for Cloudflare DNS, TLS settings and a tunnel.

**Code worth reading**

| File | Why |
| --- | --- |
| [`ansible/roles/base/tasks/main.yml`](ansible/roles/base/tasks/main.yml) | SSH, firewall, fail2ban and updates |
| [`ansible/roles/nginx/templates/hardening.conf.j2`](ansible/roles/nginx/templates/hardening.conf.j2) | TLS, headers and rate limits |
| [`ansible/roles/nginx/templates/cloudflare-realip.conf.j2`](ansible/roles/nginx/templates/cloudflare-realip.conf.j2) | Trusting client IPs only from Cloudflare |
| [`tests/converge.sh`](tests/converge.sh) | The CI run: harden, audit, run again, check |
| [`terraform/proxmox/main.tf`](terraform/proxmox/main.tf) | VMs from a cloud-init template |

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
