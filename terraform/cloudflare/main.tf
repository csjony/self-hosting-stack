# Proxied DNS records for the public sites. Traffic reaches the origin through Cloudflare,
# and the origin firewall only allows Cloudflare's ranges (see ansible/roles/base).
resource "cloudflare_dns_record" "public" {
  for_each = var.origin_ipv4 == "" ? toset([]) : toset(var.public_hostnames)

  zone_id = var.zone_id
  name    = "${each.value}.${var.domain}"
  type    = "A"
  content = var.origin_ipv4
  proxied = true
  ttl     = 1
}

# Full (strict): Cloudflare to origin is HTTPS with a valid certificate (Certbot on Nginx).
resource "cloudflare_zone_setting" "ssl" {
  zone_id    = var.zone_id
  setting_id = "ssl"
  value      = "strict"
}

resource "cloudflare_zone_setting" "always_https" {
  zone_id    = var.zone_id
  setting_id = "always_use_https"
  value      = "on"
}

resource "cloudflare_zone_setting" "min_tls" {
  zone_id    = var.zone_id
  setting_id = "min_tls_version"
  value      = "1.2"
}

# A tunnel for internal tools: cloudflared on the host dials out, so nothing listens publicly.
resource "random_bytes" "tunnel_secret" {
  length = 32
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "internal" {
  account_id    = var.account_id
  name          = "internal-tools"
  config_src    = "cloudflare"
  tunnel_secret = random_bytes.tunnel_secret.base64
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "internal" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.internal.id

  config = {
    ingress = concat(
      [for host, service in var.tunnel_hostnames : { hostname = "${host}.${var.domain}", service = service }],
      [{ service = "http_status:404" }]
    )
  }
}

resource "cloudflare_dns_record" "tunnel" {
  for_each = var.tunnel_hostnames

  zone_id = var.zone_id
  name    = "${each.key}.${var.domain}"
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.internal.id}.cfargotunnel.com"
  proxied = true
  ttl     = 1
}
