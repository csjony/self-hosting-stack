variable "account_id" {
  type = string
}

variable "zone_id" {
  type = string
}

variable "domain" {
  description = "The zone's domain, e.g. example.com."
  type        = string
}

variable "origin_ipv4" {
  description = "Public address of the Nginx host, for proxied records. Leave empty to use only the tunnel."
  type        = string
  default     = ""
}

variable "public_hostnames" {
  description = "Hostnames served through Nginx on the origin, behind Cloudflare's proxy."
  type        = list(string)
  default     = ["www", "app"]
}

variable "tunnel_hostnames" {
  description = "Internal services published only through the Cloudflare Tunnel (no open ports)."
  type        = map(string)
  default = {
    "status" = "http://localhost:3001"
  }
}
