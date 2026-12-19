terraform {
  required_version = ">= 1.6"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

# Reads CLOUDFLARE_API_TOKEN from the environment. Scope it to DNS edit, Zone settings
# edit and Cloudflare Tunnel edit on this zone only.
provider "cloudflare" {}
