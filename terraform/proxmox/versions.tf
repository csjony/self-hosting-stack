terraform {
  required_version = ">= 1.6"
  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "~> 0.70"
    }
  }
}

provider "proxmox" {
  endpoint = var.proxmox_endpoint
  # An API token (user@realm!tokenid=secret), from PROXMOX_VE_API_TOKEN, never committed.
  insecure = var.proxmox_insecure_tls
}
