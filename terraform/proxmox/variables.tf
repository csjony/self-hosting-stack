variable "proxmox_endpoint" {
  description = "Proxmox VE API, e.g. https://pve.example.internal:8006/"
  type        = string
}

variable "proxmox_insecure_tls" {
  description = "Allow the default self-signed certificate. Prefer a real certificate and false."
  type        = bool
  default     = false
}

variable "node_name" {
  description = "Proxmox node that runs the VMs."
  type        = string
}

variable "template_vmid" {
  description = "Template built by scripts/make-cloudinit-template.sh."
  type        = number
  default     = 9000
}

variable "datastore" {
  type    = string
  default = "local-lvm"
}

variable "ssh_public_key" {
  description = "Key for the admin user on every VM."
  type        = string
}

variable "gateway" {
  type = string
}

variable "vms" {
  description = "VMs to create. Each gets a static address on vmbr0."
  type = map(object({
    vmid      = number
    cores     = number
    memory_mb = number
    disk_gb   = number
    ipv4_cidr = string
    tags      = list(string)
  }))
  default = {
    web = { vmid = 101, cores = 2, memory_mb = 2048, disk_gb = 20, ipv4_cidr = "10.0.10.11/24", tags = ["web", "backup"] }
    app = { vmid = 102, cores = 4, memory_mb = 4096, disk_gb = 40, ipv4_cidr = "10.0.10.12/24", tags = ["app", "backup"] }
    db  = { vmid = 103, cores = 4, memory_mb = 8192, disk_gb = 80, ipv4_cidr = "10.0.10.13/24", tags = ["db", "backup"] }
  }

  validation {
    condition     = alltrue([for v in var.vms : can(cidrhost(v.ipv4_cidr, 0))])
    error_message = "Every ipv4_cidr must be an address with a prefix, like 10.0.10.11/24."
  }
}
