output "addresses" {
  description = "Static address of each VM, for the Ansible inventory."
  value       = { for name, vm in var.vms : name => split("/", vm.ipv4_cidr)[0] }
}
