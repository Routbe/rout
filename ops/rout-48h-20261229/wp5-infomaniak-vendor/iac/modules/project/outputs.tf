# ROUT / Delplanche
output "project_name" { value = var.project_name }
output "role" { value = var.role }
output "node_names" { value = [for n in var.nodes : n.name] }
