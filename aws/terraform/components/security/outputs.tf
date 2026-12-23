output "kms_key_arn" {
  description = "Key of the environment."
  value       = module.key.key_arn
}

output "kms_key_alias_name" {
  description = "Alias of the key."
  value       = module.key.alias_name
}
