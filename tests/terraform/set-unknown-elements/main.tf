variable "existing" {
  default = null
}

variable "region" {
  type = string
}

variable "size" {
  type = number
}

variable "enabled" {
  type = bool
}

resource "google_kms_key_ring" "regional" {
  for_each = var.existing == null ? toset([var.region]) : toset([])
  name     = "regional"
  location = each.key
}

resource "google_kms_key_ring" "multi" {
  for_each = var.existing == null ? toset([var.region, "global"]) : toset([])
  name     = "multi"
  location = each.key
}

resource "terraform_data" "number" {
  input = var.existing == null ? toset([var.size, 1]) : toset([])
}

resource "terraform_data" "bool" {
  input = var.existing == null ? toset([var.enabled, true]) : toset([])
}

resource "terraform_data" "null" {
  input = var.existing == null ? toset([null, "a"]) : toset([])
}

resource "terraform_data" "nested" {
  input = {
    list = ["a", toset(["b"])]
    set  = toset(["d", "c"])
  }
}

locals {
  zones   = toset(["a", "b"])
  labels  = { zones = local.zones }
  names   = [sensitive("secret"), var.region]
  partial = { zones = local.zones, region = var.region }
}

resource "terraform_data" "intersection" {
  input = setintersection(local.zones, [var.region])
}

resource "terraform_data" "merged" {
  input = merge(local.labels, { region = var.region })
}

resource "terraform_data" "sensitive_element" {
  input = toset(local.names)
}

resource "terraform_data" "sensitive_set" {
  input = sensitive(local.partial)
}
