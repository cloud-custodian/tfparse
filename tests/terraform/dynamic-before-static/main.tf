variable "ports" {
  type    = list(number)
  default = [80, 443]
}

resource "aws_launch_template" "this" {
  dynamic "metadata_options" {
    for_each = [{ tokens = "required" }]

    content {
      http_tokens = metadata_options.value.tokens
    }
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_security_group" "this" {
  dynamic "ingress" {
    for_each = var.ports

    content {
      from_port = ingress.value

      dynamic "nested" {
        for_each = ["a", "b"]

        content {
          value = nested.value
        }
      }

      static {
        value = ingress.value
      }
    }
  }

  egress {
    from_port = 0
  }
}
