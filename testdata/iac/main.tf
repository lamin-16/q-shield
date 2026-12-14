resource "aws_kms_key" "signing" {
  customer_master_key_spec = "ECC_NIST_P256"
}
