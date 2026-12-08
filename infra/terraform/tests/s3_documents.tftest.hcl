mock_provider "aws" {
  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::helios-pay-demo-documents"
      acl = "private"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  db_password = "test-only-not-a-secret"
}

run "documents_bucket_is_private" {
  command = apply

  assert {
    condition     = !contains(["public-read", "public-read-write", "authenticated-read"], aws_s3_bucket.documents.acl)
    error_message = "Documents bucket must not use a public canned ACL."
  }

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.documents.block_public_acls,
      aws_s3_bucket_public_access_block.documents.block_public_policy,
      aws_s3_bucket_public_access_block.documents.ignore_public_acls,
      aws_s3_bucket_public_access_block.documents.restrict_public_buckets,
    ])
    error_message = "Documents bucket must block all public access."
  }

  assert {
    condition     = aws_s3_bucket_ownership_controls.documents.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "Documents bucket must disable ACLs (BucketOwnerEnforced)."
  }
}

run "documents_bucket_policy_grants_no_public_access" {
  command = apply

  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.documents_tls_only.policy).Statement :
      s.Effect == "Deny" || s.Principal != "*"
    ])
    error_message = "Documents bucket policy must not allow a wildcard principal."
  }
}
