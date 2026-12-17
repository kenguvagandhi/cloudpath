# cloudpath demo: a deliberately insecure setup

**Do not deploy these files.** They contain planted security mistakes so you can see what cloudpath finds.

It's a small online shop:

- `terraform/storage.tf`: S3 buckets for customer data, exports and logs
- `terraform/compute.tf`: a public web server (EC2) and its permissions
- `terraform/eks_iam.tf`: AWS permissions for the shop's Kubernetes apps
- `kubernetes/`: the apps running in Kubernetes

Run `cloudpath scan .` in this folder, then `cloudpath fix .` to repair it.
