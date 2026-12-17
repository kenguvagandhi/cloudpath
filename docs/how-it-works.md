# How cloudpath works

```mermaid
flowchart LR
  A[".tf and .yaml files"] --> B["Parsers"]
  B --> C["Graph builder<br/>(IAM + RBAC evaluation)"]
  S["Checkov / Trivy<br/>(optional)"] --> F["Findings"]
  C --> F
  C --> G["Graph"]
  G --> P["Path search + scoring"]
  F --> P
  P --> X["Explanations<br/>(templates, or AI)"]
  P --> Y["Fixes<br/>(validated by re-scanning)"]
  X --> R["HTML / Markdown / SARIF / JSON"]
  Y --> R
```

1. **Parse** (`parsers/`). Terraform is read with `python-hcl2`, so no `terraform` binary or cloud credentials are needed. Policies written as `jsonencode(...)`, heredoc JSON or `aws_iam_policy_document` are all understood. Kubernetes YAML is read document by document.
2. **Build the graph** (`graph/build.py`). Nodes are things: the internet, firewall rules, servers, apps, identities, roles, data. An edge `A → B` means "whoever controls A can reach or act as B". Edges come from real evaluation:
   - AWS IAM (`graph/aws_iam.py`): wildcard actions, Allow/Deny, resource ARNs, managed policies, trust policies, and known privilege-escalation combinations such as `iam:PassRole` + `lambda:CreateFunction`.
   - Kubernetes RBAC (`graph/k8s_rbac.py`): service accounts, (Cluster)Roles and bindings, and IRSA links from service accounts to AWS roles.
   - Exposure: security groups open to `0.0.0.0/0`, public IPs, LoadBalancer/NodePort services, Ingresses, public bucket policies and ACLs (respecting Block Public Access).
3. **Find paths** (`graph/paths.py`). For every valuable target (a "sink"), cloudpath walks every simple path from the internet and keeps the best one per distinct route. Score = (product of each step's likelihood) × (target value).
4. **Explain** (`rules/attack_paths.yaml`). The first matching pattern names the path and gives a plain-English summary, impact and lesson. Each step gets its own sentence. With the AI assistant connected, the wording is tailored to your files.
5. **Fix** (`remediate/fixes.py`). For each pattern, cloudpath knows the smallest change that breaks the chain (for example require IMDSv2, remove `iam:PassRole`, or turn on Block Public Access). Every fix is applied to a temporary copy and re-scanned. It is offered only if the path disappears and no new finding appears.

## Modelling choices

- cloudpath reports **realistic** paths: a server that requires IMDSv2 doesn't leak its keys through SSRF, so that edge isn't drawn.
- A path that passes through another valuable target is skipped; the shorter path to that target is reported instead.
- Paths start at the internet. Problems that aren't reachable from the internet are still listed as findings.

## Adding a new attack-path pattern

See [CONTRIBUTING.md](../CONTRIBUTING.md).
