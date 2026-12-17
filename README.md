# Disabling Unnecessary Service Account Token Mounting in ROSA — End to End

This repo documents, step by step, disabling unnecessary automatic service account token mounting across workloads in a Red Hat OpenShift Service on AWS (ROSA) cluster — identifying which workloads need it, which don't, enforcing it going forward, and doing it with real evidence from the cluster's own audit trail rather than guesswork.

## Status

This is a work in progress, documented as each part is completed and verified.

- [x] **Part 1: Get Kubernetes API audit logs flowing to Amazon CloudWatch** — done, documented below.
- [ ] **Part 2: Identify and disable unnecessary service account token mounts**, using the audit data from Part 1 to confirm which service accounts actually use their token.
- [ ] **Part 3: Enforce it going forward with Red Hat Advanced Cluster Security (ACS)**, so new workloads are checked automatically instead of relying on one-time cleanup.

---

## Part 1: Forward Kubernetes API audit logs to CloudWatch

Before you can tell which service accounts actually need their mounted token, you need real evidence of API activity, not assumptions. This section sets that up.

On ROSA HCP, the control plane (kube-apiserver, openshift-apiserver, OAuth server) runs on infrastructure you don't have node-level access to — it's hosted separately by Red Hat. This means:

- `oc adm node-logs --role=master --path=kube-apiserver/audit.log` returns nothing on ROSA HCP, because there are no master-labeled nodes visible to the customer.
- The standard `ClusterLogForwarder` (Red Hat OpenShift Logging Operator) `audit` input, which works on self-managed OpenShift by reading local log files, can only reach **node-level `auditd`** logs on ROSA HCP worker nodes — not the actual API server audit trail.

To get real Kubernetes API audit events (who called what, with what service account, and whether it was authorized), you need the ROSA-specific, OCM-managed audit log forwarding feature documented below.

### Prerequisites

- A ROSA HCP cluster.
- AWS CLI, with credentials that have `iam:CreateRole`, `iam:CreatePolicy`, `iam:AttachRolePolicy` in the cluster's AWS account.
- `rosa` CLI, logged in (`rosa login`) with an account that has edit access to the cluster.
- The cluster's OIDC provider endpoint and AWS account ID.

### 1. Get the cluster's OIDC provider

```bash
oc get authentication.config.openshift.io cluster -o json \
  | jq -r .spec.serviceAccountIssuer \
  | sed -e "s#^https://##"
```

This returns something like:
```
oidc.op1.openshiftapps.com/<unique-id>
```

### 2. Create the IAM policy for CloudWatch Logs access

```bash
cat > cw-iam-policy.json <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "logs:PutLogEvents",
        "logs:CreateLogGroup",
        "logs:PutRetentionPolicy",
        "logs:CreateLogStream",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ],
      "Resource": "arn:aws:logs:*:*:*"
    }
  ]
}
EOF

aws iam create-policy \
  --policy-name <cluster-name>-cluster-logging-allow \
  --policy-document file://cw-iam-policy.json
```

### 3. Create the IAM role with the correct trust policy

This is the part that isn't documented anywhere else. The role must trust a **Red Hat-internal service account**, not anything of your own — the hosted control plane itself assumes this role to push audit events, using the identity `system:serviceaccount:openshift-config-managed:cloudwatch-audit-exporter`.

```bash
export ACCOUNT_ID="<your-aws-account-id>"
export ISSUER="<oidc-provider-from-step-1>"

cat > audit-log-trust-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::${ACCOUNT_ID}:oidc-provider/${ISSUER}"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "${ISSUER}:sub": "system:serviceaccount:openshift-config-managed:cloudwatch-audit-exporter"
        }
      }
    }
  ]
}
EOF

aws iam create-role \
  --role-name <cluster-name>-audit-log-cloudwatch \
  --assume-role-policy-document file://audit-log-trust-policy.json

aws iam attach-role-policy \
  --role-name <cluster-name>-audit-log-cloudwatch \
  --policy-arn arn:aws:iam::${ACCOUNT_ID}:policy/<cluster-name>-cluster-logging-allow
```

> Using a trust policy scoped to your own cluster's service accounts (for example, a custom log-collector service account) will fail with:
> `Failed to assume role: Not authorized to perform sts:AssumeRoleWithWebIdentity`
> The subject **must** be `system:serviceaccount:openshift-config-managed:cloudwatch-audit-exporter` — this is Red Hat's identity, not something you create.

### 4. Enable audit log forwarding on the cluster

```bash
rosa edit cluster -c <cluster-name> \
  --audit-log-arn arn:aws:iam::${ACCOUNT_ID}:role/<cluster-name>-audit-log-cloudwatch \
  -y
```

To disable it later:

```bash
rosa edit cluster -c <cluster-name> --audit-log-arn "" -y
```

### 5. Verify logs are arriving

Get the cluster's internal ID:

```bash
rosa describe cluster -c <cluster-name> -o json | jq -r .id
```

Logs land in a CloudWatch log group named:

```
ocm-production-<internal-cluster-id>-<cluster-name>
```

Check for it and tail real events:

```bash
aws logs describe-log-groups \
  --log-group-name-prefix "ocm-production-<internal-cluster-id>" \
  --region <region>

aws logs get-log-events \
  --log-group-name "ocm-production-<internal-cluster-id>-<cluster-name>" \
  --log-stream-name "audit" \
  --limit 5 --start-from-head \
  --region <region>
```

Each event is a standard Kubernetes audit record, for example:

```json
{
  "auditID": "...",
  "verb": "get",
  "user": {
    "username": "system:serviceaccount:my-namespace:default",
    "groups": ["system:serviceaccounts", "system:serviceaccounts:my-namespace", "system:authenticated"]
  },
  "objectRef": {"resource": "configmaps", "namespace": "my-namespace", "name": "..."},
  "responseStatus": {"code": 403},
  "annotations": {"authorization.k8s.io/decision": "forbid"}
}
```

### 6. Example: finding service account API activity

This is the primary use case for this pipeline — auditing which service accounts are actually calling the API, and with what outcome. For example, using CloudWatch Logs Insights:

```
fields @timestamp, user.username, verb, objectRef.resource, objectRef.namespace, responseStatus.code
| filter user.username like /^system:serviceaccount:/
| sort @timestamp desc
```

Or via the CLI, to scope to a specific namespace/service account:

```bash
aws logs filter-log-events \
  --log-group-name "ocm-production-<internal-cluster-id>-<cluster-name>" \
  --filter-pattern '"system:serviceaccount:my-namespace:default"' \
  --region <region>
```

A service account that never shows up in this data, despite having an auto-mounted API token, is a strong candidate for setting `automountServiceAccountToken: false`.

### Notes and caveats

- Cross-account log forwarding (sending to a CloudWatch log group in a different AWS account than the cluster's) is not supported by this feature.
- Since OpenShift 4.17.2 (and 4.16.19+ / 4.15.43+), OAuth logs are included in the audit stream by default for all managed OpenShift clusters, which noticeably increases log volume. This cannot be disabled.
- This procedure covers **Kubernetes API audit logs** specifically. Node-level (`auditd`), infrastructure, and application logs are a separate, already well-documented path using the Red Hat OpenShift Logging Operator's `ClusterLogForwarder` with a `cloudwatch` output — see [Forward to Amazon CloudWatch from STS-enabled clusters](https://docs.redhat.com/en/documentation/red_hat_openshift_logging/6.7/integrate-forwarding_to_amazon_cloudwatch_sts) in the official docs. That path is unrelated to the one in this repo and uses a different, self-managed IAM role trusted by your own cluster's service account.
