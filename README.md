# Disabling Unnecessary Service Account Token Mounting in ROSA — End to End

This repo documents, step by step, disabling unnecessary automatic service account token mounting across workloads in a Red Hat OpenShift Service on AWS (ROSA) cluster — identifying which workloads need it, which don't, and enforcing it going forward.

## Status

This is a work in progress, documented as each part is completed and verified.

- [x] **Part 1: Get Kubernetes API audit logs flowing to Amazon CloudWatch** — done, documented below.
- [x] **Part 2: Identify and disable unnecessary service account token mounts**, using the audit data from Part 1 to confirm which service accounts actually use their token — done, documented below.
- [ ] **Part 3: Enforce it going forward with Red Hat Advanced Cluster Security (ACS)**, so new workloads are checked automatically instead of relying on one-time cleanup.

---

## Prerequisites

- Kubernetes API audit logs for the cluster are already being forwarded to Amazon CloudWatch, by following the official ROSA documentation for audit log forwarding.

## Verify logs are arriving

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

## Example: finding service account API activity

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

---

## Part 2: Identify and disable unnecessary service account token mounts

This uses the audit pipeline from Part 1 to decide which service accounts actually need their token.

### 1. Find every service account with a mounted token, and check whether each one is actually used

This finds every pod with a mounted token across your workload namespaces, then checks each distinct namespace/service-account pair against the audit log for real API activity:

```bash
cat <<'SCRIPT' > check-sa-usage.sh
#!/usr/bin/env bash
set -euo pipefail

LOG_GROUP="$1"   # e.g. ocm-production-<internal-cluster-id>-<cluster-name>

printf "%-25s %-25s %s\n" "NAMESPACE" "SERVICE_ACCOUNT" "API_CALLS_FOUND"

oc get pods -A -o json | jq -r '
  .items[] |
  select(.metadata.namespace | test("^(openshift-|kube-|redhat-)") | not) |
  select([.spec.volumes[]?.name] | any(startswith("kube-api-access"))) |
  [.metadata.namespace, .spec.serviceAccountName] |
  @tsv' | sort -u | while IFS=$'\t' read -r ns sa; do
    count=$(aws logs filter-log-events \
      --log-group-name "$LOG_GROUP" \
      --filter-pattern "\"system:serviceaccount:${ns}:${sa}\"" \
      --output json | jq '.events | length')
    printf "%-25s %-25s %s\n" "$ns" "$sa" "$count"
done
SCRIPT
chmod +x check-sa-usage.sh

./check-sa-usage.sh "ocm-production-<internal-cluster-id>-<cluster-name>"
```

Real output from this cluster:

```
NAMESPACE                 SERVICE_ACCOUNT           API_CALLS_FOUND
token-audit-demo          legacy-batch-sa           0
token-audit-demo          metrics-reader            6
```

`legacy-batch-sa` has a mounted token and has never called the API — a candidate for disabling. `metrics-reader` has real activity and should be left alone.

### 2. Disable the mount on anything confirmed unused

```bash
oc patch serviceaccount legacy-batch-sa -n token-audit-demo -p '{"automountServiceAccountToken": false}'
```

This only affects pods created from this point forward. Roll the workload to pick up the change:

```bash
oc rollout restart deployment/legacy-batch-job -n token-audit-demo
```

### 3. Verify

```bash
oc get pod <new-pod-name> -n token-audit-demo -o jsonpath='{range .spec.volumes[*]}{.name}{"\n"}{end}'
```

An empty result confirms the token is no longer mounted. Re-run the script from step 1 periodically to catch anything newly deployed, and confirm the service accounts you left alone still show up with real activity.
