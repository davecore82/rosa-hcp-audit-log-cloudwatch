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

This uses the audit pipeline from Part 1 to decide, with evidence rather than guesswork, which service accounts actually need their token.

### 1. Inventory which pods have a token mounted, and which service account they use

```bash
{
  echo -e "NAMESPACE\tPOD\tSERVICE_ACCOUNT\tTOKEN_MOUNTED"
  oc get pods -A -o json | jq -r '
  .items[] |
  select(.metadata.namespace | test("^(openshift-|kube-|redhat-)") | not) |
  [.metadata.namespace, .metadata.name, .spec.serviceAccountName, ([.spec.volumes[]?.name] | any(startswith("kube-api-access")))] |
  @tsv'
} | column -t
```

Example output:

```
NAMESPACE          POD                             SERVICE_ACCOUNT  TOKEN_MOUNTED
token-audit-demo   web-frontend-8568cc6fc7-b5527   default          true
token-audit-demo   web-frontend-8568cc6fc7-zrjff   default          true
token-audit-demo   metrics-agent-67f99ffdf5-fgvbt  metrics-reader   true
```

### 2. Cross-reference each service account against real audit activity

For each service account found with a mounted token, check whether it has actually called the API:

```bash
aws logs filter-log-events \
  --log-group-name "ocm-production-<internal-cluster-id>-<cluster-name>" \
  --filter-pattern '"system:serviceaccount:<namespace>:<service-account-name>"' \
  --query 'length(events)' --output text
```

Example result from this cluster:

| Service account | API calls found | Conclusion |
|---|---|---|
| `token-audit-demo:default` | 0 | Never used — candidate for disabling |
| `token-audit-demo:metrics-reader` | 5 | Actively used — leave enabled |

### 3. Disable the mount on the confirmed-unused service account

```bash
oc patch serviceaccount default -n token-audit-demo -p '{"automountServiceAccountToken": false}'
```

This only affects pods created from this point forward. Roll the workload to pick up the change:

```bash
oc rollout restart deployment/web-frontend -n token-audit-demo
```

### 4. Verify

```bash
oc get pod <new-pod-name> -n token-audit-demo -o jsonpath='{range .spec.volumes[*]}{.name}{"\n"}{end}'
```

An empty result confirms the token is no longer mounted. Confirm the service account you left alone still works as expected, and recheck the audit log after the change to confirm no new `Forbidden` or authentication failures appear where legitimate traffic used to succeed.
