# Disabling Unnecessary Service Account Token Mounting in ROSA — End to End

This repo documents, step by step, disabling unnecessary automatic service account token mounting across workloads in a Red Hat OpenShift Service on AWS (ROSA) cluster — identifying which workloads need it, which don't, and enforcing it going forward.

## Status

This is a work in progress, documented as each part is completed and verified.

- [x] **Part 1: Get Kubernetes API audit logs flowing to Amazon CloudWatch** — done, documented below.
- [x] **Part 2: Identify and disable unnecessary service account token mounts**, using the audit data from Part 1 to confirm which service accounts actually use their token — done, documented below.
- [ ] **Part 3: Enforce it going forward with Red Hat Advanced Cluster Security (ACS)**, so new workloads are checked automatically instead of relying on one-time cleanup — cluster is connected to Central, policy configuration and testing still in progress.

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

---

## Part 3: Enforce going forward with Red Hat Advanced Cluster Security (ACS)

A one-time cleanup doesn't stay fixed on its own. This connects the ROSA cluster to RHACS so unnecessary token mounts get flagged automatically going forward, rather than relying on someone re-running the Part 2 script.

### Prerequisites

- A running RHACS Central instance (self-managed or RHACS Cloud Service), reachable from the ROSA cluster.
- `helm` CLI installed locally.

### 1. Install the RHACS operator on the ROSA cluster

```bash
cat <<'EOF' | oc apply -f -
apiVersion: v1
kind: Namespace
metadata:
  name: stackrox
---
apiVersion: operators.coreos.com/v1
kind: OperatorGroup
metadata:
  name: rhacs-operator
  namespace: stackrox
spec: {}
---
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: rhacs-operator
  namespace: stackrox
spec:
  channel: stable
  name: rhacs-operator
  source: redhat-operators
  sourceNamespace: openshift-marketplace
EOF
```

### 2. Generate a cluster init bundle from Central

```bash
CENTRAL_URL="https://<your-central-route>"

curl -sk -u "admin:<central-admin-password>" -X POST "$CENTRAL_URL/v1/cluster-init/init-bundles" \
  -H "Content-Type: application/json" \
  -d '{"name": "rosa-7xsrf-init"}' -o init-bundle-response.json

python3 -c "
import json, base64
with open('init-bundle-response.json') as f:
    d = json.load(f)
with open('helm-values-bundle.yaml', 'wb') as out:
    out.write(base64.b64decode(d['helmValuesBundle']))
"
```

`helm-values-bundle.yaml` contains the TLS certificates the secured cluster needs to authenticate to Central. Treat it as a secret.

### 3. Install the Secured Cluster services via Helm — not the operator's `SecuredCluster` CR

This is important: install via the Helm chart directly, rather than creating a `SecuredCluster` custom resource through the operator.

RHACS operator 5.0.2 added a safety check for [RHSB-2026-022 / CVE-2026-133354](https://access.redhat.com/security/vulnerabilities/RHSB-2026-022) (an OLMv0 role-aggregation privilege-escalation issue). On ROSA, this check can mark `Central`/`SecuredCluster` resources as `Tainted` and refuse to deploy anything, because the role-aggregation condition it's checking for is present on ROSA clusters by default and the cluster-wide opt-out field (`OLMConfig.spec.features.roleAggregation.disable`) isn't available on all OCP versions yet. The Helm chart installs the same workloads directly (Deployments, DaemonSets, RBAC) without going through that operator reconcile path, so it isn't affected. See [KCS 7151037](https://access.redhat.com/solutions/7151037) for background on the underlying CVE if you want to also apply the documented admission-policy mitigation for it.

```bash
helm repo add rhacs https://mirror.openshift.com/pub/rhacs/charts/
helm repo update

helm install -n stackrox stackrox-secured-cluster-services rhacs/secured-cluster-services \
  -f helm-values-bundle.yaml \
  --set clusterName=<your-cluster-name> \
  --set centralEndpoint=<your-central-route>:443
```

If pods don't schedule due to limited node capacity (common on small test clusters), scale down resource requests and/or disable Scanner V4 if you don't need image vulnerability scanning for this exercise:

```bash
helm upgrade -n stackrox stackrox-secured-cluster-services rhacs/secured-cluster-services \
  -f helm-values-bundle.yaml \
  --set clusterName=<your-cluster-name> \
  --set centralEndpoint=<your-central-route>:443 \
  --set scannerV4.disable=true \
  --set sensor.resources.requests.cpu=500m \
  --set sensor.resources.requests.memory=1Gi \
  --set sensor.resources.limits.cpu=1 \
  --set sensor.resources.limits.memory=2Gi \
  --set admissionControl.resources.requests.cpu=50m \
  --set admissionControl.resources.requests.memory=100Mi \
  --set collector.resources.requests.cpu=50m \
  --set collector.resources.requests.memory=200Mi
```

### 4. Verify the cluster is connected and healthy

```bash
curl -sk -u "admin:<central-admin-password>" "$CENTRAL_URL/v1/clusters" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for c in d.get('clusters', []):
    print(c['name'], '-', c.get('healthStatus', {}).get('overallHealthStatus', 'unknown'))
"
```

Real output from this cluster:

```
local-cluster - HEALTHY
rosa-7xsrf - HEALTHY
```
