# Disabling Unnecessary Service Account Token Mounting in ROSA — End to End

This repo documents, step by step, disabling unnecessary automatic service account token mounting across workloads in a Red Hat OpenShift Service on AWS (ROSA) cluster — identifying which workloads need it, which don't, and enforcing it going forward.

## Status

This is a work in progress, documented as each part is completed and verified.

- [x] **Part 1: Get Kubernetes API audit logs flowing to Amazon CloudWatch** — done, documented below.
- [x] **Part 2: Identify and disable unnecessary service account token mounts**, using the audit data from Part 1 to confirm which service accounts actually use their token — done, documented below.
- [x] **Part 3: Evaluate Red Hat Advanced Cluster Security (ACS) for this** — done. Conclusion: ACS can audit the pod side of this, but can't check or enforce the ServiceAccount's own configuration — see below.
- [x] **Part 4: Enforce the ServiceAccount-level fix going forward with Red Hat Advanced Cluster Management (ACM)** — done, documented below.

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

## Part 3: Evaluate Red Hat Advanced Cluster Security (ACS) for ongoing detection

A one-time cleanup doesn't stay fixed on its own, so this connects the ROSA cluster to RHACS to see whether it can flag unnecessary token mounts automatically going forward, instead of relying on someone re-running the Part 2 script by hand. As the Conclusion at the end of this section shows, the answer is partial: ACS does continuously flag pods with a mounted `default`-SA token, but it can't see a fix applied only at the ServiceAccount level, and it misses anything using a different ServiceAccount name entirely — so it doesn't fully replace Part 2 on its own.

### Prerequisites

- The ROSA cluster is already connected to RHACS as a Secured Cluster, reachable from Central. (See [CAVEATS.md](CAVEATS.md) for why this should be done via the `secured-cluster-services` Helm chart rather than the operator's `SecuredCluster` custom resource.)

### 1. Confirm the built-in policy for this is enabled

RHACS ships a default policy that already does what Part 2 did manually: flag any pod that mounts a service account token it probably doesn't need.

```bash
CENTRAL_URL="https://<your-central-route>"

curl -sk -u "admin:<central-admin-password>" "$CENTRAL_URL/v1/policies?query=Policy%3APod+Service+Account+Token+Automatically+Mounted" | python3 -m json.tool
```

Real output from this Central:

```json
{
    "policies": [
        {
            "id": "fb8f8732-c31d-496b-8fb1-d5abe6056e27",
            "name": "Pod Service Account Token Automatically Mounted",
            "severity": "MEDIUM_SEVERITY",
            "disabled": false,
            "lifecycleStages": ["DEPLOY"],
            "isDefault": true
        }
    ]
}
```

Before relying on this policy, read [CAVEATS.md](CAVEATS.md) — its default criteria has two real gaps that affect which workloads it actually catches.

### 2. Check current violations

In Central, go to **Violations** → **User Workloads** tab. It's filterable by policy name, cluster, namespace, etc.

Real results from this cluster at time of writing:

| Policy | Entity | Type | Enforced | Severity | Lifecycle | Time |
|---|---|---|---|---|---|---|
| Pod Service Account Token Automatically Mounted | `case5-default-sa-actually-used` in `rosa-7xsrf/acs-policy-test` | Deployment | No | Medium | Deploy | Dec 18, 2026, 1:37:46 a.m. EST |
| Pod Service Account Token Automatically Mounted | `case2-sa-level-only` in `rosa-7xsrf/acs-policy-test` | Deployment | No | Medium | Deploy | Dec 18, 2026, 1:26:32 a.m. EST |
| Pod Service Account Token Automatically Mounted | `case1-truly-mounted` in `rosa-7xsrf/acs-policy-test` | Deployment | No | Medium | Deploy | Dec 18, 2026, 1:26:32 a.m. EST |
| Pod Service Account Token Automatically Mounted | `web-frontend` in `rosa-7xsrf/token-audit-demo` | Deployment | No | Medium | Deploy | Dec 18, 2026, 1:03:09 a.m. EST |

`Enforced: No` across the board confirms audit-only mode, matching the policy's `enforcementActions: []`.

The `web-frontend` row is the one to pay attention to — not a deliberate test case. This is the actual workload fixed back in Part 2, via a ServiceAccount-level patch. Its token is confirmed genuinely not mounted (no `kube-api-access-*` volume on the running pod), but it still shows up here as an active violation — a live instance of Gap 1 from [CAVEATS.md](CAVEATS.md), happening on real remediation work from earlier in this same project, not a contrived example.

`case5-default-sa-actually-used` proves a separate point: this policy checks whether a token is *mounted*, not whether it's *used*. `case1-truly-mounted` never called the API once; `case5` had its token used for 5 real, successful API calls from inside the pod. Both were flagged identically, with the same severity and state — confirming the policy can't distinguish "mounted and idle" from "mounted and actively used." That distinction only comes from the real API activity check in Part 1/2.

Note: the **User Workloads** tab automatically excludes platform/system namespaces — this same policy is also independently flagging two real `kube-rbac-proxy-crio-*` pods in `openshift-machine-config-operator`, visible instead under the **Platform** tab, which is consistent with the Part 2 finding that even core OpenShift components sometimes run on the unmodified `default` ServiceAccount.

### Conclusion: ACS cannot check or enforce the ServiceAccount itself

This is the key finding from Part 3, and it's why the project moves to ACM next.

ACS's policy engine — the thing that generates violations and can block deployments — only ever evaluates **workloads** (Deployments, DaemonSets, Jobs) at the moment they're created or updated. There is no policy target type for a bare `ServiceAccount` resource. Confirmed directly from Red Hat's own documentation: *"RHACS prevents Kubernetes or OpenShift Container Platform from creating or updating workloads... that match the conditions of the policy."* Workloads only — never a standalone Kubernetes object like a `ServiceAccount`.

This is the root cause of both gaps in [CAVEATS.md](CAVEATS.md): the "Service Account" and "Automount Service Account Token" fields in a policy are properties ACS reads off the **pod spec at the moment it's deployed** — not the actual `ServiceAccount` resource the pod references. ACS has no mechanism to look up that object and check its real, effective configuration, and no way to act on it directly even if it could, since there's nothing to admission-control — you don't "deploy" a ServiceAccount the way you deploy a pod.

There is a separate, read-only inventory in ACS (Configuration Management → Service Accounts & Roles, backed by `/v1/serviceaccounts`) that does expose each ServiceAccount's actual `automountToken` field. But it's reporting only — nothing in that part of ACS can be attached to enforcement, audit violations, or admission control.

**Net result: ACS is useful for auditing pods, but it is not the right tool for validating or enforcing configuration on the ServiceAccount resource itself.** That requires a general-purpose Kubernetes policy engine that can target arbitrary resource types, including `ServiceAccount` — which is exactly what Red Hat Advanced Cluster Management (via Gatekeeper/Kyverno policies it manages) is built for. ACM can also *mutate* resources (automatically set the field), not just validate them, which ACS cannot do at all. Part 4 picks up there.

---

## Part 4: Enforce the ServiceAccount-level fix with Red Hat Advanced Cluster Management (ACM)

This closes the two gaps Part 3 found: ACS can't check or act on a bare `ServiceAccount` object, and its default policy only matches the literal name `default`. ACM governs any Kubernetes resource type directly, and its policy framework can both *detect* and *mutate* noncompliant objects.

One correction to the Part 3 conclusion before starting: it's worth distinguishing which pieces of this are actually Red Hat-supported. **Kyverno is not** — it's a third-party CNCF project, and while ACM's governance console can discover and display Kyverno policies and audit results, Red Hat doesn't support the Kyverno engine itself. **Gatekeeper is** — it ships as a Red Hat-supported operator with first-class integration into ACM's policy framework. So this part uses two Red Hat-supported mechanisms instead: ACM's own native `ConfigurationPolicy`, and the Gatekeeper operator. See [CAVEATS.md](CAVEATS.md) for the detail on where that support boundary actually sits.

### Architecture

This runs from an ACM hub cluster against a managed (spoke) cluster already joined to it. ACM's governance framework distributes a `Policy` object to a managed cluster via a `Placement`/`PlacementBinding` pair, and aggregates compliance status back to the hub.

### 1. Native ConfigurationPolicy: validate and mutate the ServiceAccount directly

Unlike ACS, ACM's `ConfigurationPolicy` controller can target any resource kind — including a bare `ServiceAccount` — and with `remediationAction: enforce`, it doesn't just flag noncompliant objects, it patches them to match.

```yaml
apiVersion: policy.open-cluster-management.io/v1
kind: Policy
metadata:
  name: policy-sa-automount-config
  namespace: open-cluster-management-policies
spec:
  remediationAction: enforce
  policy-templates:
    - objectDefinition:
        apiVersion: policy.open-cluster-management.io/v1
        kind: ConfigurationPolicy
        metadata:
          name: config-sa-automount
        spec:
          remediationAction: enforce
          object-templates:
            - complianceType: musthave
              objectDefinition:
                apiVersion: v1
                kind: ServiceAccount
                metadata:
                  name: default
                  namespace: acm-sa-governance
                automountServiceAccountToken: false
            # ...repeated per named ServiceAccount
```

Bound to the managed cluster via a `Placement`/`PlacementBinding` pair, same pattern as any other ACM policy. Real result after applying:

```
$ oc get sa default custom-reporting-sa -n acm-sa-governance -o jsonpath='...'
default: automountServiceAccountToken=false
custom-reporting-sa: automountServiceAccountToken=false
```

Both ServiceAccounts got mutated — including `custom-reporting-sa`, a non-`default`-named one that RHACS's default policy would never have seen at all (Gap 2 from Part 3). The ACM console reports this policy `Compliant`.

### 2. Gatekeeper: true admission-time blocking

`ConfigurationPolicy` corrects drift after the fact (it watches and re-applies). Gatekeeper, as a validating (and optionally mutating) admission webhook, can reject a noncompliant `ServiceAccount` at the moment it's created or updated — a different and complementary guarantee.

Installed the Gatekeeper operator itself via an ACM-managed `Policy` (an OLM `Subscription` object with `remediationAction: enforce`), then a second, dependent `Policy` that deploys a `ConstraintTemplate` and `Constraint`:

```yaml
apiVersion: templates.gatekeeper.sh/v1beta1
kind: ConstraintTemplate
metadata:
  name: k8srequiresaautomountfalse
spec:
  crd:
    spec:
      names:
        kind: K8sRequireSAAutomountFalse
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiresaautomountfalse

        violation[{"msg": msg}] {
          input.review.object.kind == "ServiceAccount"
          obj := input.review.object
          not obj.automountServiceAccountToken == false
          msg := sprintf("ServiceAccount '%v' must explicitly set automountServiceAccountToken: false", [obj.metadata.name])
        }
---
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequireSAAutomountFalse
metadata:
  name: require-sa-automount-false
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["ServiceAccount"]
    namespaces:
      - acm-sa-governance
```

Note: the `ConstraintTemplate` and its `Constraint` are deployed as two separate ACM `Policy` objects, the second depending on the first via `spec.dependencies`. See [CAVEATS.md](CAVEATS.md) for why bundling them into a single policy causes a race.

Live admission test results:

```
$ oc create serviceaccount bad-sa-no-field -n acm-sa-governance
error: failed to create serviceaccount: admission webhook "validation.gatekeeper.sh" denied the request:
[require-sa-automount-false] ServiceAccount 'bad-sa-no-field' must explicitly set automountServiceAccountToken: false

$ oc apply -f - <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: bad-sa-true, namespace: acm-sa-governance}
automountServiceAccountToken: true
EOF
Error from server (Forbidden): admission webhook "validation.gatekeeper.sh" denied the request:
[require-sa-automount-false] ServiceAccount 'bad-sa-true' must explicitly set automountServiceAccountToken: false

$ oc apply -f - <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: good-sa, namespace: acm-sa-governance}
automountServiceAccountToken: false
EOF
serviceaccount/good-sa created
```

Both noncompliant cases are rejected before they're ever persisted — something `ConfigurationPolicy` structurally cannot do, since it only ever corrects objects that already exist.

### 3. What the Gatekeeper audit caught that the admission webhook couldn't

The admission webhook only governs *new* create/update calls — it can't retroactively act on ServiceAccounts that already existed before the constraint was deployed. Gatekeeper's separate audit function fills that gap by periodically scanning existing cluster state. On its first audit pass against the test namespace, it found two real preexisting violations:

```
ServiceAccount 'builder' must explicitly set automountServiceAccountToken: false
ServiceAccount 'deployer' must explicitly set automountServiceAccountToken: false
```

`builder` and `deployer` are ServiceAccounts OpenShift creates automatically in every project — neither was covered by the `ConfigurationPolicy` above, which only named two specific ServiceAccounts. Because the Gatekeeper `Constraint`'s `match` criteria targets the `ServiceAccount` kind across the whole namespace rather than specific names, it caught both without any extra configuration — the same class of blind spot as RHACS's Gap 2, this time closed by default instead of requiring a workaround. Extending the `ConfigurationPolicy` to cover `builder` and `deployer` brought the Gatekeeper constraint back to zero violations and both ACM policies report `Compliant`.

### Conclusion

ACM closes both gaps from Part 3. Its native `ConfigurationPolicy` validates and mutates the bare `ServiceAccount` resource directly — something ACS structurally cannot target at all. Layering the Red Hat-supported Gatekeeper operator on top adds true pre-admission blocking, and its audit function catches preexisting violations regardless of ServiceAccount name, closing the exact blind spot RHACS's default policy left open. Between the two, every angle from the original problem — detect unused tokens (Part 1/2), flag the pod-level symptom (Part 3), and validate *and* enforce the ServiceAccount-level root cause, for any ServiceAccount, going forward (Part 4) — is covered.
