# Caveats and known issues

Things worth knowing that don't belong in the main walkthrough in [README.md](README.md).

## Part 1: CloudWatch audit log forwarding

- Cross-account log forwarding (sending to a CloudWatch log group in a different AWS account than the cluster's) is not supported by this feature.
- Since OpenShift 4.17.2 (and 4.16.19+ / 4.15.43+), OAuth logs are included in the audit stream by default for all managed OpenShift clusters, which noticeably increases log volume. This cannot be disabled.
- The `rosa edit cluster --audit-log-arn` procedure in Part 1 covers **Kubernetes API audit logs** specifically. Node-level (`auditd`), infrastructure, and application logs are a separate, already well-documented path using the Red Hat OpenShift Logging Operator's `ClusterLogForwarder` with a `cloudwatch` output — see [Forward to Amazon CloudWatch from STS-enabled clusters](https://docs.redhat.com/en/documentation/red_hat_openshift_logging/6.7/integrate-forwarding_to_amazon_cloudwatch_sts) in the official docs. That path is unrelated to the one in this repo and uses a different, self-managed IAM role trusted by your own cluster's service account rather than Red Hat's.

## Part 3: ACS

### Secured Cluster install method

Part 3 installs the Secured Cluster services via the Helm chart rather than the RHACS operator's `SecuredCluster` custom resource. Here's why.

RHACS operator 5.0.2 added a safety check for [RHSB-2026-022 / CVE-2026-133354](https://access.redhat.com/security/vulnerabilities/RHSB-2026-022), an OLMv0 role-aggregation privilege-escalation issue (CVSS 9.9). On first reconcile of a `Central` or `SecuredCluster` resource, the operator checks whether the default `admin`/`edit` ClusterRoles would grant `create` on that resource type. If so, it sets `Tainted=True` (reason `UnsafeRBAC`) and refuses to deploy anything.

On ROSA, this condition is present by default (OLM auto-generates `admin`/`edit` aggregation for operator-owned CRDs), and the cluster-wide opt-out (`OLMConfig.spec.features.roleAggregation.disable: true`) is not available on all OCP versions — it wasn't present on the 4.22.x line we tested, even after upgrading to the latest available z-stream release.

Things that do **not** reliably fix this on ROSA:
- Manually stripping the `rbac.authorization.k8s.io/aggregate-to-admin`/`aggregate-to-edit` labels from the OLM-generated ClusterRoles for `centrals`/`securedclusters`. This works briefly, but OLM reasserts these labels on its own reconciliation of the CSV-owned roles, so the fix doesn't stick.
- Applying the admission-policy mitigation from [KCS 7151037](https://access.redhat.com/solutions/7151037) ("Mitigating CVE-2026-133354 on OpenShift clusters that use the RHACS Operator"). This is still worth applying as defense-in-depth — it blocks low-privilege users from exploiting the underlying issue — but it doesn't change the operator's own RBAC check or clear an existing taint.
- An `IGNORE_UNSAFE_RBAC=true` environment variable exists in the operator's codebase, but it's intended for CI/e2e use only, is undocumented for production use, and isn't a sanctioned workaround.

What does work: installing the Secured Cluster services directly via the `rhacs/secured-cluster-services` Helm chart instead of creating a `SecuredCluster` custom resource. The Helm chart deploys the same underlying workloads (Deployments, DaemonSets, RBAC) without going through the operator's reconcile loop for that CRD, so the taint check never runs. This doesn't reintroduce the security risk the CVE describes, since that risk is specifically about a namespace-scoped user provisioning a `SecuredCluster` CR to obtain a cluster-privileged Sensor token — a direct Helm install by a cluster administrator doesn't expose that path.

#### Test cluster resource sizing

The default Helm chart resource requests (notably `sensor`, which defaults to requesting 2 CPU / 4Gi memory) may not fit on small test/demo clusters. If pods are stuck `Pending` with `Insufficient cpu`/`Insufficient memory` events, scale down requests and/or disable Scanner V4 if image vulnerability scanning isn't needed for what you're testing:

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

### Default policy criteria gaps

The default "Pod Service Account Token Automatically Mounted" policy's criteria is locked (`criteriaLocked: true` — you can't edit it directly, only clone it):

```
Automount Service Account Token == true  AND  Service Account == "default"  AND  Namespace != "kube-system"
```

This has two real gaps, both confirmed with live test deployments and real alert data on this cluster.

#### Gap 1: fixed as of RHACS 5.0.2 — no longer reproduces

This repo originally reported a gap here: setting `automountServiceAccountToken: false` on the **ServiceAccount** only (pod spec left unset) would still get flagged as a violation, because the policy supposedly only read the pod spec's raw field, which is identically "unset" whether or not the token ends up mounted.

Re-tested on RHACS 5.0.2 (via Helm chart install, on a separate cluster pair from the original ROSA cluster) with the same three-deployment setup:

| Deployment | Where the fix was applied | Token actually mounted? | Flagged by the policy? |
|---|---|---|---|
| `case1-truly-mounted` | nowhere (default behavior) | Yes | Yes — correct |
| `case2-sa-level-only` | ServiceAccount only, pod spec left unset | No | **No — correct, not a false positive** |
| `case3-pod-level-explicit` | Pod spec explicitly set to `false` | No | No — correct |

Confirmed at the raw pod-spec level that `automountServiceAccountToken` is genuinely unset for both `case1` and `case2` (identical), and that `case2` received a full policy evaluation pass (other unrelated policies fired on it normally) — so this isn't a skipped scan. RHACS now correctly resolves the effective ServiceAccount-level setting rather than only reading the pod spec's raw field.

**Takeaway: on RHACS 5.0.2+, patching only the ServiceAccount (the Part 2 approach) is accurately reflected in policy results — no need to also set the field explicitly on the pod spec.** If you're running an older RHACS version, verify this with your own test deployments before relying on it, since this was a real limitation in earlier releases.

#### Gap 2: it only matches the ServiceAccount literally named `default`

A workload using any other ServiceAccount name is invisible to this policy, even if its token is genuinely mounted and unused.

Tested with a fourth deployment using a dedicated ServiceAccount (`custom-named-sa`) with its token genuinely mounted (confirmed via the pod's actual volumes) — the policy did not fire for it at all, while five other, unrelated policies did fire for the same deployment (unused resource limits, image-content findings, etc.), confirming the deployment was being evaluated normally and this specific policy was the one skipping it.

**Takeaway: clone this policy and remove the `Service Account == "default"` criterion (or add the other service account names you use) if you want coverage beyond workloads using the literal `default` ServiceAccount** — which, per the Part 2 audit, is not the only place unnecessary tokens show up.

## Part 4: ACM

### Kyverno is not a Red Hat-supported component of ACM

It's tempting to read "ACM manages Gatekeeper/Kyverno policies" as both being equally supported — they aren't. Kyverno is a third-party CNCF project with no Red Hat support for the engine itself (its controllers, admission webhooks, or cleanup controller). What ACM actually supports is narrower: its governance framework (Policy Generator, `ConfigurationPolicy`-based delivery of manifests) can distribute Kyverno's CRDs to a managed cluster and ingest its `PolicyReport`/`ClusterPolicyReport` results into the Discovered Policies view — but a broken Kyverno policy, webhook, or engine bug is on you or the upstream community, not Red Hat Support.

Two concrete interactions worth knowing if you use Kyverno with ACM anyway:
- Kyverno policies generated by the Policy Generator can fail to report status if the `PolicyReport` API version in the generator doesn't match what Kyverno has deployed — a documented issue (ACM-12743), fixed by matching the versions.
- If Kyverno 1.10+ is deployed with its `reports-server` component enabled, it registers an aggregated `APIService` for the `wgpolicyk8s.io` group — the same API group ACM's own `policyreports.wgpolicyk8s.io` CRD occupies for its Insights integration. A CRD and an APIService can't both own the same group; avoid enabling `reports-server` if ACM observability/Insights is already in use.

Gatekeeper, by contrast, ships as a genuinely Red Hat-supported operator (maintenance and security fixes for the operator itself) with first-class ACM policy-framework integration — which is why Part 4 uses it instead of Kyverno. Red Hat's support still stops at the operator, though: individual Gatekeeper `Constraint`/`ConstraintTemplate` content you write is not itself supported.

### Gatekeeper operator install mode

The Gatekeeper operator's `OperatorGroup` only supports the `AllNamespaces` install mode — `OwnNamespace`, `SingleNamespace`, and `MultiNamespace` are all unsupported for this operator. Creating a dedicated namespace with its own `OperatorGroup` for it (a common pattern for other operators) causes the CSV to fail with `OwnNamespace InstallModeType not supported, cannot configure to watch own namespace`, even if the `OperatorGroup`'s `spec.targetNamespaces` is left empty — some OLM versions auto-populate `targetNamespaces` to the `OperatorGroup`'s own namespace when no selector is given, which silently turns an intended "global" install into a scoped one. Installing the `Subscription` into the cluster's existing global `openshift-operators` namespace (which already has a correctly-scoped global `OperatorGroup`) avoids this entirely.

### ConstraintTemplate and Constraint should be separate ACM policies

Defining a Gatekeeper `ConstraintTemplate` and its `Constraint` as two `policy-templates` entries in the *same* `Policy` object races the CRD the `ConstraintTemplate` generates: both objects get submitted to the cluster before that CRD is necessarily registered, and ACM's policy-template-sync controller does not reliably retry the `Constraint` once the CRD becomes available afterward (it can end up stuck reporting `Mapping not found` indefinitely for that object, requiring a forced re-delivery to recover). Splitting them into two `Policy` objects, with the `Constraint` policy depending on the `ConstraintTemplate` policy via `spec.dependencies: [{compliance: Compliant, ...}]`, avoids the race by construction.

### Gatekeeper audit pod memory sizing

The default/minimal resource limits suggested for small test clusters are not enough for Gatekeeper's `audit` pod on a cluster with a large number of installed CRDs/operators. Audit scans the full API discovery inventory on every cycle; on a cluster with many operators installed, a `256Mi` memory limit is not enough; the pod completes the scan, logs real violations, and then gets `OOMKilled` (exit code 137) before it can persist `status.totalViolations` back onto the `Constraint` object. Since ACM's `gatekeeper-constraint-status-sync` controller only reports a compliance status once `status.totalViolations` exists, the practical symptom is an ACM policy that looks permanently stuck with no status at all, with no error pointing at the real cause — the audit pod's own `CrashLoopBackOff` is the only visible sign. Raising the audit container's memory limit (1Gi was sufficient here) resolved it immediately, with the pod reaching a stable `Running` state and `status.totalViolations` populating on the next cycle.

### ConfigurationPolicy namespaceSelector needs an explicit include

A `ConfigurationPolicy` with only `namespaceSelector.exclude` set (no `include`) matches zero namespaces — it does not default to "all namespaces, minus these." The symptom is a confusing violation message rather than a clear error: `violation - namespaced object default of kind ServiceAccount has no namespace specified from the policy namespaceSelector nor the object metadata`, which reads like a problem with the object template rather than an empty selector. Always pair `exclude` with an explicit `include: ["*"]` when the intent is "every namespace except these."
