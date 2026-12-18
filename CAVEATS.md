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

#### Gap 1: it only reads the pod spec, not the ServiceAccount

If you fix a workload by setting `automountServiceAccountToken: false` on the **ServiceAccount** but leave the pod spec's field unset, Kubernetes correctly doesn't mount the token — but the policy still flags it, because the pod spec field is identically "unset" whether the token ends up mounted or not. The policy can't see through to the ServiceAccount's effective setting.

Tested with three deployments in the same namespace:

| Deployment | Where the fix was applied | Token actually mounted? | Flagged by the policy? |
|---|---|---|---|
| `case1-truly-mounted` | nowhere (default behavior) | Yes | Yes — correct |
| `case2-sa-level-only` | ServiceAccount only, pod spec left unset | **No** | **Yes — false positive** |
| `case3-pod-level-explicit` | Pod spec explicitly set to `false` | No | No — correct |

**Takeaway: set `automountServiceAccountToken: false` explicitly on the pod spec (or pod template), not just the ServiceAccount, if you want this policy's reporting to be accurate.** This also means the Part 2 approach of patching only the ServiceAccount, while functionally correct for Kubernetes, will look like unresolved violations in RHACS until the pod template is also updated.

#### Gap 2: it only matches the ServiceAccount literally named `default`

A workload using any other ServiceAccount name is invisible to this policy, even if its token is genuinely mounted and unused.

Tested with a fourth deployment using a dedicated ServiceAccount (`custom-named-sa`) with its token genuinely mounted (confirmed via the pod's actual volumes) — the policy did not fire for it at all, while five other, unrelated policies did fire for the same deployment (unused resource limits, image-content findings, etc.), confirming the deployment was being evaluated normally and this specific policy was the one skipping it.

**Takeaway: clone this policy and remove the `Service Account == "default"` criterion (or add the other service account names you use) if you want coverage beyond workloads using the literal `default` ServiceAccount** — which, per the Part 2 audit, is not the only place unnecessary tokens show up.
