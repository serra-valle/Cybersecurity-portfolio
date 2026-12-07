# Aegis Guardrail Phase 4 Delivery Report

**Prepared:** 7 December 2026
**Prepared by:** Security Engineering  
**Repository:** `serra-valle/Cybersecurity-portfolio`  
**Branch:** `aegis-phase4-remediation-20261202`
**Pull request:** [#2, Aegis Phase 4](https://github.com/serra-valle/Cybersecurity-portfolio/pull/2)

## 1. Executive summary

I prepared the Phase 4 implementation package for automated Kubernetes response, Gatekeeper audit telemetry and declarative policy delivery. The package now includes the SOAR webhook, Kubernetes response controls, Wazuh Active Response integration files, Gatekeeper audit exporter, Falco rule source, unified PSS and Gatekeeper policy fixtures, CI validation and deployment documentation.

The automated source, policy admission and multi-architecture image checks passed in GitHub Actions. I built and scanned the SOAR image, tested its hardened runtime behavior on both architectures, attached an SBOM and signed provenance, and pinned the verified digest in the Deployment manifest. I applied the Phase 4 Kubernetes manifests to the kind validation cluster. The supporting resources, including the SOAR Service, Deployment, ServiceAccount, RBAC, ConfigMap and HMAC Secret, were created. However, the SOAR container could not start. Containerd reported an incomplete image record for the pinned GHCR digest, resulting in a CreateContainerError. I stopped further deployment retries and scaled the Deployment to zero. No SOAR application instance reached a running state, and no automated containment was executed. I am keeping those items separate from the verified CI results rather than presenting them as completed.

## 2. Work delivered

### 2.1 SOAR webhook and Kubernetes response

I extended the FastAPI service with:

- HMAC-SHA256 request authentication and timestamp validation.
  - The webhook enforces a maximum timestamp skew of 300 seconds as a freshness check. This limits the period in which an old signed request can be replayed, but it is not complete replay protection. A captured, valid request may still be replayed within the accepted window. The timestamp check must therefore not be described as nonce-based or one-time request protection.
- A request-size limit and strict agent, Wazuh rule ID and namespace allowlists.
- Kubernetes API access through a dedicated ServiceAccount.
- A precondition check for the named quarantine NetworkPolicy. The policy must select the quarantine label, include both ingress and egress policy types, and contain no allow rules.
- Pod quarantine labels and audit annotations.
- A separate endpoint-eligibility label so Services configured with the required selector can remove quarantined Pods from their EndpointSlices.
- Quarantine-only response for rules 100501 and 100502. Automatic deletion is disabled to preserve evidence and prevent destructive responses to legitimate shell activity.

I kept controller-managed Pods out of the deletion path. Deleting a controller-owned Pod without changing its workload template can result in an unquarantined replacement. Those Pods are quarantined and preserved instead.

The service fails closed while dataplane enforcement is not explicitly attested. Its precondition checks the named Kubernetes NetworkPolicy configuration; the live Calico Tier and GlobalNetworkPolicy provide the separate ingress and egress enforcement layer. The deployment configuration currently leaves `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED=false`.

### 2.2 Wazuh Active Response delivery

I added a Wazuh Active Response script that accepts only the configured agent and rules 100501/100502, then writes the alert to a durable local spool. A separate dispatcher retries delivery and signs the request with the shared HMAC key.

The connection is designed around a loopback-only manager listener, a reverse SSH tunnel initiated from Kali, and a local Kubernetes port-forward. The webhook is not designed to be exposed publicly.

The Active Response and dispatcher files are source-controlled. They have not been installed or executed on the live Wazuh Manager.

### 2.3 Gatekeeper audit telemetry

I added a read-only exporter for:

- `K8sAegisContainerSecurity`
- `K8sAegisImageIntegrity`

The exporter reads persisted Gatekeeper constraint violations, normalizes them to JSONL, and emits resolution records when a previously observed violation disappears. Wazuh localfile collection and custom rules 100503/100504 are included.

The exporter normalization tests passed. Live Gatekeeper polling, Wazuh agent ingestion and manager alert generation remain outstanding.

### 2.4 Falco and policy GitOps

I added a Phase 4 Falco rule source and a ConfigMap generator. The write rule retains the existing Aegis rule identity and extends its scope to the Phase 4 response-target workload. The built-in Falco `Terminal shell in container` rule remains the event source for rule 100502.

I also added declarative Kubernetes namespaces, RBAC, quarantine NetworkPolicies, the SOAR Deployment and the unified Gatekeeper constraints. The existing Phase 2 ConstraintTemplates remain the canonical templates and are reused without changing the older project directory.

The Falco ConfigMap has not been reconciled into the live Helm release. The deployment operator must merge it with the current chart configuration and avoid loading a duplicate copy of the existing write rule.

### 2.5 Unified PSS and Gatekeeper controls

I defined `aegis-unified-policy` with native Pod Security Admission `restricted:v1.33` and both Aegis Gatekeeper constraints.

The CI admission matrix covered:

| Test | Expected result | CI result |
|---|---|---|
| Secure non-root Pod, read-only root filesystem and digest-pinned image | Admitted by PSS and Gatekeeper | Passed |
| Privileged Pod | Rejected by native PSS | Passed |
| PSS-compatible Pod with writable root filesystem | Rejected by Gatekeeper | Passed |
| PSS-compatible Pod with tag-only image | Rejected by Gatekeeper | Passed |

These were server-side dry-run admission checks in a disposable CI cluster. The positive fixture uses a syntactically valid placeholder digest and is not a pullable image.

### 2.6 Container image supply chain

I replaced the Debian slim base after the first complete Trivy report identified 47 HIGH OS-package findings across 11 CVEs with no fixed Trixie package versions available at scan time. The replacement uses the immutable `python:3.12.16-alpine3.24` base digest. I also upgraded pip to 26.2.0 for dependency installation, then removed pip and its bundled installer from the runtime image.

The final image is:

```text
ghcr.io/serra-valle/aegis-soar@sha256:7cfb86923d5110aeec3241641fee94eef9324a7bfeaaa751d50fb6f4f856f0dc
```

The image was published for `linux/amd64` and `linux/arm64`. Both architecture smoke tests ran the service as UID/GID 10001 with a read-only root filesystem, all capabilities dropped and no-new-privileges. The health endpoint returned HTTP 200. Readiness returned the expected HTTP 503 while the HMAC secret was absent, confirming the service remained fail-closed.

Trivy 0.76.2 scanned all severities with vulnerability, misconfiguration and secret scanners on both architecture manifests. The final reports contained zero findings on AMD64 and ARM64. The full JSON reports are retained as workflow artifact [14351327524](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44134158272).

The image includes a BuildKit SBOM and a Sigstore-signed provenance attestation. The attestation was uploaded to [GitHub](https://github.com/serra-valle/Cybersecurity-portfolio/attestations/68730154), GHCR and the [Rekor transparency log](https://search.sigstore.dev?logIndex=3949778857). The immutable digest is pinned in the Kubernetes Deployment manifest.

This validates the image artifact only. The Deployment has not been rolled out and no live containment has occurred.

### 2.7 Consolidated-head CI revalidation

After consolidating the delivery documentation and improving the ARM64 smoke-test diagnostics, I ran the Phase 4 pipeline again against commit `3c40483b2714c09e74405662f983eecb1e4a596b`.

[Push run 44137127343](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137127343) passed all three jobs. [PR run 44137140455](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137140455) passed both Phase 4 pull-request checks, and [policy regression run 44137140567](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137140567) passed both policy-regression jobs.

The consolidated-head push produced an additional multi-architecture image:

```text
ghcr.io/serra-valle/aegis-soar@sha256:6993a33a9e0873f5b7b37a255740e6e7d0dbc7e3286b85725d8ad7fb4c2cc05d
```

Both architecture smoke tests passed with the service running as UID/GID 10001, a read-only root filesystem, all capabilities dropped and no-new-privileges. Trivy 0.76.2 reported zero vulnerability, misconfiguration and secret findings on AMD64 and ARM64. The full reports are retained as [artifact 14352298031](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137127343/artifacts/14352298031). Signed provenance was uploaded to [GitHub](https://github.com/serra-valle/Cybersecurity-portfolio/attestations/68736375), GHCR and [Rekor](https://search.sigstore.dev?logIndex=3950054994).

The first consolidated push attempt, [run 44136227347](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44136227347), did not pass because the ARM64 health endpoint failed to respond within the original 30-second smoke-test window. That run stopped before Trivy scanning and provenance attestation. I increased the startup deadline to 120 seconds and added container state, exit-code, log and health-response capture for future failures. The subsequent run passed on both architectures. This is consistent with startup-time sensitivity under emulation; I did not treat the first timeout as proof of an application defect.

The Deployment manifest remains pinned to the earlier verified image digest `sha256:7cfb86923d5110aeec3241641fee94eef9324a7bfeaaa751d50fb6f4f856f0dc` from run 44134158272. The new digest is independently verified but has not been promoted into the manifest. Neither image has been deployed.

## 3. Automated validation results

[GitHub Actions run 44137127343](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137127343) passed all three jobs on consolidated commit `3c40483b2714c09e74405662f983eecb1e4a596b`. The Phase 4 [PR run 44137140455](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137140455) and [policy regression run 44137140567](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137140567) also passed. The earlier [run 43828411989](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/43828411989) remains the original source and policy baseline, while run 44134158272 validates the image digest currently pinned in the Deployment manifest.

| Validation | Result |
|---|---|
| SOAR and Gatekeeper exporter Python unit tests | 19 passed |
| Python compilation of application, collector and Active Response scripts | Passed |
| Wazuh XML configuration parsing | Passed |
| OPA 0.62.1 regression | 10/10 passed |
| Falco 0.45.0 rule validation | Passed |
| Kubernetes Kustomize build | Passed |
| Falco ConfigMap Kustomize build | Passed |
| Kubernetes 1.33.12 and Gatekeeper 3.23.1 admission matrix | All four expected outcomes passed |
| Multi-architecture image build | AMD64 and ARM64 published |
| Hardened runtime smoke tests | Both architectures passed under non-root, read-only-root, no-capability and no-new-privileges settings |
| Trivy 0.76.2 full scan | Zero vulnerability, misconfiguration and secret findings on both architectures |
| SBOM and provenance | BuildKit SBOM attached; Sigstore-signed provenance uploaded to GitHub, GHCR and Rekor |

The consolidated-head run validates the application, policy, manifests and image pipeline at commit `3c40483b2714c09e74405662f983eecb1e4a596b`. The additional image digest from that run is independently verified, while the SOAR Deployment manifest continues to pin the previously verified digest `7cfb86923d5110aeec3241641fee94eef9324a7bfeaaa751d50fb6f4f856f0dc`. These CI results are separate from the live Calico network-isolation acceptance tests recorded in Section 5.

## 4. Items still required for live acceptance

I have not marked Phase 4 as fully complete because these tasks still require execution and evidence:

1. Securely provision the existing Kubernetes HMAC Secret on the Wazuh Manager using the same high-entropy key. Keep the key outside Git and transfer it securely.
2. Validate the target Phase 4 cluster context, Kubernetes v1.37.0 / Calico 3.33.0 compatibility, and the restricted:v1.33 PSS label before applying manifests.
3. Resolve the containerd image-record failure, then deploy the SOAR application to `aegis-soar-system` and verify its rollout, readiness and HMAC configuration. The Kubernetes Deployment resource was created and applied, but its container failed with CreateContainerError. The Deployment is currently scaled to zero.
4. Verify that application Services use the endpoint-eligibility selector and that quarantined Pods disappear from EndpointSlices.
5. Execute the Wazuh Active Response path and confirm durable retry behavior during a controlled webhook outage.
6. Confirm Gatekeeper JSONL records reach Wazuh and rules 100503/100504 generate the expected alerts.
7. Reconcile the Falco ConfigMap into the live Helm release and verify that the existing rule is not duplicated.
8. Capture the deployed Falco driver mode. I have not verified that the live Phase 4 path is using eBPF, so I am not describing it as eBPF-validated.
9. Capture genuine end-to-end containment logs and attach them to the evidence package.

Calico ingress and egress isolation has now passed live acceptance testing in both allowlisted namespaces. EndpointSlice behavior remains unverified. The SOAR dataplane-attestation setting must remain false until the complete set of required enforcement checks has been performed and verified through the SOAR deployment path.

## 5. Live network-isolation acceptance

On 3 December 2026, I validated the Calico quarantine policy against live workloads in both allowlisted namespaces.

| Acceptance environment | Positive control | Quarantined behavior | Adversarial allow policy | Result |
|---|---|---|---|---|
| `aegis-policy-test` | HTTP 200 in both directions | Ingress and egress probes blocked after quarantine label | Present and selecting the target | PASS |
| `aegis-unified-policy` | HTTP 200 in both directions | Ingress and egress probes timed out after quarantine label | Present, selecting the target, and allowing all ingress and egress | PASS |

The tests used direct Pod IPs for the connectivity probes. This avoids relying on Service DNS resolution for the isolation result. In the unified namespace, both workloads remained Running and Ready after quarantine. The Calico `aegis-quarantine` Tier and `aegis-quarantine-isolation` GlobalNetworkPolicy were present. The GlobalNetworkPolicy applies explicit ingress and egress Deny actions to Pods carrying `aegis.security/status=quarantined` in the two allowlisted namespaces.

Evidence:

- `evidence/phase4/20261203T083723Z/calico-direct-ip-acceptance.txt`
  - SHA-256: `90eb0fea0c76f9a944d30d2ced02eaf8ada9bfe4e40f0121748c6c01eb91cc91`
- `evidence/phase4/20261203T084844Z/unified-quarantine-acceptance.txt`
  - SHA-256: `be454208be700776f47862178379d05b6cb7500c2af0027e06626c0801e1387c`
  - The accompanying SHA-256 file was checked successfully with `sha256sum -c`.

These tests establish live Calico ingress and egress isolation in the two tested namespaces, including resistance to an overlapping Kubernetes NetworkPolicy that allows all traffic. They do not establish EndpointSlice removal, SOAR-driven quarantine, Wazuh-to-SOAR delivery, or complete end-to-end containment.

## 6. Submission status

I opened [draft PR #2](https://github.com/serra-valle/Cybersecurity-portfolio/pull/2) against the Phase 3 branch. It is intentionally stacked on [Phase 3 PR #1](https://github.com/serra-valle/Cybersecurity-portfolio/pull/1), so Phase 3 should be merged first. Phase 4 can then be retargeted to `main`.

The assigned target date was 13 November 2026. This report is updated on 7 December 2026. Implementation, deployment and acceptance dates reflect the evidence captured at the time; no work is backdated.

**Current conclusion:** The Phase 4 implementation, automated validation and immutable SOAR image supply-chain checks have been completed and documented. Live Calico quarantine isolation has passed direct-IP acceptance tests in `aegis-policy-test` and `aegis-unified-policy`, including an adversarial overlapping Kubernetes allow-policy scenario. The Kubernetes manifests and supporting resources were applied, but the SOAR container failed to start because containerd reported an incomplete image record for the pinned digest. The Deployment was scaled to zero. EndpointSlice removal through the response handler, Wazuh-to-SOAR delivery and end-to-end containment have not been demonstrated. Phase 4 is implementation-validated, with operational acceptance outstanding.
