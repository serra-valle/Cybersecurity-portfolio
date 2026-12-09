# Aegis Phase 4 Delivery Status

**Status date:** 9 December 2026 (James review follow-up)
**Assigned target date:** Friday, 13 November 2026  
**Overall state:** Source implementation, automated CI, and the immutable SOAR image supply chain are validated; live runtime acceptance remains outstanding.

## Status summary

| Workstream | Source package | Automated validation | Live acceptance |
|---|---|---|---|
| SOAR FastAPI webhook and HMAC verification | Implemented in branch | 19 Python unit tests passed in CI | Not deployed |
| SOAR container supply chain | Alpine 3.24.4 base pinned by digest; pip removed from runtime; non-root image built for AMD64 and ARM64 | Original manifest-pinned image and consolidated-head rebuild both passed full Trivy scans with zero findings, runtime smoke tests, SBOM and signed provenance; runs 44134158272 and 44137127343 | Verified digest pinned in manifest; not deployed |
| Kubernetes quarantine and guarded unmanaged-Pod eviction | Quarantine response implemented in branch; automatic Pod deletion remains disabled | Mocked API and response tests passed in CI | Live SOAR quarantine and eviction safety remain unverified; no operational eviction is enabled |
| Default-deny NetworkPolicies and namespace-scoped RBAC | Manifests authored | Kustomize build passed in historical CI; live Calico ingress and egress isolation passed in both controlled namespaces, including an overlapping Kubernetes allow-policy test | SOAR-driven containment and EndpointSlice removal remain unverified |
| Wazuh Active Response and durable retry queue | Scripts and config fragments authored | Python compile check passed in CI | Not installed or executed |
| Gatekeeper audit exporter | Read-only exporter with atomic checkpoint, completed-audit validation, truncation detection and transition handling | 12 collector tests passed in CI run 44142985557 | Not connected to live Gatekeeper API |
| Wazuh Gatekeeper rules 100503/100504 | XML source authored | XML parse check passed in CI | Not installed or verified |
| Falco rule GitOps | Rule source and ConfigMap generator authored | Falco 0.45.0 rule validation and Kustomize build passed in CI | Live Helm/ConfigMap reconciliation not performed |
| PSS + Gatekeeper unified namespace | Namespace, constraints and test fixtures authored | Full admission matrix passed in CI | Not applied to target cluster |
| OPA regression | Existing Aegis Rego suite | OPA 0.62.1 passed 10/10 in CI | N/A |
| Falco driver / eBPF mode | No Phase 4 driver evidence | Not covered by rule syntax validation | Not verified |
| Evidence/report | Architecture, matrix, runbook, image security review and status documents authored | N/A | Timestamped Calico isolation evidence exists; SOAR-driven end-to-end evidence remains outstanding |

## CI evidence

**Historical source and policy baseline:** [GitHub Actions run 43828411989](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/43828411989)  
**Tested commit:** `1f8b6cebf476396b5830d05d6c5d02fb3dc8478c`

The baseline run passed both jobs:

- Python validation: 19 unit tests, Python compilation of application/collector/Active Response scripts, and XML parsing of the Wazuh configuration fragments.
- OPA 0.62.1 regression: 10/10.
- Falco 0.45.0: Phase 4 rule validation passed.
- Kustomize: Kubernetes and Falco ConfigMap builds passed.
- Disposable Kubernetes 1.33.12 / Gatekeeper 3.23.1 admission matrix: secure positive Pod admitted; privileged Pod rejected by restricted PSS; writable-root-filesystem and tag-only-image Pods rejected by Gatekeeper.

Run 43828411989 is retained as the historical source and policy baseline. Run 44134158272 validates the image currently pinned in the Deployment manifest at commit `d262829cf0df0d9974b024edd9fd2699897035ed`. The consolidated-head revalidation is recorded separately below. CI admission and image smoke tests are not a live Phase 4 deployment or runtime network-isolation test.


### Manifest-pinned image validation

**GitHub Actions:** [Run 44134158272](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44134158272)  
**Commit:** `d262829cf0df0d9974b024edd9fd2699897035ed`  
**Verified image:** `ghcr.io/serra-valle/aegis-soar@sha256:7cfb86923d5110aeec3241641fee94eef9324a7bfeaaa751d50fb6f4f856f0dc`  
**Pinned build base:** `python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89`

All three workflow jobs passed: Python/OPA/Falco validation, the unified PSS/Gatekeeper admission matrix, and the multi-architecture image pipeline. The image pipeline:

- Built and published `linux/amd64` and `linux/arm64` images.
- Ran both images as UID/GID 10001 with a read-only root filesystem, all capabilities dropped, and no-new-privileges. Both `/healthz` checks returned HTTP 200. Both `/readyz` checks returned the expected HTTP 503 while the HMAC secret was absent, confirming fail-closed readiness.
- Scanned both architecture manifests with Trivy 0.76.2 across all severities and vulnerability, misconfiguration and secret scanners. Each report contained zero findings.
- Uploaded the full per-architecture JSON reports as workflow artifact [14351327524](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44134158272).
- Attached the BuildKit SBOM and created a Sigstore-signed provenance attestation. The attestation was uploaded to [GitHub](https://github.com/serra-valle/Cybersecurity-portfolio/attestations/68730154), GHCR and the [Rekor transparency log](https://search.sigstore.dev?logIndex=3949778857).

The verified digest is pinned in `platform/kubernetes/soar-deployment.yaml`. See [IMAGE_SECURITY_REVIEW.md](IMAGE_SECURITY_REVIEW.md) for the complete scan and provenance evidence. This is an artifact promotion decision only. No Phase 4 cluster deployment or containment action has been performed.

### Consolidated-head revalidation

**Push run:** [44137127343](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137127343)  
**PR run:** [44137140455](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137140455)  
**Policy regression:** [44137140567](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137140567)  
**Commit:** `3c40483b2714c09e74405662f983eecb1e4a596b`  
**Additional verified image:** `ghcr.io/serra-valle/aegis-soar@sha256:6993a33a9e0873f5b7b37a255740e6e7d0dbc7e3286b85725d8ad7fb4c2cc05d`

All three push-run jobs passed, and the Phase 4 pull-request and policy-regression runs also passed. The new image was built for AMD64 and ARM64. Both runtime smoke tests passed under UID/GID 10001, read-only root filesystem, all capabilities dropped and no-new-privileges. Trivy 0.76.2 reported zero vulnerability, misconfiguration and secret findings on both architectures. The full JSON reports are retained as [artifact 14352298031](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137127343/artifacts/14352298031). Signed provenance was uploaded to [GitHub](https://github.com/serra-valle/Cybersecurity-portfolio/attestations/68736375), GHCR and [Rekor](https://search.sigstore.dev?logIndex=3950054994).

The initial consolidated push attempt, [run 44136227347](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44136227347), stopped because ARM64 `/healthz` did not respond within the original 30-second window. It stopped before scanning and attestation. I increased the smoke-test startup deadline to 120 seconds and added container-state, exit-code, log and response capture on failure. The subsequent consolidated-head run passed on both architectures. This indicates the first failure was consistent with startup-time sensitivity under emulation; it did not establish a confirmed application defect.

The Deployment manifest remains pinned to the earlier verified digest `sha256:7cfb86923d5110aeec3241641fee94eef9324a7bfeaaa751d50fb6f4f856f0dc` documented above. The additional digest is independently verified but has not been promoted into the manifest. Neither image has been deployed.

### Gatekeeper exporter hardening and current-head validation

**Commit:** `3ce39b501830756b52f4c1392e838a6621b3a309`  
**Push run:** [44142985557](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44142985557)  
**PR validation:** [44143002713](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44143002713)  
**Policy regression:** [44143002456](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44143002456)

All three push-run jobs passed. Source validation passed 16 SOAR unit tests, 12 Gatekeeper exporter tests, OPA 0.62.1 regression 10/10, Falco 0.45.0 rule validation, Wazuh XML parsing and both Kustomize builds. The disposable Kubernetes 1.33.12 / Gatekeeper 3.23.1 admission matrix also passed.

The image pipeline built AMD64 and ARM64 images. Both hardened runtime smoke tests passed. Trivy generated full per-architecture reports, the configured vulnerability gate passed, and signed provenance was published. The reports are retained as [artifact 14355492115](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44142985557/artifacts/14355492115), and the [GitHub provenance attestation](https://github.com/serra-valle/Cybersecurity-portfolio/attestations/68748948) was uploaded to GitHub, GHCR and Rekor.

**Additional verified image:** `ghcr.io/serra-valle/aegis-soar@sha256:8d4569811f1d44d0aa7b0d797c17960dbd5846e5a0c4a0836e4ad738bcfa5662`

This is a separately verified rebuild. It has not been promoted into the Deployment manifest, which remains pinned to the previously approved digest above. No Phase 4 image or application deployment has been performed.

## Explicit release blockers

1. The Kubernetes HMAC Secret was created successfully from a locally generated high-entropy key. The corresponding key has not yet been securely provisioned on Wazuh Manager. Keep it outside Git and transfer it securely.
2. The Phase 4 Kubernetes manifests were applied to the kind validation cluster. Supporting resources, including the SOAR Service, Deployment, ServiceAccount, RBAC, ConfigMap and HMAC Secret, were created. The SOAR container failed to start with CreateContainerError because containerd reported an incomplete image record. The Deployment was subsequently scaled to zero; no SOAR Pod is running.
3. Live Calico ingress and egress isolation passed in both controlled namespaces, including the overlapping Kubernetes allow-policy scenario. SOAR-driven enforcement and EndpointSlice removal remain outstanding. `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED` therefore remains false.
4. The endpoint-selector contract has not been verified against application Services and EndpointSlices.
5. Wazuh Active Response, durable delivery, Gatekeeper JSONL ingestion, and rules 100503/100504 have not been run end to end.
6. Falco's declarative ConfigMap has not been reconciled with the live Helm release.
7. The deployed Falco driver mode has not been captured. Do not claim an eBPF-backed Phase 4 runtime path until this is verified.
8. Genuine end-to-end containment logs have not been captured because no Phase 4 containment event has been executed.

The deployment configuration must keep `AEGIS_DELETE_UNMANAGED_PODS=false` and `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED=false` until the live safety and dataplane acceptance tests pass.

## Evidence integrity

No fabricated containment logs, synthetic Wazuh alerts, invented Falco events, or unverified screenshots are included. The Phase 3 observations are cited only as historical Phase 3 evidence and are not presented as Phase 4 acceptance.

The assigned target date has passed. This status is updated on 7 December 2026. Evidence dates remain tied to the actual test execution dates; no work is backdated.


## 3 December 2026 evidence reconciliation

- `evidence/phase4/20261203T113817Z-calico-recovery-verified/calico-recovery-acceptance.txt`
  - SHA-256: `e4c37c5e19c50f61dc3c3b6bd6299f124ffd4d994964ef65d20e6137e0b7632d`
  - Records the verified Calico quarantine and recovery acceptance result.

The following live Calico isolation tests were completed after the historical status entries above. They are limited to the controlled test workloads and do not establish that the SOAR application performed the quarantine action.

- `evidence/phase4/20261203T083723Z/calico-direct-ip-acceptance.txt`
  - SHA-256: `90eb0fea0c76f9a944d30d2ced02eaf8ada9bfe4e40f0121748c6c01eb91cc91`
  - Direct-IP connectivity succeeded before quarantine and was blocked after quarantine while an adversarial Kubernetes allow policy remained present.
- `evidence/phase4/20261203T084844Z/unified-quarantine-acceptance.txt`
  - SHA-256: `be454208be700776f47862178379d05b6cb7500c2af0027e06626c0801e1387c`
  - Positive controls succeeded before quarantine; ingress and egress probes were blocked after quarantine while the adversarial allow policy remained present.

Both tests recorded the Calico quarantine Tier and GlobalNetworkPolicy with explicit ingress and egress denial. These results close the controlled Calico isolation test for the tested namespaces. They do not prove SOAR-driven response, Service EndpointSlice removal, controller-recreation safety, or Wazuh-to-SOAR delivery.

The current source tree has also passed a pinned Python 3.12 container build, runtime identity/import checks, `pip check`, and a hash-locked collector dependency resolution check. These local validations do not replace the full CI workflow or live runtime acceptance.

**Release decision: INCOMPLETE.** The SOAR Deployment has not been rolled out. `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED` remains `false`; deletion remains disabled. Outstanding acceptance includes SOAR-driven containment and readiness, EndpointSlice behavior through the response handler, dispatcher and Wazuh end-to-end delivery, live Gatekeeper exporter/Wazuh ingestion, Falco runtime reconciliation and driver verification, and final status/CI validation.


## James review remediation update — 7 December 2026

James's written review records acceptance for implementation scope only. Operational acceptance remains pending and conditional on the two items identified in his review; this is not production or operational sign-off. The following clarifications and repository changes are recorded on branch `aegis-phase4-james-remediation-20261207`:

- Quarantine enforcement is based on Calico GlobalNetworkPolicy explicit ingress and egress Deny, not an assumption that Kubernetes NetworkPolicy deny rules override additive allow policies. Existing direct-IP lab evidence includes a second Kubernetes allow policy selecting the quarantined Pod.
- The SOAR ingress policy manifest `platform/kubernetes/soar-ingress-policy.yaml` is now included in the Kustomize resources. It denies ordinary Pod-originated ingress to the SOAR Pod. The documented host-originated loopback port-forward path is a Kubernetes NetworkPolicy exception that must be validated on the actual target cluster; this manifest alone is not proof that only the intended host process can reach the service.
- `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED=false` blocks all response actions, including quarantine, and keeps the readiness endpoint NotReady. The flag must remain false until the controlled enforcement and endpoint acceptance sequence in `PHASE4_SUBMISSION_REPORT.md` is completed and approved.
- Pod deletion remains disabled. The Role has no Pod-delete verb. Rule 100502 may represent legitimate terminal-shell or kubectl exec activity; preserve Pod state, logs, events and relevant audit/network evidence before any separately approved deletion.
- The Wazuh Manager is not available for live integration. Wazuh Active Response, dispatcher execution on the Manager, manager-side rule evaluation, Gatekeeper/Falco telemetry ingestion and end-to-end response remain unverified. Independent tests, policy validation and CI work proceed without that environment.
- The Phase 4 security workflow now includes the James remediation branch in its push and pull-request branch filters. Its existing pinned actions, hash-locked Python dependencies, Gatekeeper checksum and Kubeconform schema validation remain in place.

The branch-specific CI result must be recorded only after GitHub Actions completes. The previous successful run `47799598624` applies to commit `9d0adef9122f24715472f72fa18c384efc1d350a`, not to this remediation branch.

**Release state remains INCOMPLETE / operational acceptance pending.** Do not enable the network attestation, Pod deletion or Wazuh-dependent response until their live acceptance evidence is available.


## CI integrity and systemd hardening update — 7 December 2026

The following remediation changes were committed to this branch after the James review:

- The broad Phase 4 validation workflow now verifies the downloaded kubectl binary against the Kubernetes-published SHA-256 file in both installation paths.
- The OPA 0.62.1 static binary is checked against its published `.sha256` sidecar before installation. The binary is downloaded under the upstream asset filename so the checksum manifest resolves the correct file.
- Kind 0.33.0 is checked against the upstream `.sha256sum` release asset before installation, also retaining the upstream asset filename during verification.
- The user-level SOAR port-forward and reverse-SSH tunnel units now include systemd sandbox controls: `NoNewPrivileges`, strict system filesystem protection, read-only home access, private temporary directories, kernel/control-group protections, restricted SUID/SGID, locked personality, restricted proc visibility, empty capability sets, restricted address families and native syscall architecture. Home remains readable because kubeconfig, tunnel environment and SSH key material are referenced there.

Branch-specific GitHub Actions validation for commit `84401e590c0356a2dc5c214879ca07aab65188e8` completed successfully:

- Aegis Phase 4 Validation, run `47813143155`: source validation and the unified PSS/Gatekeeper admission matrix passed. The image build/scan/attestation job was skipped by the workflow's event/path condition and is not claimed by this run.
- Phase 4 Security CI, run `47813143152`: the application test suite, Python/YAML validation, Gatekeeper manifest integrity, Kubeconform schema validation and pinned SOAR container build passed.

This earlier note is superseded by the Runtime dependency lock alignment below. The `httpx2` test-client dependency was removed from runtime requirements; the handler tests now use HTTPX's ASGI transport through the already hash-locked `httpx` test dependency. No `httpx2` runtime lock entry is required. The separate CI test-client import failure is addressed by commit [e3c72d4](https://github.com/serra-valle/Cybersecurity-portfolio/commit/e3c72d484a712494645c661870d3115cdd12bc44).

These CI results validate the configured automated checks only. They do not establish a live SOAR deployment, Wazuh integration, Falco runtime operation, or end-to-end containment. Release remains **INCOMPLETE / operational acceptance pending**.


### Runtime dependency lock alignment — 7 December 2026

- Removed the test-client-only `httpx2` entry from `app/requirements.txt`; runtime installation remains driven by the committed hash-locked `app/requirements.lock`.
- Kept test dependencies in the separate hash-locked test dependency set.
- Added a Phase 4 Security CI check that parses direct runtime requirements and fails when a requirement is absent from the runtime lock or its pinned version violates the declared specifier.
- Verified from the committed files that all five direct runtime requirements are present and compatible: FastAPI 0.163.1, Starlette 1.10.0 (floor >=1.3.1), Uvicorn 0.34.0, Kubernetes 32.0.1, and Pydantic 2.11.3.
- The container build continues to install the runtime lock with `pip install --require-hashes`; this update does not claim a new successful build until the workflow run completes.
- Operational acceptance remains pending. No live SOAR deployment, Wazuh integration, or containment validation is claimed by this dependency-only change.


## Reviewer follow-up — 9 December 2026

James independently reviewed the implementation, verified the five cited evidence-file SHA-256 hashes and two cited commits, and reproduced the SOAR and collector tests. His written status is: **“Accepted for implementation scope. Operational acceptance remains pending per your own acceptance matrix, and is conditional on items 1 and 2 above being resolved.”**

### Current CI diagnostics

- [Aegis Phase 4 Validation, run 47820516369](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47820516369): the unified PSS/Gatekeeper admission matrix passed. The Python job had one test import error because Starlette TestClient required `httpx2`; the image job was skipped.
- [Phase 4 Security CI, run 47820516306](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47820516306): both hash-locked installs and `pip check` passed. The runtime lock verifier itself stopped because `packaging` was not installed, so this run did not establish a requirements mismatch.

### Corrections committed

- [e3c72d4](https://github.com/serra-valle/Cybersecurity-portfolio/commit/e3c72d484a712494645c661870d3115cdd12bc44): replaced Starlette TestClient with HTTPX ASGITransport, relying on the existing hash-locked HTTPX test dependency rather than adding httpx2.
- [59d92ca](https://github.com/serra-valle/Cybersecurity-portfolio/commit/59d92cafe6d7f0e3db866427aeb9541ddb748889): changed the lock verifier to use pip's vendored packaging parser, removing the undeclared packaging import.

**Revalidation status: pending.** These corrections must pass both GitHub Actions workflows before the branch can be described as CI-green or merged. Operational acceptance remains pending as recorded in the acceptance matrix.


Both Phase 4 workflows now support manual dispatch. Run **Aegis Phase 4 Validation** and **Phase 4 Security CI** against branch `aegis-phase4-james-remediation-20261207`. The corrected code and verifier have not yet been confirmed by a fresh GitHub Actions run. Keep PR #3 in draft and do not merge until both current runs pass.