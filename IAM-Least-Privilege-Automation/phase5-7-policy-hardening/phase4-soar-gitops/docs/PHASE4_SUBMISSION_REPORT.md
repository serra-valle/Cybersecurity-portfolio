# Aegis Guardrail Phase 4 Submission Report

**Updated:** 7 December 2026  
**Repository:** [serra-valle/Cybersecurity-portfolio](https://github.com/serra-valle/Cybersecurity-portfolio)  
**Branch:** [aegis-phase4-james-remediation-20261207](https://github.com/serra-valle/Cybersecurity-portfolio/tree/aegis-phase4-james-remediation-20261207)  
**Latest remediation commit:** [59d92ca](https://github.com/serra-valle/Cybersecurity-portfolio/commit/59d92cafe6d7f0e3db866427aeb9541ddb748889)  
**Status:** Implementation complete; operational acceptance pending.

## 1. Summary

Phase 4 delivers the source implementation for Kubernetes security response, Gatekeeper audit export to Wazuh, and declarative policy enforcement.

The implementation includes the FastAPI SOAR service, Wazuh Active Response and dispatcher components, a durable Gatekeeper audit exporter, Calico quarantine enforcement, unified Kubernetes Pod Security Standards (PSS) and Gatekeeper admission controls, and CI validation.

James's written review states: **“Accepted for implementation scope. Operational acceptance remains pending per your own acceptance matrix, and is conditional on items 1 and 2 above being resolved.”** I therefore record acceptance for implementation scope only, subject to the two conditions in that review. This is not operational acceptance. This report distinguishes implemented components and controlled test results from integrations that have not been verified in the live environment.

## 2. Delivered implementation

### SOAR service and response controls

The FastAPI service implements HMAC-SHA256 request authentication, timestamp freshness validation, request and source allowlists, Kubernetes response-target checks, audit annotations and idempotent handling. It uses a dedicated ServiceAccount and restricted RBAC.

The configured 300-second timestamp window limits request age. It is not nonce-based replay protection.

### Wazuh Active Response and alert delivery

The repository contains the Active Response script, dispatcher, durable spool, retry handling and Wazuh configuration fragments. The dispatcher preserves the original event timestamp and signs delivery requests with HMAC-SHA256.

The Wazuh Manager was not available for live integration. Manager-side installation, rule evaluation, dispatcher execution and alert delivery to SOAR remain unverified.

### Gatekeeper audit exporter

The exporter processes persisted violations for the Aegis container-security and image-integrity constraints. It writes normalized JSONL records and maintains durable checkpoint state.

The implementation includes audit snapshot validation, truncation detection, transition tracking, atomic checkpoint handling, retry limits and dead-letter handling. Wazuh collection configuration and rules 100503/100504 are included. Live Gatekeeper-to-Wazuh ingestion remains pending.

### Calico quarantine enforcement

Quarantine uses a dedicated Calico tier and GlobalNetworkPolicy with explicit ingress and egress `Deny` actions. This addresses the additive behaviour of Kubernetes NetworkPolicies, where a matching allow policy can continue to permit traffic.

Controlled direct-IP tests verified ingress and egress blocking while an overlapping Kubernetes allow policy selected the quarantined test workload. A recovery test was also completed.

### Unified PSS and Gatekeeper admission

The unified admission tests produced the expected outcomes:

| Test | Result |
|---|---|
| Secure Pod | Admitted |
| Privileged Pod | Rejected by PSS |
| Writable root filesystem | Rejected by Gatekeeper |
| Image without SHA-256 digest | Rejected by Gatekeeper |

### Falco and policy configuration

Falco rules, ConfigMap generation and Kubernetes policy manifests are included in the repository. Earlier CI validation passed Falco rule checks and Kustomize builds.

Live reconciliation with the deployed Helm release and verification of the Falco driver mode have not been completed. No live eBPF-backed Phase 4 runtime is claimed.

### Container and service hardening

The repository includes a hardened SOAR container configuration, hash-locked runtime dependencies, checksum verification for downloaded CI tools, and systemd sandbox controls for the port-forward and reverse-tunnel services.

Historical multi-architecture image scans and provenance records are linked below. They are not represented as validation of the latest remediation commit.

## 3. Controlled evidence

The following timestamped evidence files are retained in the repository:

| Evidence | SHA-256 |
|---|---|
| `evidence/phase4/20261203T083723Z/calico-direct-ip-acceptance.txt` | `90eb0fea0c76f9a944d30d2ced02eaf8ada9bfe4e40f0121748c6c01eb91cc91` |
| `evidence/phase4/20261203T084844Z/unified-quarantine-acceptance.txt` | `be454208be700776f47862178379d05b6cb7500c2af0027e06626c0801e1387c` |
| `evidence/phase4/20261203T113817Z-calico-recovery-verified/calico-recovery-acceptance.txt` | `e4c37c5e19c50f61dc3c3b6bd6299f124ffd4d994964ef65d20e6137e0b7632d` |
| `evidence/phase4/20261203T112703Z-admission-audit/01-admission-audit-results.txt` | `edf6bd982c42b1dff24e201ad7a38446c8c50651339e4950fb14a69f6a275cd0` |
| `evidence/phase4/20261203T121310Z-final-validation/test-results.txt` | `3c5a06646b67581f3cb8ab89c198d42d82e5844f11ecb522efdfb546319c025a` |

These records support the controlled Calico isolation, recovery and admission results described above. They do not demonstrate that Wazuh initiated a response or that SOAR completed live containment.

## 4. GitHub delivery and CI

**Repository:** [Cybersecurity-portfolio](https://github.com/serra-valle/Cybersecurity-portfolio)  
**Phase 4 directory:** `IAM-Least-Privilege-Automation/phase5-7-policy-hardening/phase4-soar-gitops/`  
**Branch:** [aegis-phase4-james-remediation-20261207](https://github.com/serra-valle/Cybersecurity-portfolio/tree/aegis-phase4-james-remediation-20261207)  
**Latest recorded implementation commit:** [cd784aa5b4a58453a69776b68492090ac4ed1fee](https://github.com/serra-valle/Cybersecurity-portfolio/commit/cd784aa5b4a58453a69776b68492090ac4ed1fee)

The branch contains the implementation and review remediation, including Calico explicit-deny enforcement, service hardening, checksum verification and runtime dependency consistency checks.

### Latest branch workflows

| Workflow | Run | Result |
|---|---|---|
| Aegis Phase 4 Validation | [47820516369](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47820516369) | Failed on the pre-fix PR merge commit. The unified PSS/Gatekeeper admission matrix passed. The Python job ran 50 tests but had one import error: Starlette's `TestClient` required `httpx2`, which was not installed. The image job was skipped. |
| Phase 4 Security CI | [47820516306](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47820516306) | Failed before evaluating dependency compatibility because the verifier imported an undeclared `packaging` module. Both hash-locked installs and `pip check` succeeded. This run did not demonstrate a runtime lock mismatch. |

The two failures above are diagnostic results from the pre-fix PR merge commit. Targeted corrections are committed on the remediation branch: [e3c72d4](https://github.com/serra-valle/Cybersecurity-portfolio/commit/e3c72d484a712494645c661870d3115cdd12bc44) replaces Starlette TestClient with HTTPX's ASGI transport, using the already hash-locked `httpx` test dependency and removing the `httpx2` import requirement; [59d92ca](https://github.com/serra-valle/Cybersecurity-portfolio/commit/59d92cafe6d7f0e3db866427aeb9541ddb748889) uses pip's vendored packaging parser in the lock verifier, avoiding an undeclared CI dependency. The corrected workflows must complete successfully before this branch is described as CI-green. Revalidation is pending.

### Earlier successful validation

- [Aegis Phase 4 Validation, run 47813143155](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47813143155): source validation and unified admission matrix passed. The image job was skipped.
- [Phase 4 Security CI, run 47813143152](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47813143152): the configured application tests, Python and YAML checks, Gatekeeper manifest integrity, Kubeconform schema validation and pinned container build passed.

These runs apply to commit `84401e590c0356a2dc5c214879ca07aab65188e8`, not the latest commit.

### Historical image security evidence

- [Manifest-pinned image validation, run 44134158272](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44134158272)
- [Consolidated image validation, run 44137127343](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137127343)
- [Gatekeeper exporter validation, run 44142985557](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44142985557)
- [GitHub provenance attestation 68748948](https://github.com/serra-valle/Cybersecurity-portfolio/attestations/68748948)

These are historical validations of the artifacts and commits associated with those runs. They do not establish that the latest remediation branch passed image build, scan or attestation.

## 5. Operational acceptance

The following items remain outstanding:

1. Deploy the SOAR service and verify that it reaches a healthy, ready state in the target cluster.
2. Install and execute Wazuh Active Response and the dispatcher on the Wazuh Manager.
3. Verify live alert delivery from Wazuh to the SOAR endpoint.
4. Verify Gatekeeper JSONL ingestion and Wazuh rules 100503/100504.
5. Reconcile Falco configuration with the deployed Helm release and capture the live driver mode.
6. Verify SOAR-initiated quarantine and Service EndpointSlice removal.
7. Capture a controlled end-to-end detection, authenticated delivery and containment event.
8. Re-run Aegis Phase 4 Validation and Phase 4 Security CI against the corrected remediation branch and record successful results. The pre-fix failures and corrective commits are documented in Section 4.

The latest recorded SOAR deployment attempt did not result in a running application Pod. The response safety settings therefore remain disabled:

- `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED=false`
- `AEGIS_DELETE_UNMANAGED_PODS=false`
- `AEGIS_EVICT_RULE_IDS=""`

The network-enforcement confirmation setting blocks all response actions, including quarantine, and keeps readiness NotReady. Pod deletion remains disabled, and the SOAR Role does not include the Pod-delete permission. These controls must remain in place until the target-cluster safety tests and operational approval are complete.

## 6. Final status

Phase 4 implementation and review remediation are recorded in the GitHub repository. Controlled Calico isolation and recovery tests, together with the unified PSS/Gatekeeper admission matrix, have passed. Earlier CI and image-security validations are retained with links to their exact runs.

Live Wazuh integration, SOAR deployment readiness, Falco runtime verification and end-to-end containment have not been demonstrated. The latest diagnostic CI runs failed before the corrective commits described in Section 4. Revalidation of those corrections remains pending.

**Final status: Implementation complete; operational acceptance pending.**


Manual revalidation is enabled for both workflows through GitHub Actions' **Run workflow** control. Run **Aegis Phase 4 Validation** and **Phase 4 Security CI** against branch `aegis-phase4-james-remediation-20261207`. Record the resulting run URLs and outcomes here after completion; until then, CI revalidation remains pending.