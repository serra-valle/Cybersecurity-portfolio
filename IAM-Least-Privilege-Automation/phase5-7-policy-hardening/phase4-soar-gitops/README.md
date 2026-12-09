# Aegis Guardrail Phase 4: SOAR, Policy Enforcement and GitOps

**Repository:** [Cybersecurity-portfolio](https://github.com/serra-valle/Cybersecurity-portfolio)  
**Branch:** [aegis-phase4-james-remediation-20261207](https://github.com/serra-valle/Cybersecurity-portfolio/tree/aegis-phase4-james-remediation-20261207)  
**Latest remediation commit:** [59d92ca](https://github.com/serra-valle/Cybersecurity-portfolio/commit/59d92cafe6d7f0e3db866427aeb9541ddb748889)  
**Status:** Implementation complete; operational acceptance pending.

## Overview

Phase 4 implements a controlled Kubernetes response path, Gatekeeper audit-event export, and declarative security-policy enforcement. The work includes a FastAPI SOAR service, Wazuh Active Response components, a Gatekeeper audit exporter, Calico quarantine policy, unified Kubernetes Pod Security Admission (PSS) and Gatekeeper controls, and CI validation.

James's written review records: **“Accepted for implementation scope. Operational acceptance remains pending per your own acceptance matrix, and is conditional on items 1 and 2 above being resolved.”** This is implementation-scope acceptance only, not operational acceptance.

## Architecture

See [Architecture](docs/ARCHITECTURE.md), [Acceptance Matrix](docs/ACCEPTANCE_MATRIX.md), [Deployment Runbook](docs/DEPLOYMENT_RUNBOOK.md), and the [Phase 4 Submission Report](docs/PHASE4_SUBMISSION_REPORT.md).

### SOAR response path

1. Falco/Wazuh detections for the configured Aegis rules are received by Wazuh Active Response.
2. The Active Response components validate the expected agent, rule IDs and command, then place events in a durable spool.
3. The dispatcher retries delivery and signs the request body using HMAC-SHA256.
4. The request reaches the FastAPI SOAR service through the documented loopback-only tunnel and port-forward path.
5. The service validates the request and Kubernetes response target before attempting the configured response.

The implementation includes request authentication, timestamp freshness checks, allowlists, workload checks, audit annotations, idempotent handling, a dedicated ServiceAccount and restricted RBAC.

The configured 300-second timestamp window is a freshness check, not nonce-based replay prevention.

### Quarantine enforcement

Quarantine uses a dedicated Calico tier and GlobalNetworkPolicy with explicit ingress and egress `Deny` actions. This is required because Kubernetes NetworkPolicies are additive and a deny policy does not override another matching allow policy.

Controlled direct-IP tests verified ingress and egress blocking, including while an overlapping Kubernetes allow policy selected the test workload. Recovery was also tested. See the evidence references in the [submission report](docs/PHASE4_SUBMISSION_REPORT.md).

The SOAR response path remains fail-closed. `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED=false` blocks all response actions, including quarantine, and keeps readiness NotReady. Do not change this setting until the target-cluster acceptance sequence is completed and approved.

### Gatekeeper audit export

The read-only exporter processes persisted violations for the Aegis container-security and image-integrity constraints. It writes normalized JSONL events and maintains durable checkpoint state.

The exporter validates audit snapshots, detects incomplete or truncated results, tracks violation transitions, and avoids resolving findings from incomplete snapshots. Wazuh collection configuration and rules 100503/100504 are included, but live ingestion into Wazuh has not been verified.

## Repository layout

- `app/aegis_soar/`: FastAPI webhook, authentication, normalization and Kubernetes response logic.
- `app/tests/`: SOAR application tests.
- `collectors/`: Gatekeeper audit exporter and tests.
- `platform/kubernetes/`: SOAR deployment, RBAC, network policy, namespaces and admission controls.
- `platform/falco/`: Falco rule source and ConfigMap generator.
- `wazuh/`: Active Response, dispatcher, manager rules and agent collection configuration.
- `ops/systemd/`: SOAR port-forward and reverse-tunnel service units.
- `docs/`: architecture, acceptance matrix, runbook, image review, delivery status and submission report.
- `.github/workflows/`: Phase 4 validation and security CI workflows.

## Security and deployment controls

- The SOAR container is configured to run as a non-root user with a read-only root filesystem, dropped capabilities and no-new-privileges.
- Runtime Python dependencies are installed from the hash-locked runtime requirements file.
- Downloaded CI tools are checked against published checksums.
- SOAR ingress is restricted by the Kubernetes policy manifest. The host-originated loopback port-forward path still requires validation on the target cluster.
- Pod deletion remains disabled. The SOAR Role does not include the Pod-delete verb.
- Keep `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED=false`, `AEGIS_DELETE_UNMANAGED_PODS=false`, and `AEGIS_EVICT_RULE_IDS=""` until the relevant operational acceptance and approval are complete.
- Keep the HMAC secret outside Git and provision it securely to each required component.

## Validation status

### Controlled validation completed

- Calico direct-IP quarantine isolation, including an overlapping Kubernetes allow policy.
- Calico recovery test.
- Unified PSS/Gatekeeper admission matrix:
  - Secure Pod admitted.
  - Privileged Pod rejected by PSS.
  - Writable-root-filesystem Pod rejected by Gatekeeper.
  - Image without a SHA-256 digest rejected by Gatekeeper.
- Earlier CI runs passed source validation, policy checks, Falco rule validation, Kustomize validation, and the pinned container build on the commits tested.

### Latest branch CI

The latest recorded commit is `cd784aa5b4a58453a69776b68492090ac4ed1fee`.

| Workflow | Run | Result |
|---|---|---|
| Aegis Phase 4 Validation | [47820516369](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47820516369) | Pre-fix run: admission matrix passed; one SOAR test import failed because Starlette TestClient required `httpx2`; image job skipped. |
| Phase 4 Security CI | [47820516306](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47820516306) | Pre-fix run: hash-locked installs passed, but the verifier stopped because `packaging` was not installed. It did not establish a requirements-lock mismatch. |

Corrections are committed after these diagnostic runs: [e3c72d4](https://github.com/serra-valle/Cybersecurity-portfolio/commit/e3c72d484a712494645c661870d3115cdd12bc44) changes the test harness to HTTPX ASGITransport using the existing locked `httpx` dependency; [59d92ca](https://github.com/serra-valle/Cybersecurity-portfolio/commit/59d92cafe6d7f0e3db866427aeb9541ddb748889) uses pip-vendored packaging in the runtime lock verifier. Revalidation of both workflows is pending. Do not treat the branch as CI-green until those runs pass.

Earlier successful runs apply only to their tested commits:

- [Aegis Phase 4 Validation 47813143155](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47813143155): source validation and admission matrix passed; image job skipped.
- [Phase 4 Security CI 47813143152](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/47813143152): configured application, manifest, schema and container checks passed.

Historical image-security evidence is available in [run 44134158272](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44134158272), [run 44137127343](https://github.com/serra-valle/Cybersecurity-portfolio/actions/runs/44137127343), and [provenance attestation 68748948](https://github.com/serra-valle/Cybersecurity-portfolio/attestations/68748948). These are historical artifact validations, not validations of the latest branch commit.

## Operational acceptance still pending

The following have not been demonstrated end to end:

- SOAR application running and ready in the target cluster.
- Wazuh Manager Active Response and dispatcher execution.
- Live Wazuh alert delivery to SOAR.
- Gatekeeper audit-event ingestion and Wazuh rule evaluation.
- Live Falco runtime/driver verification and reconciliation with the deployed Helm release.
- SOAR-initiated quarantine and Service EndpointSlice removal.
- Complete detection-to-response containment evidence.

The latest deployment attempt did not result in a running SOAR Pod. No live containment action is claimed. Keep the response and deletion safeguards disabled until the operational acceptance checks pass.

## Evidence

The following timestamped records are retained in the repository:

- Calico direct-IP acceptance: `evidence/phase4/20261203T083723Z/calico-direct-ip-acceptance.txt`
- Unified quarantine acceptance: `evidence/phase4/20261203T084844Z/unified-quarantine-acceptance.txt`
- Calico recovery acceptance: `evidence/phase4/20261203T113817Z-calico-recovery-verified/calico-recovery-acceptance.txt`
- Gatekeeper admission/audit results: `evidence/phase4/20261203T112703Z-admission-audit/01-admission-audit-results.txt`
- Final validation record: `evidence/phase4/20261203T121310Z-final-validation/test-results.txt`

See [PHASE4_SUBMISSION_REPORT.md](docs/PHASE4_SUBMISSION_REPORT.md) for the corresponding SHA-256 values and the consolidated delivery record.


Manual revalidation is enabled for both workflows. In GitHub Actions, run **Aegis Phase 4 Validation** and **Phase 4 Security CI** against `aegis-phase4-james-remediation-20261207`. The corrected branch must pass both workflows before it is described as CI-green or merged.