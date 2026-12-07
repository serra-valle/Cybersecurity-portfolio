# Aegis Guardrail Phase 4 Delivery and Remediation Report

**Updated:** 7 December 2026  
**Prepared by:** Security Engineering  
**Repository:** `serra-valle/Cybersecurity-portfolio`  
**Remediation branch:** `aegis-phase4-james-remediation-20261207`  
**Acceptance state:** Implementation-complete; operational acceptance pending

## 1. Executive summary

James accepted Phase 4 as implementation-complete, with operational acceptance pending. His review recognized the honest separation of source tests, CI results, lab evidence and live deployment status; the Gatekeeper exporter hardening; the scoped Kubernetes response permissions; the image supply-chain controls; and the diagnostics added for the ARM64 smoke-test timeout.

This report records the accepted implementation and the remediation requirements from that review. It does not present source-level tests as live operational proof.

The principal environment dependency is the absence of an available live Wazuh Manager. This limitation is known to the project stakeholders. The Wazuh Active Response and dispatcher integration files, Gatekeeper-to-Wazuh collection configuration and supporting rules exist in the repository, but cannot be installed, exercised or accepted end to end without the Manager. Wazuh-dependent alert ingestion, manager-side rule evaluation, Active Response execution and the full detection-to-response chain therefore remain unverified. Work that can be performed independently, including application tests, queue tests, Calico policy validation, Kubernetes manifest hardening and CI improvements, does not need to wait for Wazuh.

## 2. Accepted implementation

### 2.1 SOAR service and response controls

The FastAPI service implements HMAC-SHA256 request authentication, request-size enforcement, timestamp freshness validation, agent/rule/namespace allowlists, Kubernetes response-target checks and restricted response operations. It uses a dedicated ServiceAccount and namespaced RBAC. Pod deletion is not granted.

The configured timestamp window is 300 seconds. This limits the age of accepted signed requests but is not nonce-based replay protection and does not guarantee one-time processing.

The service checks the original event time for maximum alert age. The dispatcher must preserve that original event timestamp when retrying an event; it must not replace the event time with the time of each delivery attempt.

### 2.2 Alert durability

The repository includes a durable spool and dispatcher path with retry limits, dead-letter handling, duplicate protection, chronological event naming and per-event error handling. The acceptance scope includes ensuring that an expired or repeatedly failing event cannot block later queue entries, and that a 503 response cannot leave an event retrying indefinitely.

The associated unit tests cover the queue and delivery behaviours. These results establish tested source behaviour only; live Wazuh execution remains pending.

### 2.3 Calico quarantine isolation

The selected quarantine mechanism is Calico GlobalNetworkPolicy with explicit ingress and egress `Deny` actions in a dedicated Calico tier. This is intentional: Kubernetes NetworkPolicies are additive, so a Kubernetes deny-all policy alone cannot override another matching allow policy.

The recorded lab acceptance tests used direct Pod IP connectivity checks and an additional Kubernetes allow policy that selected the quarantined Pod. In the tested namespaces, ingress and egress probes were blocked while the overlapping allow policy remained present. Recovery was also tested.

Evidence references:
- `evidence/phase4/20261203T083723Z/calico-direct-ip-acceptance.txt`, SHA-256 `90eb0fea0c76f9a944d30d2ced02eaf8ada9bfe4e40f0121748c6c01eb91cc91`.
- `evidence/phase4/20261203T084844Z/unified-quarantine-acceptance.txt`, SHA-256 `be454208be700776f47862178379d05b6cb7500c2af0027e06626c0801e1387c`.
- `evidence/phase4/20261203T113817Z-calico-recovery-verified/calico-recovery-acceptance.txt`, SHA-256 `e4c37c5e19c50f61dc3c3b6bd6299f124ffd4d994964ef65d20e6137e0b7632d`.

These records demonstrate the tested Calico dataplane behaviour. They do not demonstrate that the SOAR service initiated quarantine, that EndpointSlice removal occurred through the response handler, or that Wazuh delivered an alert to SOAR.

### 2.4 Gatekeeper audit exporter

The exporter includes truncation detection, completed-audit validation, fail-closed checkpoint handling, atomic checkpoint writes and transition tracking. An incomplete audit snapshot must not cause previously observed violations to be marked resolved.

The 12 exporter tests were reported as passing in the reviewed CI evidence. Live Gatekeeper polling and delivery of the resulting records into Wazuh remain unverified because the Wazuh Manager environment is unavailable.

### 2.5 Falco

Falco rule and configuration validation can be performed independently of Wazuh. Repository-level validation has been recorded. Falco is not technically dependent on Wazuh to execute runtime detection.

What remains unavailable is the Wazuh-dependent telemetry and response integration. Live Falco runtime/driver verification, reconciliation with the deployed Helm release and the Falco-to-Wazuh-to-SOAR chain must be reported separately. No eBPF-backed operational path is claimed without live driver evidence.

### 2.6 Container supply chain and CI

The reviewed implementation includes a digest-pinned Python base image, hash-locked Python dependencies, a non-root runtime, read-only root filesystem, dropped capabilities, no-new-privileges, multi-architecture image validation, Trivy scanning, SBOM generation and signed provenance.

The SOAR image pinned in the Deployment is:
`ghcr.io/serra-valle/aegis-soar@sha256:7cfb86923d5110aeec3241641fee94eef9324a7bfeaaa751d50fb6f4f856f0dc`.

The latest previously recorded successful security CI run was `47799598624`, on commit `9d0adef9122f24715472f72fa18c384efc1d350a`. That run validated the scope configured in `phase4-security-ci.yml`; it did not prove Wazuh integration, live Falco operation, or end-to-end containment. Remediation-branch CI must be assessed from its own run result after the new branch changes are pushed.

## 3. Attestation and controlled rollout

The configuration value `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED=false` blocks **all response actions, including quarantine**. The readiness endpoint also depends on this value, so the Deployment remains NotReady while it is false. It is not merely a gate for destructive Pod deletion.

The value must remain false until the live enforcement prerequisites are verified. The controlled enablement sequence is:

1. Confirm the intended cluster context, namespace labels, Calico tier and GlobalNetworkPolicy.
2. Verify the Calico policy selects the exact quarantine label and explicitly denies both ingress and egress.
3. Repeat the adversarial test with a second Kubernetes allow policy selecting the same test Pod; confirm both directions remain blocked.
4. Verify normal traffic before quarantine and recovery after quarantine removal.
5. Verify the SOAR response-target and Service endpoint-selector contract, including EndpointSlice removal where required.
6. Confirm the SOAR ingress boundary and the loopback-only Wazuh reverse-tunnel/port-forward path.
7. Review the evidence, confirm no Pod-delete permission is present, and obtain the required operational approval.
8. Only then change the attestation to true through a reviewed deployment change, roll out the Deployment, and verify readiness and response behaviour using a controlled test event.
9. If any check fails, revert the attestation to false and keep response disabled.

No one should set the flag to true merely to make readiness pass.

## 4. Eviction and evidence preservation

Rule 100502 can match legitimate terminal-shell activity, including an authorized `kubectl exec`. It must not automatically trigger destructive deletion. A zero-grace Pod deletion can destroy volatile and workload evidence.

The current safe posture is to preserve the Pod, keep automatic deletion disabled and omit the Pod-delete verb from the Role. Before any future, separately approved deletion, responders must preserve the Pod description and labels, owner references, namespace and node identity, container status, relevant logs, Kubernetes events, relevant audit records, network-policy and EndpointSlice state, and any application-specific volatile evidence available. Evidence should be timestamped, access-controlled and hashed before deletion is considered. Controller-managed Pods require additional care because deleting them can result in an unquarantined replacement.

## 5. Wazuh dependency and operational acceptance

A live Wazuh Manager was not available for this work. This is an acknowledged environment dependency, not a completed integration. The following remain unverified until the Manager is restored and access is provided:

- Installation and configuration of the Active Response and dispatcher on the Manager.
- Live alert delivery and manager-side rule evaluation.
- Durable spool delivery from the Manager to the SOAR endpoint.
- Gatekeeper JSONL ingestion and rules 100503/100504 alert generation.
- Falco-to-Wazuh telemetry delivery.
- End-to-end detection, authenticated delivery, response and containment.

Falco rule validation, Python unit tests, queue tests, exporter tests, Kubernetes policy tests and CI improvements can be completed without Wazuh and should continue independently.

## 6. Current deployment safety state

The last recorded deployment attempt created the SOAR Service, Deployment, ServiceAccount, RBAC, ConfigMap and HMAC Secret. The SOAR Pod did not reach Running because containerd reported an incomplete image record for the pinned GHCR digest, resulting in CreateContainerError. The Deployment was scaled to zero and no SOAR application instance was accepted as running.

The deployment configuration recorded:
- `AEGIS_NETWORK_POLICY_ENFORCEMENT_CONFIRMED=false`.
- `AEGIS_DELETE_UNMANAGED_PODS=false`.
- `AEGIS_EVICT_RULE_IDS=""`.
- No Pod-delete permission in the SOAR Role.

No automated containment was executed. The environment must not be described as operationally ready.

## 7. Remediation status

James's review is the acceptance baseline. The remediation branch is intended to address the remaining source, CI and documentation items without reopening Phase 3 or replacing existing evidence.

| Review area | Current position |
|---|---|
| Calico explicit-deny isolation and overlapping allow-policy test | Existing lab evidence recorded; preserve and reference it |
| Original event time, maximum age, bounded retry, DLQ, chronological order and continue-past-stuck-event behaviour | Present in source/test scope; rerun full tests on remediation branch |
| HTTP, allowlist, secret, spool, duplicate, retry, ordering and age tests | Present in source/test scope; rerun full tests on remediation branch |
| Timestamped raw admission, audit and Calico evidence | Existing evidence records must be retained; verify all required raw outputs and hashes are committed |
| Attestation semantics and controlled rollout | Clarified in this report; status documents must match |
| Eviction safety and delete RBAC | Deletion remains disabled and delete permission absent |
| CI triggers, immutable action references, checksum verification and schema validation | Remediation CI must pass on the branch; do not infer success from the earlier run |
| SOAR namespace ingress boundary | Policy manifest added; host-origin port-forward behaviour must be validated against the actual cluster topology |
| Dispatcher/exporter systemd sandboxing | Existing unit hardening must be retained and verified |
| Repeatable test workload and Service manifests | Confirm repository fixtures and acceptance procedure before live rollout |
| Wazuh integration and end-to-end containment | Pending live Wazuh Manager availability |

## 8. Final status

Phase 4 remains **implementation-complete with operational acceptance pending**, consistent with James's acceptance.

The strongest verified outcomes are the SOAR and exporter implementation, the recorded unit-test results, the Calico isolation lab evidence including an overlapping Kubernetes allow policy, the Gatekeeper exporter safeguards, and the hardened image supply-chain work.

The live Wazuh integration, runtime telemetry chain, SOAR deployment readiness and end-to-end containment have not been demonstrated. Those items remain release blockers. No claim of production deployment or successful Wazuh-driven containment is made.
