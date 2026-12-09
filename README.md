# Cybersecurity Engineering Portfolio

**Cloud Security | IAM Engineering | Detection Engineering | Kubernetes Security | SOAR | Security Operations**

This repository contains my cybersecurity engineering work across cloud infrastructure, identity security, policy enforcement, runtime detection, security automation, and incident response.

I build and validate security controls through working implementations, automated testing, adversarial validation, CI/CD pipelines, technical reports, and retained evidence.

**[LinkedIn](https://www.linkedin.com/in/olamilekan-adigun/) · [GitHub](https://github.com/serra-valle)**

[![Aegis Security Guardrail](https://github.com/serra-valle/Cybersecurity-portfolio/actions/workflows/aegis-guardrail.yml/badge.svg)](https://github.com/serra-valle/Cybersecurity-portfolio/actions/workflows/aegis-guardrail.yml)

---

## Featured Engineering Work

### 01. Project Aegis | Cloud Security and Policy-as-Code

A multi-phase security engineering project that evolved from AWS IAM and infrastructure security automation into multi-cloud guardrails, Kubernetes admission enforcement, runtime detection, and SOAR response engineering.

| Phase | Engineering deliverables |
|---|---|
| Phase 1 | AWS IAM least-privilege analysis, CloudTrail review, permission reduction and Terraform policy refactoring |
| Phase 2 | Continuous identity monitoring, scheduled Lambda automation, ghost-role detection, SNS reporting and SCP controls |
| Phase 3 | Cloud Security Posture Management, IAM and S3 security analysis, cross-account trust review and event-driven remediation |
| Phase 3.5 | Proactive Terraform plan evaluation using OPA and Rego |
| Phase 4 | Rego policy hardening, semantic CIDR evaluation and automated policy unit testing |
| Advanced Policy Engineering | AWS, Azure and Kubernetes guardrails, Terraform plan analysis, Gatekeeper admission and CI enforcement |
| Runtime Detection | Falco, Kubernetes Pod Security Standards, Gatekeeper and Wazuh event integration |
| SOAR and GitOps | FastAPI response service, Wazuh Active Response, durable Gatekeeper audit exporter, Calico quarantine and recovery controls |

**Selected engineering results**

- Reduced target IAM role permissions from 67 to 3.
- Achieved a 96% reduction in the reviewed permissions.
- Implemented event-driven cross-account remediation with a recorded execution time of approximately 337 ms.
- Expanded Terraform/Rego regression coverage to 49 passing tests.
- Validated Kubernetes admission controls against compliant and deliberately insecure workloads.
- Demonstrated controlled Falco event ingestion and Wazuh manager rule matching, including two runtime event types.
- Implemented and tested Calico quarantine isolation and recovery against overlapping Kubernetes network policies.

**Project documentation and implementation**

- [IAM Least Privilege Automation: Phases 1–4](IAM-Least-Privilege-Automation/README.md)
- [Continuous Identity Guarding](IAM-Least-Privilege-Automation/%20continuous-identity-guarding/README.md)
- [Aegis CSPM Engine](IAM-Least-Privilege-Automation/project-aegis/)
- [Cross-Account Remediation Engine](IAM-Least-Privilege-Automation/aegis-remediation-engine/README.md)
- [Advanced Policy-as-Code and Multi-Cloud Guardrails](IAM-Least-Privilege-Automation/phase5-7-policy-hardening/README.md)
- [Phase 3 Runtime Detection and Wazuh Integration](IAM-Least-Privilege-Automation/phase5-7-policy-hardening/phase3-runtime-detection/README.md)
- [Phase 4 SOAR and GitOps Implementation](https://github.com/serra-valle/Cybersecurity-portfolio/tree/aegis-phase4-james-remediation-20261207/IAM-Least-Privilege-Automation/phase5-7-policy-hardening/phase4-soar-gitops)
- [Phase 4 Technical Submission Report](https://github.com/serra-valle/Cybersecurity-portfolio/blob/aegis-phase4-james-remediation-20261207/IAM-Least-Privilege-Automation/phase5-7-policy-hardening/phase4-soar-gitops/docs/PHASE4_SUBMISSION_REPORT.md)
- [Phase 4 Architecture](https://github.com/serra-valle/Cybersecurity-portfolio/blob/aegis-phase4-james-remediation-20261207/IAM-Least-Privilege-Automation/phase5-7-policy-hardening/phase4-soar-gitops/docs/ARCHITECTURE.md)
- [Phase 4 Acceptance Matrix](https://github.com/serra-valle/Cybersecurity-portfolio/blob/aegis-phase4-james-remediation-20261207/IAM-Least-Privilege-Automation/phase5-7-policy-hardening/phase4-soar-gitops/docs/ACCEPTANCE_MATRIX.md)
- [Phase 4 Deployment Runbook](https://github.com/serra-valle/Cybersecurity-portfolio/blob/aegis-phase4-james-remediation-20261207/IAM-Least-Privilege-Automation/phase5-7-policy-hardening/phase4-soar-gitops/docs/DEPLOYMENT_RUNBOOK.md)

**CI/CD and validation**

- [Aegis Policy Guardrail Workflow](.github/workflows/aegis-guardrail.yml)
- [Aegis Phase 4 Validation Workflow](.github/workflows/aegis-phase4-ci.yml)
- [Phase 4 Security CI Workflow](.github/workflows/phase4-security-ci.yml)
- [Phase 4 Validation Runs](https://github.com/serra-valle/Cybersecurity-portfolio/actions)

---

### 02. Detection Engineering | Sigma and MITRE ATT&CK

Developed detection rules from controlled attack simulations, mapped to MITRE ATT&CK and organized by detection category.

| Detection rule | ATT&CK |
|---|---|
| SSH Brute Force | T1110.001 |
| Network Port Scan | T1046 |
| SQL Injection Attempt | T1190 |
| Phishing Malicious Attachment | T1566.001 |

[Detection rules](sigma-rules/README.md) · [Rule repository](sigma-rules/rules/)

### 03. Security Operations | Web Attack and Defence

Built and tested a web application security environment using DVWA, PrestaShop, ModSecurity and OWASP Core Rule Set.

Work included SQL injection, XSS, directory enumeration, brute-force simulation, WAF enforcement, audit-log inspection and application hardening.

- [Technical project report](project-2-web-attack-defence/README.md)
- [Project evidence and screenshots](project-2-web-attack-defence/)

### 04. Network Security | Honeypot and Incident Investigation

Deployed Cowrie as an SSH honeypot, conducted reconnaissance and controlled attack simulations, captured network traffic and documented findings.

- [Project documentation](project-1-honeypot/README.md)
- [Security incident report (PDF)](project-1-honeypot/Security_Incident_Report_Portfolio.pdf)
- [Security incident report (DOCX)](project-1-honeypot/Security_Incident_Report_Portfolio.docx)
- [Network capture](project-1-honeypot/cowrie_capture.pcap)

---

## Core Engineering Stack

| Domain | Technologies |
|---|---|
| Cloud and IAM | AWS, Azure, IAM, CloudTrail, IAM Access Analyzer, Lambda, EventBridge, SNS, STS, SCP |
| Infrastructure and policy | Terraform, OPA, Rego, Conftest |
| Kubernetes and containers | Kubernetes, Gatekeeper, Kind, Calico, Pod Security Standards |
| Detection and response | Falco, Wazuh, Sigma, MITRE ATT&CK, SOAR |
| Security operations | ELK Stack, Filebeat, Kibana, Cowrie, Wireshark |
| Automation and CI/CD | Python, boto3, FastAPI, GitHub Actions, Git |
| Security testing | Nmap, sqlmap, Metasploit, Hydra, Linux |

---

[LinkedIn](https://www.linkedin.com/in/olamilekan-adigun/) · [GitHub](https://github.com/serra-valle)

