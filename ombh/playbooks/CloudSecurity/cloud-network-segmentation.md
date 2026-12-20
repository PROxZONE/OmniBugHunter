---
id: cloud-security-cloud-network-segmentation
name: "Cloud Network Segmentation"
domain: CloudSecurity
version: 1
severity: high
description: "Reviews network boundaries between public, application, data and management tiers."
cwe: [CWE-923, CWE-284]
owasp: [A05:2021]
tags: [network, vpc, segmentation, firewall]
triggers: ["network segmentation", "vpc design", "security group", "firewall rules"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/923.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Cloud Network Segmentation

## Overview
Flat networks let one compromised service reach databases and management interfaces.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: network segmentation, vpc design, security group, firewall rules.

## Detection Checklist
1. Confirm public subnets only host internet-facing load balancers and gateways.
2. Check security groups and firewall rules deny by default and allow only required flows.
3. Verify databases and management endpoints are private and reachable only from app tiers.
4. Confirm management access uses bastion or session tooling with MFA and logging.

## Safe Verification
- Review rule sets for public ingress to data and management ports.
- Confirm a test service in one tier cannot connect to a restricted test port in another tier.
- Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: high.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Use deny-by-default security groups and private subnets for data services.
2. Restrict management access through audited session tools.
3. Review network rules on change and model them in infrastructure as code.

## CWE and OWASP Mapping
- CWE-923: https://cwe.mitre.org/data/definitions/923.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-cloud-logging-audit`
- `cloud-security-serverless-function-permissions`
