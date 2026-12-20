---
id: network-transport-outbound-egress-filtering
name: "Outbound Egress Filtering"
domain: NetworkTransport
version: 1
severity: medium
description: "Reviews outbound network restrictions for workloads."
cwe: [CWE-923, CWE-918]
owasp: [A02:2021]
tags: [egress, firewall, outbound, network]
triggers: ["egress filtering", "outbound allowlist", "network egress", "data exfiltration"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/923.html
  - https://cwe.mitre.org/data/definitions/918.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Outbound Egress Filtering

## Overview
Unrestricted outbound access makes data exfiltration and command-and-control easier after a compromise.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: egress filtering, outbound allowlist, network egress, data exfiltration.

## Detection Checklist
1. Confirm workloads can reach only approved destinations and ports through egress policy.
2. Check metadata endpoints, private ranges and unauthorized clouds are blocked from application tiers.
3. Verify DNS resolution for workloads is controlled and monitored.
4. Confirm proxy logs record outbound connections for sensitive services.

## Safe Verification
- Review test egress rules and confirm an unapproved destination is blocked while an approved test endpoint works.
- Confirm logs record allowed outbound requests.
- Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: medium.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Apply default-deny egress with explicit allowlists per workload.
2. Route HTTP traffic through authenticated proxies with logging.
3. Review egress rules on workload changes and alert on anomalies.

## CWE and OWASP Mapping
- CWE-923: https://cwe.mitre.org/data/definitions/923.html
- CWE-918: https://cwe.mitre.org/data/definitions/918.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-tls-version-cipher-policy`
- `network-transport-hsts-enforcement`
