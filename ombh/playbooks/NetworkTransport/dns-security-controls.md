---
id: network-transport-dns-security-controls
name: "DNS and Subdomain Takeover"
domain: NetworkTransport
version: 1
severity: medium
description: "Reviews DNS records and domain ownership for dangling entries and takeover risk."
cwe: [CWE-350, CWE-1035]
owasp: [A02:2021]
tags: [dns, subdomain, takeover, cname]
triggers: ["subdomain takeover", "dangling dns", "dns security", "domain verification"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/350.html
  - https://cwe.mitre.org/data/definitions/1035.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# DNS and Subdomain Takeover

## Overview
Dangling DNS records pointing to unclaimed cloud resources let others claim the name and serve content.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: subdomain takeover, dangling dns, dns security, domain verification.

## Detection Checklist
1. Confirm DNS records pointing to external services reference active claimed resources.
2. Check a monitoring process detects dangling CNAME and A records after resource deletion.
3. Verify domain verification records and mail authentication settings such as SPF, DKIM and DMARC are present.
4. Confirm DNS zone changes are reviewed and access-controlled.

## Safe Verification
- Audit test zone records and confirm every external target resolves to an owned active resource.
- Confirm DNS change permissions require review.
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
1. Remove DNS records when external resources are retired.
2. Monitor for dangling records and takeover fingerprints.
3. Restrict DNS management with MFA and change logging.

## CWE and OWASP Mapping
- CWE-350: https://cwe.mitre.org/data/definitions/350.html
- CWE-1035: https://cwe.mitre.org/data/definitions/1035.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-http-method-verb-tunneling`
- `network-transport-host-header-validation`
