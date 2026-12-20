---
id: cloud-security-serverless-function-permissions
name: "Serverless Permission Scoping"
domain: CloudSecurity
version: 1
severity: medium
description: "Reviews serverless function roles, triggers and event input validation."
cwe: [CWE-269, CWE-284]
owasp: [A05:2021]
tags: [serverless, lambda, function, permissions]
triggers: ["serverless permissions", "function role", "lambda role", "event injection"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/269.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Serverless Permission Scoping

## Overview
Functions often share broad roles and trust event fields as internal input.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: serverless permissions, function role, lambda role, event injection.

## Detection Checklist
1. Confirm each function has a dedicated role with least-privilege permissions.
2. Check event data from gateways, queues and storage is validated as untrusted input.
3. Verify function environment variables and secrets are scoped and encrypted.
4. Confirm function URLs and triggers enforce authorization or signatures.

## Safe Verification
- Review a test function role for wildcard permissions and confirm only required resources are allowed.
- Confirm an unsigned or malformed test event is rejected.
- Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources.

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
1. Use one role per function with scoped resource permissions.
2. Validate all event sources and verify signatures for webhooks and queues.
3. Rotate secrets through the platform secret mechanism and monitor function errors.

## CWE and OWASP Mapping
- CWE-269: https://cwe.mitre.org/data/definitions/269.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-cloud-key-management`
- `cloud-security-public-storage-policy-audit`
