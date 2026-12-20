---
id: api-security-api-rate-limiting
name: "API Rate Limiting and Quotas"
domain: ApiSecurity
version: 1
severity: medium
description: "Reviews API throttling, quotas and response behavior under load."
cwe: [CWE-770, CWE-799]
owasp: [A01:2021]
tags: [rate-limit, quota, api, throttle]
triggers: ["api rate limiting", "request quota", "throttling", "abuse protection"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/770.html
  - https://cwe.mitre.org/data/definitions/799.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# API Rate Limiting and Quotas

## Overview
Unlimited API calls enable data harvesting, resource exhaustion and credential testing at scale.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: api rate limiting, request quota, throttling, abuse protection.

## Detection Checklist
1. Confirm rate limits exist per key, user, IP and endpoint with documented quotas.
2. Check limits are enforced in a shared store across instances.
3. Verify 429 responses include Retry-After and do not leak internal details.
4. Confirm expensive endpoints have stricter limits and pagination caps.

## Safe Verification
- Send a bounded burst of test requests to a documented endpoint and confirm throttling starts at the configured threshold.
- Confirm limits survive a test request to a second app instance.
- Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment.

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
1. Apply token-bucket or sliding-window limits in shared infrastructure.
2. Vary limits by risk level and authenticated identity.
3. Monitor for clients consistently hitting limits and alert on anomalies.

## CWE and OWASP Mapping
- CWE-770: https://cwe.mitre.org/data/definitions/770.html
- CWE-799: https://cwe.mitre.org/data/definitions/799.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-api-versioning-lifecycle`
- `api-security-openapi-contract-validation`
