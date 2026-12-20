---
id: secure-development-api-design-review
name: "Secure API Design Review"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews API designs before implementation for authorization and abuse resistance."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [api, design, review, contract]
triggers: ["api design review", "secure api design", "api contract review", "threat model api"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Secure API Design Review

## Overview
API design decisions around identity, scoping and limits are hard to retrofit later.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: api design review, secure api design, api contract review, threat model api.

## Detection Checklist
1. Confirm the design defines authentication, per-object authorization, rate limits and input schemas.
2. Check sensitive operations require explicit permissions and audit events.
3. Verify pagination, bulk operations and export paths are bounded.
4. Confirm error formats and versioning are documented before build.

## Safe Verification
- Review a test API design document and confirm each endpoint lists identity, authorization, inputs, limits and audit.
- Confirm ambiguous design points are resolved before implementation.
- Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems.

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
1. Include security requirements in API design templates and reviews.
2. Define shared error, pagination and authorization patterns.
3. Review designs for high-risk endpoints with security engineers.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-architecture-review-checklist`
- `secure-development-release-readiness-checklist`
