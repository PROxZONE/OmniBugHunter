---
id: secure-development-code-review-gates
name: "Pre-Merge Security Gates"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews branch protection and required security checks before merge."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [gates, merge, ci, policy]
triggers: ["pre-merge gates", "security gate", "branch protection", "merge checks"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Pre-Merge Security Gates

## Overview
Automated gates keep secrets, vulnerable dependencies and failing security tests out of the main branch.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: pre-merge gates, security gate, branch protection, merge checks.

## Detection Checklist
1. Confirm branch protection requires reviews, status checks and prevents force pushes for main branches.
2. Check secret scanning, dependency review, SAST and tests are required checks.
3. Verify bypass permissions are limited and audited.
4. Confirm release branches inherit the same protections.

## Safe Verification
- Inspect branch protection settings in a test repository and confirm required checks match the security policy.
- Confirm a failing test check blocks merge.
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
1. Enable branch protection with required status checks and review rules.
2. Limit and audit admin bypass.
3. Keep merge queues running the same security checks.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-developer-security-training`
- `secure-development-api-design-review`
