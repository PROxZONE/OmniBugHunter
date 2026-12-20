---
id: secure-development-secure-code-review
name: "Secure Code Review Checklist"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews security-focused code review practices for changes."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [code-review, checklist, review, secure]
triggers: ["secure code review", "code review checklist", "security review", "pull request review"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Secure Code Review Checklist

## Overview
Consistent reviewer checklists catch authorization, input and secret mistakes before merge.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: secure code review, code review checklist, security review, pull request review.

## Detection Checklist
1. Confirm reviews check authentication, authorization, input handling, output encoding, secrets and error handling for changed code.
2. Check high-risk changes such as auth and crypto require a second security-aware reviewer.
3. Verify review comments are resolved and security tests accompany fixes.
4. Confirm review coverage includes configuration and infrastructure changes.

## Safe Verification
- Sample recent test pull requests and confirm security checklist items were considered and documented.
- Confirm a deliberately unsafe test change is flagged by the review process.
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
1. Add a short security checklist to the pull request template.
2. Require security review for sensitive paths and code owners.
3. Track recurring review findings and feed them into training and linters.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-security-unit-tests`
- `secure-development-sast-integration`
