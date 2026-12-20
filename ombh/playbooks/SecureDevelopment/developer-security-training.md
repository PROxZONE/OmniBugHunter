---
id: secure-development-developer-security-training
name: "Developer Security Guidance"
domain: SecureDevelopment
version: 1
severity: low
description: "Reviews secure coding guidance and training for engineering teams."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [training, guidance, developers, awareness]
triggers: ["developer security training", "secure coding guidance", "awareness program", "security champions"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Developer Security Guidance

## Overview
Teams need role-relevant guidance tied to the frameworks and risks they actually use.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: developer security training, secure coding guidance, awareness program, security champions.

## Detection Checklist
1. Confirm onboarding and annual training cover the team's languages, frameworks and common vulnerability classes.
2. Check guidance includes short examples for authorization, input handling, secrets and logging.
3. Verify security champions or reviewers are available for questions.
4. Confirm training is updated after incidents and recurring findings.

## Safe Verification
- Review test team training records and confirm coverage and completion tracking.
- Confirm guidance matches the libraries and frameworks in current use.
- Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: low.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Provide short role-based modules and internal secure coding guides.
2. Tie training to real code review findings.
3. Track completion and refresh content annually.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-api-design-review`
- `secure-development-architecture-review-checklist`
