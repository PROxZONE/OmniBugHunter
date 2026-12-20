---
id: secure-development-sast-integration
name: "Static Analysis Integration"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews static application security testing in the development workflow."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [sast, static, analysis, ci]
triggers: ["static analysis", "sast", "code scanning", "linter security"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Static Analysis Integration

## Overview
SAST catches dangerous patterns early when rules are enabled and findings are triaged.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: static analysis, sast, code scanning, linter security.

## Detection Checklist
1. Confirm SAST runs on pull requests and the default branch with language-appropriate rules.
2. Check high-confidence findings block merge or require documented approval.
3. Verify baseline and suppressions are reviewed and time-limited.
4. Confirm developers can run the same checks locally.

## Safe Verification
- Run the configured static analysis on a local checkout and confirm it completes with exit status and actionable output.
- Confirm a known bad test pattern is flagged by the rules.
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
1. Enable SAST in CI with incremental feedback on pull requests.
2. Triage findings with owners and fix high-confidence issues.
3. Review suppressions regularly and prefer fixes over ignores.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-dast-integration`
- `secure-development-code-review-gates`
