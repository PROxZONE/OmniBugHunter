---
id: secure-development-security-unit-tests
name: "Security Regression Tests"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews automated tests that pin security controls against regression."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [tests, regression, security, automation]
triggers: ["security regression tests", "negative tests", "authorization tests", "security unit test"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Security Regression Tests

## Overview
Security behavior regresses silently unless tests assert denials, validation and redaction explicitly.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: security regression tests, negative tests, authorization tests, security unit test.

## Detection Checklist
1. Confirm tests cover negative cases such as unauthorized access, invalid input and expired tokens.
2. Check security tests use real policy and validation code rather than mocks that bypass them.
3. Verify each fixed vulnerability includes a regression test.
4. Confirm tests run in CI and failures block merge.

## Safe Verification
- Run the security-related test subset on a local build and confirm negative cases execute.
- Confirm removing a test control causes the suite to fail.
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
1. Include negative security assertions in feature test suites.
2. Keep regression tests for every security fix.
3. Run security tests on every pull request and before release.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-sast-integration`
- `secure-development-dast-integration`
