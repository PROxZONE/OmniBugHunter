---
id: privacy-compliance-third-party-data-sharing
name: "Third-Party Data Sharing Review"
domain: PrivacyCompliance
version: 1
severity: medium
description: "Reviews data shared with vendors, APIs and embedded services."
cwe: [CWE-359, CWE-200]
owasp: [A04:2021]
tags: [vendors, sharing, third-party, privacy]
triggers: ["third-party data sharing", "vendor review", "data processing agreement", "subprocessor"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Third-Party Data Sharing Review

## Overview
Vendors receive personal data and become part of the breach surface and compliance scope.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: third-party data sharing, vendor review, data processing agreement, subprocessor.

## Detection Checklist
1. Confirm each vendor integration has a documented purpose, data fields shared and security review.
2. Check vendor access uses scoped credentials and least data transfer.
3. Verify data processing terms and deletion or return on termination are documented.
4. Confirm vendor status and incidents are monitored.

## Safe Verification
- Review a test integration and confirm the fields sent match the documented minimum.
- Confirm vendor test credentials cannot access more data than required.
- Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data.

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
1. Keep a vendor register with data categories, owner and review date.
2. Minimize shared fields and use pseudonymous identifiers where possible.
3. Review vendor security posture before onboarding and annually.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-privacy-impact-assessment`
- `privacy-compliance-anonymization-pseudonymization`
