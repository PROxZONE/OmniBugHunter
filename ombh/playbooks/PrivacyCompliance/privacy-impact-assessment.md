---
id: privacy-compliance-privacy-impact-assessment
name: "Privacy Impact Assessment"
domain: PrivacyCompliance
version: 1
severity: medium
description: "Reviews privacy impact assessments for new products and high-risk processing."
cwe: [CWE-359, CWE-1059]
owasp: [A04:2021]
tags: [pia, dpia, assessment, privacy]
triggers: ["privacy impact assessment", "dpia", "privacy review", "risk assessment"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Privacy Impact Assessment

## Overview
High-risk processing needs a structured assessment of necessity, risks and mitigations before launch.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: privacy impact assessment, dpia, privacy review, risk assessment.

## Detection Checklist
1. Confirm assessments cover purpose, necessity, data minimization, retention, security and user rights.
2. Check high-risk cases such as profiling or sensitive data receive deeper review.
3. Verify risks have mitigations and residual risk acceptance by owners.
4. Confirm assessments are repeated when processing changes.

## Safe Verification
- Review a test feature assessment and confirm each risk has a mitigation and owner.
- Confirm assessment completion is required before launch for high-risk processing.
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
1. Integrate privacy assessment into product planning and release gates.
2. Use a standard template covering purpose, data, risks and controls.
3. Review residual risks with accountable owners.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-anonymization-pseudonymization`
- `privacy-compliance-cross-border-data-transfer`
