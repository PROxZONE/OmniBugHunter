---
id: privacy-compliance-privacy-data-mapping
name: "Privacy Data Mapping"
domain: PrivacyCompliance
version: 1
severity: medium
description: "Reviews mapping of personal data flows across systems and vendors."
cwe: [CWE-359, CWE-1059]
owasp: [A04:2021]
tags: [privacy, mapping, data, inventory]
triggers: ["privacy data mapping", "records of processing", "data inventory", "personal data map"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Privacy Data Mapping

## Overview
Without an accurate map of personal data, retention, access and incident response cannot be scoped.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: privacy data mapping, records of processing, data inventory, personal data map.

## Detection Checklist
1. Confirm systems, fields, purposes, legal bases and recipients are documented for personal data.
2. Check data flows across regions, vendors and backups are included.
3. Verify the map is updated when schemas or integrations change.
4. Confirm owners review the map periodically.

## Safe Verification
- Compare a test data flow request with the privacy map and confirm systems and fields match.
- Confirm a new test field requires a map update before release.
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
1. Maintain a living data map linked to schemas and vendor records.
2. Require privacy review for new data collection or sharing.
3. Review the map quarterly with data owners.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-consent-and-tracking`
- `privacy-compliance-data-subject-access-requests`
