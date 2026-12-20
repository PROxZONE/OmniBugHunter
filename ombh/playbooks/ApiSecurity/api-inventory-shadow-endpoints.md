---
id: api-security-api-inventory-shadow-endpoints
name: "API Inventory and Shadow Endpoints"
domain: ApiSecurity
version: 1
severity: medium
description: "Reviews API inventory coverage and detection of undocumented or shadow endpoints."
cwe: [CWE-1059, CWE-1104]
owasp: [A01:2021]
tags: [inventory, shadow, discovery, api]
triggers: ["api inventory", "shadow api", "undocumented endpoint", "api discovery"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# API Inventory and Shadow Endpoints

## Overview
Unknown endpoints skip security reviews and monitoring, leaving unpatched authorization and validation gaps.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: api inventory, shadow api, undocumented endpoint, api discovery.

## Detection Checklist
1. Confirm every deployed route is registered in an approved API inventory with an owner.
2. Check gateway logs and route tables are compared against the documented inventory.
3. Verify debug, test and internal endpoints are disabled in production.
4. Confirm deprecated and temporary routes are tracked to removal.

## Safe Verification
- Compare the framework route list with the inventory in a test environment and report unregistered routes.
- Confirm temporary test routes are not exposed in production config.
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
1. Generate the inventory from route definitions and fail CI on undocumented routes.
2. Restrict internal endpoints behind separate listeners and authentication.
3. Monitor gateway traffic for requests to unknown paths.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-api-pagination-filtering`
- `api-security-rest-api-authorization`
