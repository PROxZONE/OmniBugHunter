---
id: authorization-tenant-isolation
name: "Multi-Tenant Isolation"
domain: Authorization
version: 1
severity: critical
description: "Verifies tenant isolation across queries, caches, jobs and storage paths."
cwe: [CWE-284, CWE-639]
owasp: [A01:2021]
tags: [tenant, isolation, multi-tenant, scoping]
triggers: ["tenant isolation", "cross-tenant access", "tenant context", "shared database"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/284.html
  - https://cwe.mitre.org/data/definitions/639.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Multi-Tenant Isolation

## Overview
Shared infrastructure makes a single unscoped query or cache key an isolation breach affecting every tenant.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: tenant isolation, cross-tenant access, tenant context, shared database.

## Detection Checklist
1. Confirm tenant identity comes from the authenticated session and is enforced in every query, cache key and storage prefix.
2. Check background jobs and async tasks carry and verify tenant context.
3. Verify search indexes, file stores and analytics exports are tenant-scoped.
4. Confirm cross-tenant access returns 404 without data leakage.

## Safe Verification
- Use two test tenants and confirm an identifier from tenant B is inaccessible under tenant A across API, search and files.
- Confirm cached responses never mix tenants.
- Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: critical.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Use row-level security or a repository layer that always applies tenant scope.
2. Include tenant in unique keys and object storage prefixes.
3. Log and alert on cross-tenant access attempts.

## CWE and OWASP Mapping
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- CWE-639: https://cwe.mitre.org/data/definitions/639.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-rbac-abac-design`
- `authorization-privilege-escalation-mass-assignment`
