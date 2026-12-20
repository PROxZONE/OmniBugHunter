---
id: data-protection-cache-header-sensitivity
name: "Cache-Control and Sensitive Responses"
domain: DataProtection
version: 1
severity: medium
description: "Reviews caching policies for authenticated and sensitive responses."
cwe: [CWE-524, CWE-525]
owasp: [A02:2021]
tags: [cache, headers, cdn, privacy]
triggers: ["cache control", "sensitive response cache", "cdn caching", "browser cache"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/524.html
  - https://cwe.mitre.org/data/definitions/525.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Cache-Control and Sensitive Responses

## Overview
Shared caches and browser history can retain sensitive authenticated pages and API responses.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: cache control, sensitive response cache, cdn caching, browser cache.

## Detection Checklist
1. Confirm authenticated and sensitive responses set Cache-Control no-store or private with appropriate headers.
2. Check CDN and reverse proxy rules do not cache responses with cookies or authorization headers.
3. Verify sensitive GET endpoints avoid caching by default and never place secrets in URLs.
4. Confirm logout and account pages prevent back-button data exposure.

## Safe Verification
- Inspect cache headers on test responses for authenticated pages and API calls.
- Confirm a shared cache key test does not serve one test user's response to another.
- Review configuration and sample test data only; mask any personal or secret values before recording evidence.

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
1. Set no-store on sensitive endpoints in a global middleware.
2. Configure CDN cache rules to bypass authenticated requests.
3. Keep secrets and tokens out of URLs and query strings.

## CWE and OWASP Mapping
- CWE-524: https://cwe.mitre.org/data/definitions/524.html
- CWE-525: https://cwe.mitre.org/data/definitions/525.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-api-serialization-exposure`
- `data-protection-sensitive-data-classification`
