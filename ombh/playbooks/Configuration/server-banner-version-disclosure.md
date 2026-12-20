---
id: configuration-server-banner-version-disclosure
name: "Banner and Version Disclosure"
domain: Configuration
version: 1
severity: low
description: "Reviews server banners and framework headers that disclose versions."
cwe: [CWE-200]
owasp: [A05:2021]
tags: [banner, server, version, disclosure]
triggers: ["server banner", "version disclosure", "framework header", "information leakage"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Banner and Version Disclosure

## Overview
Version disclosure helps attackers match known issues to the exact stack and is unnecessary for clients.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: server banner, version disclosure, framework header, information leakage.

## Detection Checklist
1. Confirm Server and X-Powered-By headers are minimized or removed at the proxy.
2. Check error pages and static assets do not expose framework and build versions.
3. Verify source maps and package manifests are not served publicly.
4. Confirm TLS and HTTP/2 settings do not reveal unnecessary server build details.

## Safe Verification
- Inspect response headers on representative routes and confirm server product versions are removed.
- Confirm static metadata files return 404.
- Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files.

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
1. Configure web servers and proxies to strip version headers.
2. Disable public source maps or restrict them.
3. Align server builds with a patching process that does not rely on obscurity.

## CWE and OWASP Mapping
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-default-accounts-removal`
- `configuration-http-method-restrictions`
