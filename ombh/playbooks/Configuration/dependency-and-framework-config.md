---
id: configuration-dependency-and-framework-config
name: "Framework Security Configuration"
domain: Configuration
version: 1
severity: medium
description: "Reviews framework and server security settings against a hardening baseline."
cwe: [CWE-16, CWE-1188]
owasp: [A05:2021]
tags: [framework, config, defaults, hardening]
triggers: ["framework hardening", "secure defaults", "configuration review", "server config"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/16.html
  - https://cwe.mitre.org/data/definitions/1188.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Framework Security Configuration

## Overview
Framework defaults favor convenience and often leave sessions, uploads, parsing and admin features permissive.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: framework hardening, secure defaults, configuration review, server config.

## Detection Checklist
1. Confirm session, cookie, upload size, parser depth and proxy trust settings are explicitly configured.
2. Check trusted host and proxy headers are set to the actual deployment topology.
3. Verify admin panels and debug tools are protected or disabled.
4. Confirm configuration is loaded from reviewed files rather than ad hoc environment modifications.

## Safe Verification
- Compare the active configuration with the hardening baseline and list deviations.
- Confirm a test request with a spoofed host header is rejected.
- Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files.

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
1. Maintain a versioned hardening baseline for each framework.
2. Apply settings in configuration management and review changes.
3. Add startup assertions for critical settings.

## CWE and OWASP Mapping
- CWE-16: https://cwe.mitre.org/data/definitions/16.html
- CWE-1188: https://cwe.mitre.org/data/definitions/1188.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-hardening-baseline-checks`
- `configuration-security-headers`
