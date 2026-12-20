---
id: configuration-debug-mode-production
name: "Debug Mode in Production"
domain: Configuration
version: 1
severity: medium
description: "Reviews debug settings, development servers and diagnostic endpoints in production builds."
cwe: [CWE-489, CWE-215]
owasp: [A05:2021]
tags: [debug, production, test, settings]
triggers: ["debug mode production", "debug endpoint", "development server", "verbose errors"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/489.html
  - https://cwe.mitre.org/data/definitions/215.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Debug Mode in Production

## Overview
Debug modes expose stack traces, interactive consoles and internal state.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: debug mode production, debug endpoint, development server, verbose errors.

## Detection Checklist
1. Confirm debug flags and development servers are disabled in production configuration.
2. Check diagnostic routes and profiler endpoints require admin access or are absent.
3. Verify build modes set production defaults and fail closed when the environment is unknown.
4. Confirm environment variables cannot enable debug without authorization.

## Safe Verification
- Inspect production config and framework logs for debug indicators.
- Request common debug paths on a test deployment and confirm 404 or 403.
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
1. Enforce production configuration profiles with debug off by default.
2. Gate diagnostics behind separate admin listeners and authentication.
3. Add startup checks that warn on debug settings.

## CWE and OWASP Mapping
- CWE-489: https://cwe.mitre.org/data/definitions/489.html
- CWE-215: https://cwe.mitre.org/data/definitions/215.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-directory-listing-defaults`
- `configuration-error-page-hardening`
