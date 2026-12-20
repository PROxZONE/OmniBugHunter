---
id: client-side-dom-xss-sinks
name: "DOM XSS Sink Review"
domain: ClientSide
version: 1
severity: high
description: "Reviews client-side JavaScript for DOM-based injection sinks and unsafe URL handling."
cwe: [CWE-79, CWE-89]
owasp: [A05:2021]
tags: [dom, xss, sinks, javascript]
triggers: ["dom xss", "innerhtml sink", "javascript url", "safe dom api"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/79.html
  - https://cwe.mitre.org/data/definitions/89.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# DOM XSS Sink Review

## Overview
Assigning untrusted data to HTML or script sinks in the browser executes code even when server output is encoded.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: dom xss, innerhtml sink, javascript url, safe dom api.

## Detection Checklist
1. Confirm untrusted data is inserted with textContent or createElement rather than innerHTML or similar HTML sinks.
2. Check URL parameters and fragments are validated before use in location, href or script URLs.
3. Verify template and framework escape hatches such as raw HTML bindings are avoided.
4. Confirm a strict Content-Security-Policy limits script execution.

## Safe Verification
- Review client code for HTML and URL sinks and confirm data flows are encoded or rejected.
- Confirm a test marker in the URL fragment renders as text and does not execute script.
- Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: high.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Use safe DOM APIs and framework escaping by default.
2. Sanitize any required HTML with a maintained allowlist library.
3. Enforce CSP with nonces or hashes and avoid unsafe-inline.

## CWE and OWASP Mapping
- CWE-79: https://cwe.mitre.org/data/definitions/79.html
- CWE-89: https://cwe.mitre.org/data/definitions/89.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-content-security-policy`
- `client-side-client-storage-exposure`
