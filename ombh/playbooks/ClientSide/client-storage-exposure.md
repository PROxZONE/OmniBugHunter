---
id: client-side-client-storage-exposure
name: "Browser Storage Exposure"
domain: ClientSide
version: 1
severity: medium
description: "Reviews browser storage use for tokens and sensitive data."
cwe: [CWE-922, CWE-539]
owasp: [A05:2021]
tags: [storage, localstorage, session, browser]
triggers: ["browser storage", "localstorage token", "sessionstorage", "client storage"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/922.html
  - https://cwe.mitre.org/data/definitions/539.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Browser Storage Exposure

## Overview
Tokens and personal data in local or session storage are readable by any script and persist across sessions.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: browser storage, localstorage token, sessionstorage, client storage.

## Detection Checklist
1. Confirm session tokens are held in HttpOnly cookies or memory rather than localStorage when possible.
2. Check sensitive personal data is not cached in client storage beyond the session.
3. Verify client caches and service worker caches do not store authenticated responses indefinitely.
4. Confirm logout clears client-side stored tokens and state.

## Safe Verification
- Inspect client storage after a test login and logout and confirm no sensitive tokens remain.
- Confirm tokens are not readable from page scripts.
- Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users.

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
1. Keep credentials in HttpOnly Secure cookies with CSRF protection.
2. Minimize client-stored data and expire it on logout.
3. Clear caches and storage on logout and policy changes.

## CWE and OWASP Mapping
- CWE-922: https://cwe.mitre.org/data/definitions/922.html
- CWE-539: https://cwe.mitre.org/data/definitions/539.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-postmessage-origin-validation`
- `client-side-third-party-tag-governance`
