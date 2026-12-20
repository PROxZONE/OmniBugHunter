---
id: session-management-session-storage-server-side
name: "Server-Side Session Storage"
domain: SessionManagement
version: 1
severity: medium
description: "Reviews where session state is stored and how it is protected."
cwe: [CWE-539, CWE-922]
owasp: [A07:2021]
tags: [session-store, storage, redis, server]
triggers: ["server-side session", "session store", "session data exposure", "stateless session"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/539.html
  - https://cwe.mitre.org/data/definitions/922.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Server-Side Session Storage

## Overview
Client-side or weakly protected stores expose session data and enable tampering when integrity is not checked.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: server-side session, session store, session data exposure, stateless session.

## Detection Checklist
1. Confirm session state is stored server-side or in signed opaque tokens without sensitive claims.
2. Check session stores require authentication and network isolation.
3. Verify session data has expiry and size limits.
4. Confirm session identifiers in logs or caches are redacted.

## Safe Verification
- Inspect test cookie contents and confirm they contain no readable role or personal data.
- Confirm the session store requires credentials for access.
- Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions.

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
1. Use a managed session store with encryption in transit and at rest.
2. Keep minimal data in session records and encrypt sensitive fields.
3. Restrict store access to application service accounts.

## CWE and OWASP Mapping
- CWE-539: https://cwe.mitre.org/data/definitions/539.html
- CWE-922: https://cwe.mitre.org/data/definitions/922.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-concurrent-session-control`
- `session-management-remember-me-tokens`
