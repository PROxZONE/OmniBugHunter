---
id: network-transport-request-smuggling-defense
name: "Request Smuggling Defenses"
domain: NetworkTransport
version: 1
severity: high
description: "Reviews HTTP parsing consistency between proxies and application servers."
cwe: [CWE-444, CWE-436]
owasp: [A02:2021]
tags: [smuggling, proxy, headers, parsing]
triggers: ["request smuggling", "content length conflict", "transfer encoding", "http desync"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/444.html
  - https://cwe.mitre.org/data/definitions/436.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Request Smuggling Defenses

## Overview
Disagreement over message boundaries lets attackers smuggle requests through shared connections.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: request smuggling, content length conflict, transfer encoding, http desync.

## Detection Checklist
1. Confirm front-end and back-end servers use the same HTTP parser and reject conflicting Content-Length and Transfer-Encoding headers.
2. Check ambiguous headers and whitespace obfuscation are rejected at the edge.
3. Verify HTTP/2 to HTTP/1 translation is hardened and connection reuse policies are safe.
4. Confirm both proxy and app enforce request size and header limits.

## Safe Verification
- Send a test request with conflicting framing headers and confirm one consistent rejection response.
- Confirm the connection is closed rather than reused after invalid framing.
- Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control.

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
1. Choose a consistent proxy and server stack and harden parser settings.
2. Normalize or reject ambiguous headers at the edge.
3. Patch proxy components promptly and test framing behavior after upgrades.

## CWE and OWASP Mapping
- CWE-444: https://cwe.mitre.org/data/definitions/444.html
- CWE-436: https://cwe.mitre.org/data/definitions/436.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-cipher-suite-review`
- `network-transport-outbound-egress-filtering`
