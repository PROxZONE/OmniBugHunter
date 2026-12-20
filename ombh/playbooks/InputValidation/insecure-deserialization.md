---
id: input-validation-insecure-deserialization
name: "Unsafe Deserialization Prevention"
domain: InputValidation
version: 1
severity: critical
description: "Reviews deserialization of untrusted data in native object formats."
cwe: [CWE-502]
owasp: [A03:2021]
tags: [deserialization, serialization, pickle, object]
triggers: ["unsafe deserialization", "pickle input", "native object format", "gadget chain"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/502.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# Unsafe Deserialization Prevention

## Overview
Native serialization formats can instantiate arbitrary types and trigger methods that lead to code execution or data tampering.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: unsafe deserialization, pickle input, native object format, gadget chain.

## Detection Checklist
1. Confirm untrusted input is never parsed with formats that reconstruct arbitrary objects such as pickle, native Java or PHP object serialization.
2. Check message queues and caches verify integrity before deserialization.
3. Verify signed or encrypted envelopes are authenticated before decoding.
4. Confirm allowlisted schemas such as JSON with explicit field types are used for external data.

## Safe Verification
- Review deserialization call sites and confirm external data uses safe formats with schema validation.
- Confirm tampered serialized test data is rejected before object construction.
- Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems.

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
1. Use JSON or protobuf with explicit schemas for untrusted data.
2. If native formats are unavoidable require authenticated envelopes and strict class allowlists.
3. Isolate decoders in low-privilege processes.

## CWE and OWASP Mapping
- CWE-502: https://cwe.mitre.org/data/definitions/502.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-ldap-and-nosql-injection`
- `input-validation-server-side-request-forgery`
