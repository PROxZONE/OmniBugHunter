---
id: input-validation-xml-external-entity
name: "XML External Entity Prevention"
domain: InputValidation
version: 1
severity: high
description: "Reviews XML parsing for external entity resolution, DTD processing and entity expansion limits."
cwe: [CWE-611, CWE-827]
owasp: [A03:2021]
tags: [xml, xxe, parser, dtd]
triggers: ["xml external entity", "xxe", "xml parser hardening", "dtd"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/611.html
  - https://cwe.mitre.org/data/definitions/827.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# XML External Entity Prevention

## Overview
XML parsers that resolve external entities or expand internal entities can read local files, reach internal services or exhaust memory.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: xml external entity, xxe, xml parser hardening, dtd.

## Detection Checklist
1. Confirm parsers disable DTD processing and external entity resolution for all XML inputs.
2. Check XInclude and schema location features are disabled or restricted.
3. Verify entity expansion and document size limits are set.
4. Confirm XML uploads and SOAP endpoints use the hardened parser configuration.

## Safe Verification
- Parse a test document with a harmless external reference and confirm the parser rejects it without resolving.
- Confirm deeply nested entity declarations are rejected by limits.
- Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems.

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
1. Configure the XML parser with DTDs and external entities disabled and test the setting in a unit test.
2. Use simple JSON formats where XML features are not required.
3. Apply size, depth and timeout limits to all parsers.

## CWE and OWASP Mapping
- CWE-611: https://cwe.mitre.org/data/definitions/611.html
- CWE-827: https://cwe.mitre.org/data/definitions/827.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-insecure-deserialization`
- `input-validation-ldap-and-nosql-injection`
