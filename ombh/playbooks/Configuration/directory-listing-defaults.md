---
id: configuration-directory-listing-defaults
name: "Directory Listing and Default Files"
domain: Configuration
version: 1
severity: low
description: "Reviews web server and framework defaults for directory indexes and sample files."
cwe: [CWE-548, CWE-538]
owasp: [A05:2021]
tags: [directory-listing, defaults, web-server, files]
triggers: ["directory listing", "default files", "sample files", "exposed directory"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/548.html
  - https://cwe.mitre.org/data/definitions/538.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Directory Listing and Default Files

## Overview
Default server behavior exposes directory contents, sample apps and metadata files.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: directory listing, default files, sample files, exposed directory.

## Detection Checklist
1. Confirm directory listing and auto-index are disabled on all static paths.
2. Check default, sample, backup and metadata files are removed from deployments.
3. Verify dotfiles and build artifacts are blocked by server rules.
4. Confirm upload and temp directories are not web-accessible.

## Safe Verification
- Request a test static directory without an index file and confirm 403 or 404.
- Confirm common default paths are absent in production.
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
1. Disable auto-index and block dotfiles and backup extensions at the web server.
2. Remove sample content from images and build pipelines.
3. Keep static files in a dedicated bucket or listener without listing.

## CWE and OWASP Mapping
- CWE-548: https://cwe.mitre.org/data/definitions/548.html
- CWE-538: https://cwe.mitre.org/data/definitions/538.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-error-page-hardening`
- `configuration-server-banner-version-disclosure`
