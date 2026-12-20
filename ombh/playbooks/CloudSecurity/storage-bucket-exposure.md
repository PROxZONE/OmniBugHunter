---
id: cloud-security-storage-bucket-exposure
name: "Object Storage Bucket Exposure"
domain: CloudSecurity
version: 1
severity: critical
description: "Reviews object storage buckets and blobs for public access and overly broad policies."
cwe: [CWE-284, CWE-732]
owasp: [A05:2021]
tags: [bucket, storage, public, cloud]
triggers: ["bucket exposure", "public storage", "object storage", "blob access"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/284.html
  - https://cwe.mitre.org/data/definitions/732.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Object Storage Bucket Exposure

## Overview
Public or broadly readable buckets expose files and backups directly over the internet.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: bucket exposure, public storage, object storage, blob access.

## Detection Checklist
1. Confirm bucket-level public access blocks and account-level deny-public policies are enabled.
2. Check bucket policies, ACLs and per-object ACLs do not grant public or wildcard access.
3. Verify storage is accessed through application identity or short-lived signed URLs.
4. Confirm bucket names, website endpoints and listing are not exposed unintentionally.

## Safe Verification
- Inspect bucket policies and public access settings in a test account and confirm no public principals or listing.
- Confirm anonymous requests to test objects are denied.
- Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources.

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
1. Enable account-level public access block and encryption by default.
2. Use least-privilege bucket policies bound to specific principals and paths.
3. Monitor and alert on policy changes that allow public access.

## CWE and OWASP Mapping
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- CWE-732: https://cwe.mitre.org/data/definitions/732.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-iam-least-privilege`
- `cloud-security-metadata-service-protection`
