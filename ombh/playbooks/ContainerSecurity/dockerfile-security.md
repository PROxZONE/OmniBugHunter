---
id: container-security-dockerfile-security
name: "Dockerfile Security Review"
domain: ContainerSecurity
version: 1
severity: medium
description: "Reviews Dockerfiles for build-time secret leaks, root users and unpinned base images."
cwe: [CWE-250, CWE-798]
owasp: [A05:2021]
tags: [dockerfile, build, container, review]
triggers: ["dockerfile security", "docker build", "image build", "build secret"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/250.html
  - https://cwe.mitre.org/data/definitions/798.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Dockerfile Security Review

## Overview
Dockerfiles define image trust and often bake secrets or run as root by default.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: dockerfile security, docker build, image build, build secret.

## Detection Checklist
1. Confirm base images are pinned by digest from trusted registries.
2. Check build secrets are supplied through build mounts and not ARG or COPY layers.
3. Verify the final stage uses a non-root user and minimal packages.
4. Confirm build contexts exclude secrets, keys and local environment files.

## Safe Verification
- Review a test Dockerfile and image history for secret-like build arguments and layers.
- Confirm the final image user is non-root.
- Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies.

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
1. Use multi-stage builds with digest-pinned bases and secret mounts for build credentials.
2. .dockerignore sensitive files and avoid ARG secrets.
3. Lint Dockerfiles in CI with security rules.

## CWE and OWASP Mapping
- CWE-250: https://cwe.mitre.org/data/definitions/250.html
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-container-image-scanning`
- `container-security-kubernetes-network-policy`
