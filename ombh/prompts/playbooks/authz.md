---
name: authz
version: 2
task: playbook
description: "Authorization testing: IDOR/BOLA with two identities, forced browsing, mass assignment, JWT claims and GraphQL object access."
cwe: [CWE-639, CWE-862, CWE-863, CWE-915, CWE-347, CWE-200]
owasp: [A01:2021, A07:2021]
tags: [authz, access-control, idor, bola, bfla, mass-assignment, jwt, graphql]
bug_classes: [access_control.*, api.graphql, auth.jwt]
safe_testing: "Compare responses of two configured identities against objects already visible to them; never modify or delete another user's data and restore any changed profile field."
remediation_focus: "Server-side object and function authorization on every request, allowlists for assignable fields, and token claims validated against the current database role."
---

## Overview
Broken access control is the most common high-impact web finding. Prove it by showing that a lower-privileged or unrelated identity receives another user's data or performs an action it should not be allowed to. Every test needs two configured identities in the scope file (`alice` and `bob`).

## Checklist
1. IDOR/BOLA with two configured identities: fetch an object as its owner, then as the other identity. Report only when the second identity gets 2xx AND sees the owner's data (different from its own).
2. Compare numeric IDs, UUIDs, order/user/invoice IDs, and nested objects (`/users/1/orders/2`).
3. Forced browsing / broken function-level auth: call admin or staff endpoints with a low-privilege identity.
4. Mass assignment: add `role=admin`, `is_admin=true`, `verified=true`, `balance=999999`, `plan=enterprise` to profile/update requests; confirm the field is reflected and persisted.
5. JWT: `alg=none` acceptance, weak HS256 secret, expired token accepted, missing signature verification.
6. GraphQL: introspection, then query other users' objects by ID.
7. HTTP method and content-type variants: `GET`, `POST`, `PATCH`, `PUT`, `DELETE`, JSON vs form encoding on the same protected endpoint.

## CWE / OWASP Mapping
| Weakness | CWE | OWASP Top 10:2021 |
|---|---|---|
| IDOR / BOLA | CWE-639 | A01 Broken Access Control |
| Missing function-level authorization (BFLA) | CWE-862, CWE-863 | A01 Broken Access Control |
| Mass assignment | CWE-915 | A01 Broken Access Control |
| JWT claim trust / signature not verified | CWE-347 | A07 Identification and Authentication Failures |
| GraphQL object access / introspection data leak | CWE-200, CWE-639 | A01 Broken Access Control |

## Safe Verification Criteria
- Use only the two identities from the scope file; do not register new accounts.
- The second identity must see data that clearly belongs to the owner (not an empty 200 or a generic error page).
- Mass assignment is confirmed only when the changed field is persisted — re-read the profile after the update and restore the original value.
- Prefer read-only requests; for write tests use the test identity's own object only.

## Evidence Redaction Checklist
- Redact `Authorization`, `Cookie`, `Set-Cookie`, session ids and JWT values.
- Mask real names, emails, addresses and payment data in responses; keep only the field names and the object id that prove cross-identity access.
- Capture both responses (owner and other identity) side by side with the differing fields highlighted.

## Severity Rubric
| Severity | Criteria |
|---|---|
| Critical | Other identity reads or changes admin-only data, or escalates its own role to admin via mass assignment or JWT claims. |
| High | Other identity reads or modifies another user's private objects (orders, invoices, messages, profile). |
| Medium | Low-privilege identity reaches an admin/staff function that returns only non-sensitive data or performs a harmless action. |
| Low | Enumeration of protected object existence through status codes or response length. |
| Info | Authorization observation without demonstrated cross-identity access. |

## Remediation Guidance
- Check object ownership and role on the server for every request; never rely on client-supplied ids or hidden UI.
- Use deny-by-default role matrices for admin/staff endpoints and apply them per HTTP method.
- Allowlist fields that a user may assign (DTO or serializer allowlist) and ignore privileged keys such as `role`, `is_admin`, `balance`.
- Verify JWT signatures, pin the algorithm, validate claims, and load the current role from the database.
- For GraphQL, enforce per-field authorization and disable introspection in production if not needed.
