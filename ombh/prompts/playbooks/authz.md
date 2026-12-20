---
name: authz
version: 1
task: playbook
---
## Authorization and access-control checklist
1. IDOR/BOLA with two configured identities: fetch an object as its owner, then as the other identity. Report only when the second identity gets 2xx AND sees the owner's data (different from its own).
2. Compare numeric IDs, UUIDs, order/user/invoice IDs, and nested objects (`/users/1/orders/2`).
3. Forced browsing / broken function-level auth: call admin or staff endpoints with a low-privilege identity.
4. Mass assignment: add `role=admin`, `is_admin=true`, `verified=true`, `balance=999999`, `plan=enterprise` to profile/update requests; confirm the field is reflected and persisted.
5. JWT: `alg=none` acceptance, weak HS256 secret, expired token accepted, missing signature verification.
6. GraphQL: introspection, then query other users' objects by ID.
