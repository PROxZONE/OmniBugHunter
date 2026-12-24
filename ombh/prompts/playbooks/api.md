---
name: api
version: 1
task: playbook
description: "REST, GraphQL and WebSocket interfaces: object access, hidden fields, tokens, schema exposure and limits."
cwe: [CWE-639, CWE-915, CWE-306, CWE-347, CWE-1385]
owasp: [API1:2023, API2:2023, API3:2023, API5:2023, API8:2023]
tags: [api, rest, graphql, jwt, bola, mass-assignment, websocket]
bug_classes: [api.*, access_control.*, auth.jwt*]
safe_testing: "Use only the two configured test accounts and records they own; no deletes, no bulk reads."
remediation_focus: "Check ownership on every object, accept only listed fields, pin token algorithms and switch schema help off in production."
---

## Overview
APIs usually check that a caller is logged in and forget to check whose record is asked for. The API description (OpenAPI, GraphQL schema) tells you which calls exist; two test accounts tell you which of them leak.

## Checklist
1. Run `openapi`, `graphql`, `graphql_settings`, `bola`, `missing_auth`, `jwt` and `websocket_origin`.
2. For each call with an identifier, compare three answers: the owner, the other test account, and no login. A finding needs the second one to contain the owner's data and the third one to be refused.
3. Look at every field in an answer. Internal notes, password hashes or role flags are a finding even when the page hides them.
4. With `--intrusive` and written permission, `hidden_fields` and `bola_write` test whether records can be changed. They use your own test accounts only.
5. For tokens, check the algorithm, the signature, the expiry and the key id. Only change tokens that were issued to your test accounts.
6. Ask GraphQL for one small query per idea. Do not send deep or huge queries.

## CWE / OWASP Mapping
| Weakness | CWE | OWASP API Top 10:2023 |
|---|---|---|
| Other users' objects readable | CWE-639 | API1 Broken Object Level Authorization |
| Unsigned or confused tokens | CWE-347 | API2 Broken Authentication |
| Extra fields accepted or returned | CWE-915 | API3 Broken Object Property Level Authorization |
| Admin calls open to normal users | CWE-285 | API5 Broken Function Level Authorization |

## Safe Verification Criteria
- Read one record of the other test account, never records of real people.
- Name the test record you created so the owner can delete it.
- Report field names and one shortened value, not full answers.

## Evidence Redaction Checklist
- Remove tokens, cookies and keys; keep the header name.
- Shorten personal values to two characters.

## Severity Rubric
| Severity | Criteria |
|---|---|
| Critical | Forged token accepted, or another account can be changed or taken over. |
| High | Another account's private records can be read. |
| Medium | Schema and field hints open in production, form posts accepted by GraphQL. |
| Low | Unlimited batches, verbose errors. |
| Info | Public API description. |

## Remediation Guidance
- Load each object through the logged-in user, for example `orders.where(owner=user)`.
- Return and accept a fixed list of fields per role.
- Pin one token algorithm and check signature, expiry and audience.
