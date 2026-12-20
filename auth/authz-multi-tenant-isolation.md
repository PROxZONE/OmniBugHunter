---
name: authz-multi-tenant-isolation
domain: auth
description: Verify tenant isolation across database queries, caches, queues, and storage.
cwe: [CWE-287]
owasp: [A07:2021]
risk_mode: safe
requires_active_approval: false
version: 1.0.0
---

# Authz Multi Tenant Isolation

## 1. Scope & Purpose
This defensive review skill covers **Authz Multi Tenant Isolation** within the `Authentication, Session & Access Control` domain.
Use it only on systems you own or have explicit written authorization to assess.

Objective: Verify tenant isolation across database queries, caches, queues, and storage.

## 2. Threat Model & Impact
- Identify how misconfiguration, missing validation, or weak trust boundaries in this control area can impact confidentiality, integrity, or availability.
- Map affected assets, privilege boundaries, and tenant/data exposure scope before prioritizing remediation.

## 3. Architectural Review Checklist
- Confirm secure defaults are enforced in code/configuration rather than relying on manual operator memory.
- Verify centralized policy enforcement, least privilege, and fail-closed behavior on errors.
- Confirm logs, alerts, and automated tests catch regressions for this control area.

## 4. Safe Verification Criteria (Non-Destructive)
- Perform configuration/code inspection or read-only checks within approved `ScopeGuard` allowlists and rate budgets.
- Prefer local fixtures (`ombh lab`) or staging environments with disposable test accounts.
- Never perform destructive operations, brute force, credential cracking, or out-of-scope requests.

## 5. Evidence & PII Redaction Checklist
- Redact `Authorization`, `Cookie`, API keys, JWTs, session IDs, and personal data from all evidence and traces.
- Capture only the minimal request/response or configuration excerpt needed to substantiate the finding.

## 6. Triage Validation Gate
- Confirm the target is explicitly in scope and authorized.
- Confirm the finding maps cleanly to the relevant CWE/OWASP taxonomy (CWE-287 / A07:2021).
- Confirm a negative control or baseline comparison rules out a false positive.
- Confirm severity (CVSS 3.1) reflects realistic business impact and preconditions.

## 7. Remediation & Hardening Guidance
- Recommend the minimal, durable architectural fix at the trust boundary.
- Pair code/config changes with an automated regression test or CI check.
- Document follow-up verification criteria to confirm closure after patching.
