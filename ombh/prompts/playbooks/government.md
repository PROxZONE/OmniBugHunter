---
name: government
version: 1
task: playbook
description: "Rules for public-sector targets: permission first, gentle limits, stop at personal data, clear reports."
cwe: [CWE-200, CWE-359]
owasp: [A01:2025, A02:2025]
tags: [government, vdp, disclosure, privacy]
bug_classes: ["*"]
safe_testing: "Stay inside the named policy or contract; no load, no social engineering, no lasting access, stop at the first record of personal data."
remediation_focus: "Give the agency enough to reproduce and fix the problem, and nothing that would help an attacker."
---

## Overview
Public services hold data about people who cannot choose another provider. The scope file names the permission for this test: a published disclosure policy, a contract, or ownership. That permission is the outer limit of everything you do.

## Checklist
1. Read `authorization_note` and the scope first. If a target is not named there, leave it alone, even when it belongs to the same agency.
2. Confirm a problem with the smallest proof that works, then stop. Do not chain it into deeper access.
3. The moment an answer shows personal, financial, health or classified data: stop that line of testing, keep only field names and a count, and report.
4. Do not keep access, create accounts beyond the test accounts, or change content that visitors see.
5. Put findings that are in the CISA Known Exploited Vulnerabilities catalog at the top.
6. Write for an operations team: where, what, why it matters, how to reproduce, how to fix.

## CWE / OWASP Mapping
| Weakness | CWE | OWASP Top 10:2025 |
|---|---|---|
| Personal data open to visitors | CWE-359 | A01 Broken Access Control |
| Internal details open to visitors | CWE-200 | A02 Security Misconfiguration |

## Safe Verification Criteria
- Evidence contains no personal data. Mask names, numbers and addresses.
- Nothing is published before the date agreed with the agency.
- Call `finish` with a list of what was not tested, so the agency does not read silence as safety.

## Evidence Redaction Checklist
- No names, identity numbers, addresses, case numbers or photos in evidence.
- Keep the address, the status code, field names and a count.

## Severity Rubric
| Severity | Criteria |
|---|---|
| Critical | Strangers can change records, take over accounts or run programs, or a known-exploited bug is confirmed. |
| High | Personal data of citizens or staff can be read without permission. |
| Medium | A public console, or a problem that needs a victim to click. |
| Low | Missing hardening without a direct effect. |
| Info | Observation for the operations team. |

## Remediation Guidance
- Offer a quick measure for today (block, switch off, restrict) and a lasting fix.
- Name the OWASP category and the NIST SP 800-53 control, which many agencies track.
- Ask for a retest date and compare both scans with `ombh diff`.
