# OmniBugHunter Skill Catalog

Total structured defensive AppSec skills: **200** across **20** domains.

| Domain | Count |
|---|---|
| `ai` | 10 |
| `api` | 10 |
| `auth` | 10 |
| `cicd` | 10 |
| `client` | 10 |
| `cloud` | 10 |
| `crypto` | 10 |
| `data-infra` | 10 |
| `detect` | 10 |
| `edge` | 10 |
| `evals` | 10 |
| `governance` | 10 |
| `identity` | 10 |
| `k8s` | 10 |
| `methodology` | 10 |
| `mobile` | 10 |
| `reporting` | 10 |
| `sast` | 10 |
| `secops` | 10 |
| `web` | 10 |

## `ai`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `ai-cost-rate-guardrails` | Enforce token limits, per-run cost caps, circuit breakers, and fallbacks. | CWE-94 | LLM01:2025 |
| `ai-data-leakage-controls` | Review output redaction, tenant isolation, and secret filtering controls. | CWE-94 | LLM01:2025 |
| `ai-eval-regression-design` | Build golden eval sets with negative controls for LLM triage and routing. | CWE-94 | LLM01:2025 |
| `ai-mcp-server-audit` | Review MCP server auth boundaries, read-only defaults, and audit logging. | CWE-94 | LLM01:2025 |
| `ai-model-supply-chain` | Verify pinned model IDs, artifact integrity, and vendor retention policies. | CWE-94 | LLM01:2025 |
| `ai-output-schema-validation` | Enforce strict JSON schema validation and bounded repair retries. | CWE-94 | LLM01:2025 |
| `ai-prompt-injection-defense` | Separate trusted instructions from untrusted content in prompt pipelines. | CWE-94 | LLM01:2025 |
| `ai-rag-access-control` | Verify document-level ACL enforcement before injecting retrieved context. | CWE-94 | LLM01:2025 |
| `ai-tool-permission-scoping` | Apply least-privilege tool schemas and approval gates for state changes. | CWE-94 | LLM01:2025 |
| `ai-trace-pii-redaction` | Ensure tokens, cookies, and PII are scrubbed from JSONL agent traces. | CWE-94 | LLM01:2025 |

## `api`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `api-graphql-hardening-audit` | Audit introspection settings, depth/complexity limits, and field authz. | CWE-284 | API01:2023 |
| `api-grpc-security-review` | Review gRPC mTLS, reflection exposure, interceptor authz, and size limits. | CWE-284 | API01:2023 |
| `api-idempotency-race-review` | Audit atomic transactions, unique constraints, and idempotency keys. | CWE-284 | API01:2023 |
| `api-mass-assignment-review` | Verify explicit DTO allowlists instead of direct model binding. | CWE-284 | API01:2023 |
| `api-openapi-spec-audit` | Review OpenAPI specs for undocumented routes, auth schemes, and schema drift. | CWE-284 | API01:2023 |
| `api-rate-limiting-design` | Audit per-user, per-IP, and per-token throttling and 429 handling. | CWE-284 | API01:2023 |
| `api-webhook-signature-audit` | Verify HMAC signatures, timestamp windows, and replay protection. | CWE-284 | API01:2023 |
| `logic-pricing-integrity-audit` | Verify server-side calculation of prices, taxes, discounts, and totals. | CWE-284 | API01:2023 |
| `logic-quota-abuse-controls` | Audit atomic quota decrements and concurrency controls on redemptions. | CWE-284 | API01:2023 |
| `logic-workflow-state-review` | Review server-enforced state-machine transitions across multi-step flows. | CWE-284 | API01:2023 |

## `auth`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `auth-jwt-design-audit` | Audit JWT algorithm allowlists, key rotation, and iss/aud/exp validation. | CWE-287 | A07:2021 |
| `auth-mfa-enrollment-audit` | Audit MFA strength, recovery code handling, and step-up enforcement. | CWE-287 | A07:2021 |
| `auth-oauth2-oidc-review` | Review PKCE, exact redirect_uri matching, state, and nonce validation. | CWE-287 | A07:2021 |
| `auth-password-policy-review` | Review Argon2id/scrypt hashing, length rules, and breached-password checks. | CWE-287 | A07:2021 |
| `auth-saml-configuration-audit` | Audit SAML signature verification, audience limits, and replay defenses. | CWE-287 | A07:2021 |
| `auth-session-cookie-hardening` | Verify Secure, HttpOnly, SameSite, and cookie prefix configurations. | CWE-287 | A07:2021 |
| `auth-session-lifecycle-review` | Review session rotation on login/privilege change and expiry timeouts. | CWE-287 | A07:2021 |
| `authz-multi-tenant-isolation` | Verify tenant isolation across database queries, caches, queues, and storage. | CWE-287 | A07:2021 |
| `authz-object-level-audit` | Audit owner and tenant authorization checks on every object operation. | CWE-287 | A07:2021 |
| `authz-rbac-abac-review` | Verify centralized RBAC/ABAC policy enforcement and default-deny rules. | CWE-287 | A07:2021 |

## `cicd`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `build-reproducibility-check` | Verify hermetic build inputs and environment parity across stages. | CWE-829 | A08:2021 |
| `cicd-artifact-signing` | Verify provenance attestation (SLSA/Sigstore) and release signatures. | CWE-829 | A08:2021 |
| `cicd-runner-isolation-audit` | Audit ephemeral CI runners, secret exposure, and PR fork restrictions. | CWE-829 | A08:2021 |
| `cicd-secret-scanning-setup` | Configure pre-commit and CI secret scanning with push protection. | CWE-829 | A08:2021 |
| `cicd-workflow-permissions` | Scope GITHUB_TOKEN minimally and pin third-party actions by commit SHA. | CWE-829 | A08:2021 |
| `deps-lockfile-integrity` | Verify deterministic installs, lockfile checks, and hash pinning. | CWE-829 | A08:2021 |
| `deps-sbom-cve-triage` | Generate SBOMs and triage CVEs by reachability and severity. | CWE-829 | A08:2021 |
| `deps-typosquat-review` | Audit new package additions for maintainer reputation and naming risks. | CWE-829 | A08:2021 |
| `git-repo-hygiene-audit` | Check .gitignore coverage, branch protection, and signed commits. | CWE-829 | A08:2021 |
| `release-security-checklist` | Enforce pre-release diff reviews, changelogs, and advisory workflows. | CWE-829 | A08:2021 |

## `client`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `spa-browser-permissions-audit` | Restrict camera, mic, and geolocation via Permissions-Policy. | CWE-79 | A03:2021 |
| `spa-clickjacking-frame-review` | Verify CSP frame-ancestors and X-Frame-Options protections. | CWE-79 | A03:2021 |
| `spa-dom-sink-safety-review` | Prefer safe DOM APIs over raw HTML insertion sinks. | CWE-79 | A03:2021 |
| `spa-postmessage-origin-audit` | Verify strict event.origin checks and schema validation on postMessage. | CWE-79 | A03:2021 |
| `spa-service-worker-scope-audit` | Audit service worker scope and cache exclusion for sensitive routes. | CWE-79 | A03:2021 |
| `spa-source-map-exposure-check` | Prevent public production exposure of private source maps. | CWE-79 | A03:2021 |
| `spa-state-storage-review` | Keep sensitive tokens and PII out of localStorage and sessionStorage. | CWE-79 | A03:2021 |
| `spa-subresource-integrity-audit` | Apply Subresource Integrity hashes to external CDN assets. | CWE-79 | A03:2021 |
| `spa-third-party-script-review` | Minimize third-party scripts and document trust ownership. | CWE-79 | A03:2021 |
| `spa-websocket-origin-audit` | Check Origin validation and auth enforcement on WebSocket handshakes. | CWE-79 | A03:2021 |

## `cloud`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `cloud-backup-immutability-audit` | Verify backup encryption, immutability locks, and restore testing. | CWE-732 | A05:2021 |
| `cloud-cross-account-trust-review` | Review external IDs and trust policy conditions on cross-account roles. | CWE-732 | A05:2021 |
| `cloud-iam-least-privilege` | Remove overly broad IAM wildcards and enforce scoped permission boundaries. | CWE-732 | A05:2021 |
| `cloud-kms-policy-audit` | Review key policies, grant scoping, and audit trails for KMS keys. | CWE-732 | A05:2021 |
| `cloud-metadata-protection` | Verify IMDSv2 enforcement, hop limits, and egress controls. | CWE-732 | A05:2021 |
| `cloud-network-segmentation` | Review private subnets, security groups, and east-west isolation. | CWE-732 | A05:2021 |
| `cloud-secrets-management` | Audit KMS/Vault secret storage, rotation schedules, and env hygiene. | CWE-732 | A05:2021 |
| `cloud-serverless-permission-audit` | Audit per-function execution roles, triggers, and timeout limits. | CWE-732 | A05:2021 |
| `cloud-storage-exposure-audit` | Audit public bucket blocks, signed URL TTLs, and default encryption. | CWE-732 | A05:2021 |
| `cloud-vpc-flow-logs-review` | Verify VPC flow logging coverage, retention, and alerting integration. | CWE-732 | A05:2021 |

## `crypto`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `data-encryption-at-rest` | Verify AES-256-GCM/KMS encryption for databases, disks, and backups. | CWE-327 | A02:2021 |
| `data-encryption-in-transit` | Require modern TLS across all external and internal service hops. | CWE-327 | A02:2021 |
| `data-envelope-encryption-review` | Audit DEK/KEK separation and KMS access scoping. | CWE-327 | A02:2021 |
| `data-hashing-kdf-selection` | Select Argon2id, scrypt, or PBKDF2 with tuned parameters. | CWE-327 | A02:2021 |
| `data-key-rotation-audit` | Review automated key rotation schedules and dual-read windows. | CWE-327 | A02:2021 |
| `data-logging-minimization` | Prevent credentials, tokens, and raw PII from entering logs. | CWE-327 | A02:2021 |
| `data-pii-classification` | Classify data sensitivity tiers and map storage locations. | CWE-327 | A02:2021 |
| `data-randomness-entropy-audit` | Ensure CSPRNG usage for tokens, nonces, and reset codes. | CWE-327 | A02:2021 |
| `data-retention-deletion-audit` | Verify automated TTL cleanup and verified deletion workflows. | CWE-327 | A02:2021 |
| `data-token-signing-keys-audit` | Isolate signing keys by environment and purpose with kid rotation. | CWE-327 | A02:2021 |

## `data-infra`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `cache-key-tenant-namespacing` | Prefix cache keys by tenant and user scope to avoid cross-reads. | CWE-284 | A05:2021 |
| `cache-redis-auth-isolation` | Require authentication, ACLs, and private networking on cache nodes. | CWE-284 | A05:2021 |
| `db-audit-logging-review` | Enable schema, privilege, and sensitive-table audit logging. | CWE-284 | A05:2021 |
| `db-least-privilege-roles` | Separate app, migration, read-only, and admin database roles. | CWE-284 | A05:2021 |
| `db-network-access-restriction` | Ensure databases live in private networks with strict allowlists. | CWE-284 | A05:2021 |
| `db-row-level-security-audit` | Review row-level security policies for multi-tenant isolation. | CWE-284 | A05:2021 |
| `db-tls-connection-enforcement` | Enforce verified TLS connections between services and databases. | CWE-284 | A05:2021 |
| `queue-message-auth-audit` | Verify producer/consumer authorization and message integrity. | CWE-284 | A05:2021 |
| `queue-poison-message-controls` | Audit dead-letter queues, retry caps, and schema validation. | CWE-284 | A05:2021 |
| `search-index-acl-review` | Ensure search queries enforce caller authorization filters. | CWE-284 | A05:2021 |

## `detect`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `detect-admin-action-auditing` | Log every privileged change with actor, target, and before/after diff. | CWE-778 | A09:2021 |
| `detect-alert-noise-tuning` | Measure alert precision and suppress known benign baselines. | CWE-778 | A09:2021 |
| `detect-api-abuse-signals` | Track sudden 401/403/429 spikes and scraping-like request patterns. | CWE-778 | A09:2021 |
| `detect-auth-anomaly-alerts` | Alert on abnormal login failures, MFA resets, and token anomalies. | CWE-778 | A09:2021 |
| `detect-egress-anomaly-review` | Alert on unexpected outbound destinations or volume spikes. | CWE-778 | A09:2021 |
| `detect-log-tamper-protection` | Forward logs to append-only storage with retention locks. | CWE-778 | A09:2021 |
| `detect-secret-access-alerts` | Monitor unexpected secret reads and key policy changes. | CWE-778 | A09:2021 |
| `detect-siem-rule-authoring` | Author tested detection rules with clear severity and runbooks. | CWE-778 | A09:2021 |
| `detect-structured-event-schema` | Standardize JSON event fields for reliable correlation and search. | CWE-778 | A09:2021 |
| `detect-trace-correlation-ids` | Propagate request IDs across gateways, services, and AI traces. | CWE-778 | A09:2021 |

## `edge`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `edge-cdn-cache-header-audit` | Verify private/no-store cache controls for authenticated responses. | CWE-295 | A05:2021 |
| `edge-certificate-lifecycle-audit` | Verify automated cert renewal, expiration alerts, and revocation readiness. | CWE-295 | A05:2021 |
| `edge-ddos-resilience-review` | Review origin shielding, rate limiting, and autoscaling headroom. | CWE-295 | A05:2021 |
| `edge-dns-email-auth-audit` | Verify SPF, DKIM, DMARC, CAA, DNSSEC, and dangling record cleanup. | CWE-295 | A05:2021 |
| `edge-firewall-egress-audit` | Audit outbound egress allowlists to reduce unauthorized data transfer. | CWE-295 | A05:2021 |
| `edge-load-balancer-hardening` | Review listener policies, idle timeouts, and health-check isolation. | CWE-295 | A05:2021 |
| `edge-reverse-proxy-review` | Audit path normalization, forwarded-header trust, and upstream timeouts. | CWE-295 | A05:2021 |
| `edge-tls-cipher-audit` | Audit TLS 1.2+/1.3 enforcement, cipher suites, and certificate chain hygiene. | CWE-295 | A05:2021 |
| `edge-vpn-hardening-review` | Audit VPN patch cadence, split-tunneling policy, and admin plane isolation. | CWE-295 | A05:2021 |
| `edge-waf-rule-tuning` | Review managed WAF rulesets, false-positive tuning, and logging modes. | CWE-295 | A05:2021 |

## `evals`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `eval-ci-regression-baseline` | Archive golden eval baselines and compare across pull requests. | CWE-1059 | SSDF-PW.7 |
| `eval-cost-per-finding-audit` | Measure LLM token spend and cost per confirmed finding. | CWE-1059 | SSDF-PW.7 |
| `eval-duplicate-skill-detection` | Detect duplicate skill names, colliding tags, and missing sections. | CWE-1059 | SSDF-PW.7 |
| `eval-frontmatter-linting` | Validate YAML frontmatter fields across the entire skill catalog. | CWE-1059 | SSDF-PW.7 |
| `eval-latency-budget-check` | Track per-check latency budgets and catch slow regressions. | CWE-1059 | SSDF-PW.7 |
| `eval-llm-schema-validity` | Verify strict JSON schema validity for AI triage responses. | CWE-1059 | SSDF-PW.7 |
| `eval-negative-control-design` | Create safe baseline cases that must produce zero findings. | CWE-1059 | SSDF-PW.7 |
| `eval-precision-recall-gate` | Enforce precision, recall, and F1 regression gates in CI. | CWE-1059 | SSDF-PW.7 |
| `eval-skill-routing-accuracy` | Benchmark automatic topic-to-skill routing on labeled queries. | CWE-1059 | SSDF-PW.7 |
| `eval-synthetic-lab-fixture` | Maintain localhost-only synthetic fixtures for safe offline tests. | CWE-1059 | SSDF-PW.7 |

## `governance`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `gov-consent-tracking-audit` | Audit consent capture, withdrawal, and analytics gating. | CWE-1059 | ASVS-1.1 |
| `gov-exception-waiver-tracking` | Require time-bounded, owner-approved security exceptions. | CWE-1059 | ASVS-1.1 |
| `gov-gdpr-data-minimization` | Verify lawful basis, minimization, and data subject request flows. | CWE-1059 | ASVS-1.1 |
| `gov-iso27001-annex-a-check` | Cross-check technical controls with ISO 27001 Annex A. | CWE-1059 | ASVS-1.1 |
| `gov-nist-ssdf-alignment` | Map secure SDLC practices to NIST SSDF controls. | CWE-1059 | ASVS-1.1 |
| `gov-owasp-api-top10-mapping` | Track security review coverage against OWASP API Top 10. | CWE-1059 | ASVS-1.1 |
| `gov-owasp-asvs-mapping` | Map application controls to OWASP ASVS verification levels. | CWE-1059 | ASVS-1.1 |
| `gov-owasp-llm-top10-mapping` | Align AI feature reviews with OWASP Top 10 for LLM Apps. | CWE-1059 | ASVS-1.1 |
| `gov-soc2-control-evidence` | Standardize reproducible evidence artifacts for SOC 2 audits. | CWE-1059 | ASVS-1.1 |
| `gov-third-party-risk-review` | Assess vendor security postures, DPAs, and least-privilege scopes. | CWE-1059 | ASVS-1.1 |

## `identity`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `idp-audit-log-coverage-check` | Verify identity provider audit log retention and SIEM forwarding. | CWE-287 | A07:2021 |
| `idp-directory-sync-hardening` | Audit directory sync scope, least-privilege connectors, and logging. | CWE-287 | A07:2021 |
| `idp-emergency-breakglass-audit` | Review break-glass account protection, MFA, and instant alerting. | CWE-287 | A07:2021 |
| `idp-entra-conditional-access` | Review Entra ID conditional access, device compliance, and legacy auth blocks. | CWE-287 | A07:2021 |
| `idp-okta-policy-hardening` | Audit Okta admin role separation, phishing-resistant MFA, and token TTLs. | CWE-287 | A07:2021 |
| `idp-privileged-access-review` | Audit just-in-time elevation and periodic access recertification. | CWE-287 | A07:2021 |
| `idp-scim-deprovisioning-audit` | Verify timely SCIM user offboarding and group membership sync. | CWE-287 | A07:2021 |
| `idp-service-account-hygiene` | Audit managed identities, unused key removal, and rotation policies. | CWE-287 | A07:2021 |
| `idp-sso-federation-audit` | Verify SSO trust boundaries, attribute claim mapping, and issuer pinning. | CWE-287 | A07:2021 |
| `idp-token-lifetime-review` | Review access token lifetimes, refresh token rotation, and revocation. | CWE-287 | A07:2021 |

## `k8s`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `docker-image-hardening` | Audit minimal base images, pinned digests, and multi-stage builds. | CWE-250 | A05:2021 |
| `docker-runtime-capability-audit` | Review container Linux capabilities, no-new-privileges, and mounts. | CWE-250 | A05:2021 |
| `iac-terraform-policy-review` | Review remote state encryption, lock settings, and policy-as-code checks. | CWE-250 | A05:2021 |
| `k8s-admission-control-review` | Audit OPA/Gatekeeper or Kyverno admission policies in enforce mode. | CWE-250 | A05:2021 |
| `k8s-ingress-tls-hardening` | Review ingress TLS termination, HSTS annotations, and backend encryption. | CWE-250 | A05:2021 |
| `k8s-network-policy-review` | Review default-deny ingress/egress network policies per namespace. | CWE-250 | A05:2021 |
| `k8s-pod-security-standards` | Enforce non-root users, read-only rootfs, dropped caps, and seccomp. | CWE-250 | A05:2021 |
| `k8s-rbac-policy-audit` | Audit namespace-scoped RBAC roles and minimize cluster-admin bindings. | CWE-250 | A05:2021 |
| `k8s-secrets-encryption-audit` | Verify encryption at rest for etcd secrets and external secret operators. | CWE-250 | A05:2021 |
| `mesh-mtls-policy-review` | Verify strict mTLS peer authentication and service identity rules. | CWE-250 | A05:2021 |

## `methodology`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `ombh-asset-ownership-check` | Confirm domain, subdomain, and environment ownership boundaries. | CWE-693 | A04:2021 |
| `ombh-attack-surface-inventory` | Build a structured inventory of endpoints, roles, integrations, and data flows. | CWE-693 | A04:2021 |
| `ombh-auth-verification` | Verify explicit written authorization and engagement notes before running checks. | CWE-693 | A04:2021 |
| `ombh-change-window-hygiene` | Track engagement windows, emergency contacts, and rollback procedures. | CWE-693 | A04:2021 |
| `ombh-engagement-journal` | Maintain auditable decision logs, coverage notes, and untested surfaces. | CWE-693 | A04:2021 |
| `ombh-non-destructive-testing` | Enforce read-only, reversible, and non-disruptive verification practices. | CWE-693 | A04:2021 |
| `ombh-rate-budget-planning` | Configure safe RPS limits, timeouts, and total request budgets per target. | CWE-693 | A04:2021 |
| `ombh-risk-prioritization` | Rank review areas by business impact, data sensitivity, and exposure. | CWE-693 | A04:2021 |
| `ombh-scope-design` | Design strict allowlist, exclusion, and wildcard target boundaries before testing. | CWE-693 | A04:2021 |
| `ombh-threat-modeling` | Perform STRIDE-style threat modeling for web, API, and cloud architectures. | CWE-693 | A04:2021 |

## `mobile`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `mobile-api-key-storage-review` | Keep privileged server keys out of client binaries and bundles. | CWE-922 | A02:2021 |
| `mobile-backup-exclusion-audit` | Exclude sensitive files and tokens from OS cloud/device backups. | CWE-922 | A02:2021 |
| `mobile-biometric-auth-review` | Bind biometric prompts to cryptographic keys rather than boolean flags. | CWE-922 | A02:2021 |
| `mobile-certificate-pinning` | Review transport security config and safe certificate pin rotation. | CWE-922 | A02:2021 |
| `mobile-clipboard-exposure-review` | Avoid copying secrets to shared clipboards without expiration. | CWE-922 | A02:2021 |
| `mobile-debug-flag-release-audit` | Ensure debug logging, flags, and test endpoints are off in release. | CWE-922 | A02:2021 |
| `mobile-deeplink-validation` | Verify app links and validate all incoming URI parameters. | CWE-922 | A02:2021 |
| `mobile-ipc-exported-components` | Audit exported intents, services, and providers for authz checks. | CWE-922 | A02:2021 |
| `mobile-storage-encryption` | Use platform Keychain/Keystore for secrets and sensitive local data. | CWE-922 | A02:2021 |
| `mobile-webview-hardening-audit` | Disable unneeded WebView bridges and restrict allowed origins. | CWE-922 | A02:2021 |

## `reporting`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `evidence-pii-redaction` | Redact tokens, cookies, emails, and secrets before sharing reports. | CWE-200 | A09:2021 |
| `report-executive-summary` | Summarize business risk and top prioritized fixes concisely. | CWE-200 | A09:2021 |
| `report-remediation-verification` | Define clear retest steps and regression checks for fixed issues. | CWE-200 | A09:2021 |
| `report-sarif-export-audit` | Validate SARIF 2.1.0 output for GitHub Security and CI tools. | CWE-200 | A09:2021 |
| `report-stakeholder-action-plan` | Translate findings into sequenced engineering remediation tasks. | CWE-200 | A09:2021 |
| `triage-cvss31-scoring` | Justify CVSS 3.1 base vectors consistently across findings. | CWE-200 | A09:2021 |
| `triage-cwe-owasp-mapping` | Assign accurate CWE and OWASP taxonomy labels to every finding. | CWE-200 | A09:2021 |
| `triage-duplicate-clustering` | Group related findings by CWE, method, path, and root cause. | CWE-200 | A09:2021 |
| `triage-evidence-completeness` | Confirm each finding includes reproducible, redacted context. | CWE-200 | A09:2021 |
| `triage-false-positive-gate` | Apply a strict 7-question confirmation rubric before escalating. | CWE-200 | A09:2021 |

## `sast`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `sast-codeql-query-review` | Review taint-tracking queries covering critical sinks and auth checks. | CWE-20 | A03:2021 |
| `sast-command-exec-code-review` | Replace shell interpolation with parameterized subprocess invocations. | CWE-20 | A03:2021 |
| `sast-concurrency-safety-review` | Review shared state locking, atomic updates, and race-prone paths. | CWE-20 | A03:2021 |
| `sast-crypto-api-misuse-audit` | Audit deprecated hashes, static IVs, and insecure cipher modes. | CWE-20 | A03:2021 |
| `sast-deserialization-review` | Audit unsafe deserialization APIs and enforce strict data schemas. | CWE-20 | A03:2021 |
| `sast-error-handling-review` | Ensure fail-closed exception handling without leaking stack traces. | CWE-20 | A03:2021 |
| `sast-path-traversal-code-review` | Verify path canonicalization and directory containment checks. | CWE-20 | A03:2021 |
| `sast-semgrep-rule-authoring` | Write custom Semgrep rules with positive and negative unit test cases. | CWE-20 | A03:2021 |
| `sast-ssrf-egress-code-review` | Inspect outbound HTTP clients for URL allowlists and private-IP blocks. | CWE-20 | A03:2021 |
| `sast-unsafe-defaults-audit` | Check configs for debug flags, permissive defaults, and open CORS. | CWE-20 | A03:2021 |

## `secops`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `secops-blast-radius-containment` | Plan isolation steps for compromised accounts or services. | CWE-755 | A09:2021 |
| `secops-credential-revocation-flow` | Document fast rotation/revocation for API keys and sessions. | CWE-755 | A09:2021 |
| `secops-forensic-log-preservation` | Preserve immutable timestamps, snapshots, and evidence integrity. | CWE-755 | A09:2021 |
| `secops-incident-playbook-review` | Keep response playbooks current with owners and escalation steps. | CWE-755 | A09:2021 |
| `secops-oncall-escalation-audit` | Verify contact coverage, paging paths, and handoff checklists. | CWE-755 | A09:2021 |
| `secops-post-incident-review` | Run blameless postmortems focused on systemic control improvements. | CWE-755 | A09:2021 |
| `secops-sla-remediation-tracking` | Track fix deadlines by severity and verify closure evidence. | CWE-755 | A09:2021 |
| `secops-tabletop-exercise-design` | Design safe tabletop scenarios to validate incident readiness. | CWE-755 | A09:2021 |
| `secops-vendor-breach-checklist` | Track third-party notification SLAs and integration kill-switches. | CWE-755 | A09:2021 |
| `secops-vuln-disclosure-intake` | Maintain a clear SECURITY.md and triage SLA for incoming reports. | CWE-755 | A09:2021 |

## `web`

| Skill | Description | CWE | OWASP |
|---|---|---|---|
| `web-cors-policy-audit` | Review CORS origin allowlists, credentials flags, and preflight scoping. | CWE-79 | A03:2021 |
| `web-csp-hardening-review` | Design nonce/hash Content-Security-Policy rules and report-only rollouts. | CWE-79 | A03:2021 |
| `web-csrf-defense-review` | Verify SameSite cookies, CSRF tokens, and Origin/Referer protections. | CWE-79 | A03:2021 |
| `web-file-upload-review` | Audit file upload content validation, storage isolation, and execution prevention. | CWE-79 | A03:2021 |
| `web-input-validation-audit` | Review server-side allowlist input validation and schema enforcement. | CWE-79 | A03:2021 |
| `web-output-encoding-review` | Audit context-aware output encoding across HTML, JS, URL, and CSS sinks. | CWE-79 | A03:2021 |
| `web-redirect-handling-audit` | Check redirect targets against relative paths or strict host allowlists. | CWE-79 | A03:2021 |
| `web-security-headers-audit` | Audit HSTS, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy. | CWE-79 | A03:2021 |
| `web-sql-query-safety` | Review parameterized queries, ORM usage, and least-privilege database roles. | CWE-79 | A03:2021 |
| `web-template-safety-review` | Verify sandboxed template rendering and strict separation of data from code. | CWE-79 | A03:2021 |
