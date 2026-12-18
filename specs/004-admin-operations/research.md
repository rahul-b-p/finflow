# Phase 0 Research: Module 4 — Administration

## Registration decisions and lifecycle

**Decision:** Compose `AccountApprovalService` and an identity lifecycle port in one PostgreSQL transaction; keep an immutable, unique-per-applicant registration decision. Extend the existing approval boundary rather than duplicate it. Approval takes the RBAC baseline lock before account locks, rechecks reviewer authority, rejects anomalous pre-existing member grants on a pending account, and writes activation, exact baseline grants, decision, and audit together. Rejection locks the same account and writes no grants. Return the recorded decision on replay even if the target's current account state has since changed. Give lifecycle and role changes a common account-management revision; lifecycle shares `RoleAssignmentService`'s active-Super-Admin guard before taking UUID-ordered row locks.

**Rationale:** `AccountApprovalService` already activates and audits under lock, but `ALREADY_ACTIVE` cannot replace a durable decision and does not cover rejection. Concurrent demotion and suspension on different targets can defeat an unlocked last-admin count. Preserve identity and uniqueness on logical deletion, without exposing a restore operation.

**Alternatives considered:** A second administration-owned grant path (would diverge); deriving decisions from current status or audit payloads (ambiguous); Redis-only suspension invalidation (can race or fail independently of commit).

## Session eligibility and authentication policy

**Decision:** Advance a persisted account auth generation on suspension/deletion and stamp full sessions and pre-session continuations. On bearer admission, refresh rotation and grace replay, verify live account status/generation and current policy; recheck actor eligibility after locking for sensitive mutations. Treat older records without a generation as initial generation, never as a wildcard. A single versioned policy row preserves the existing behavior until its first save; after that, snapshot the configured absolute deadline at full-session issuance, cap tokens and refresh/grace to it, and do not shorten other sessions' index retention. Increment a separate MFA enforcement generation on Optional → Required; deny older unverified sessions even after Optional returns. Preserve verified sessions' lifetime. Use a short-lived, purpose-bound restricted continuation for required enrollment after primary proof; complete verified enrollment before a full session is issued. Recheck status, generation, and policy at final issuance, and disallow disabling MFA while Required.

**Rationale:** `AuthService.authenticateAfterPrimaryProof` is the password/Google convergence point; `SignInSessionService` issues full sessions. Current `MfaController` setup assumes a full session. `JwtAuthenticationFilter` trusts cached account state and `SessionService` refresh replay does not have the normal rotation's live check. Policy/account-sensitive issuance and refresh must be ordered against policy/account changes or stamped so obsolete credentials fail admission immediately. PostgreSQL commits policy and state; Redis stores sessions and challenge state, not the security decision. Cleanup is best effort, not the revocation guarantee.

**Alternatives considered:** Extending lifetime on refresh after a policy save (contradicts the fixed new-session limit); issuing temporary full access for enrollment (bypasses the requirement); resetting all sessions after any configuration edit (unnecessary disruption).

## Searching encrypted identity data

**Decision:** Add an independently keyed, unique blind index for canonical email and reuse it across directory, self-registration, password login/recovery, Google identity matching, and bootstrap. Preflight normalized duplicates, backfill encrypted records, and retain reservations for deleted accounts. For case-insensitive partial names, scan a narrow projection in bounded stable batches, decrypt only in the service, and paginate matches. Measure against 10,000 accounts before introducing any richer search index; do not log terms or send email queries in URLs.

**Rationale:** `UserRepository` currently decrypts a scan for email matching; uniqueness on randomized ciphertext is not semantic uniqueness. Google provisioning does not serialize password registration. A bounded scan avoids additional name frequency leakage and should be measured rather than presumed fast.

**Alternatives considered:** Plaintext normalized columns or `ILIKE` on ciphertext (privacy or correctness failure); keyed name n-grams (contingency only if measured performance requires them and equality/frequency leakage is reviewed).

## Audit projections, attribution, and legacy evidence

**Decision:** Extend `AuditCoverageRegistry` using explicit per-source adapters. Query fixed, allowlisted metadata projections using bound filters, source pruning, and `UNION ALL`; stable cursor order is UTC timestamp, fixed source ordinal, and table-local audit ID, all descending. Bind cursors to the session and normalized filters. Normalize protected actor and IP keys for searchable equality; use stable keyed actor pseudonyms and masked IP representations (IPv4 `/24`, IPv6 `/48`) only from trusted attribution. Keep source rows immutable; a rebuildable indexed read-only metadata projection is permitted for verified legacy attribution or measured query needs. Detail queries resolve session- and purpose-bound revision refs and return allowlisted field changes only.

**Rationale:** `v1.0.0` Foundation/Auth shadows have UUID entity IDs and CLOB snapshots; `v1.1.0` RBAC shadows use text identifiers and JSONB. `RbacAuditCoverage` is currently the only contribution. The generic `AuditInterceptor`/`EntityDiffGenerator` currently emits snapshot data and can capture internal IDs or insufficiently protected attribution. Harden writers in the implementation: true privacy-safe before/after on new writes, trusted client IP source, no raw identifiers or credential material in logs/diffs, and append-only guards on both Auth shadows. Render historical gaps as not captured, retain verifiable pairs, and show metadata only for unrecognized payloads. `users_aud` is registered once under Foundation; Administration owns its decision, lifecycle and policy revisions under explicit, separate evidence sources. Register Auth shadows and keep RBAC ownership unchanged. Audit privacy review must cover retained legacy evidence; if legacy rows contain non-compliant material, isolate them from the application and require an approved remediation/retention decision before rollout rather than editing evidence or treating response redaction as at-rest remediation.

**Alternatives considered:** Caller-selected SQL tables, raw JSON rendering, grouping randomized ciphertext, rewriting old revisions, and a duplicate authoritative audit store (rejected). Add per-source time/ID and measured actor/IP indexes rather than unbounded reads or deep offsets.

## Contracts, workspace, and verification

**Decision:** Stage standalone Admin OpenAPI 3.1 plus an updated Auth design contract. At implementation start, promote them into `backend/api/openapi`, wire the existing Maven and `frontend/scripts/openapi.mjs` generation and drift checks, and keep RBAC endpoints authoritative. Use the existing `WorkspaceLayout`, `PrivilegeRoute`, effective privileges and design tokens. Cover irreversible actions and session transitions using real PostgreSQL and Redis, concurrency tests, and audited fixtures.

**Rationale:** The repository already generates Auth/RBAC contracts and clients. Reusing that workflow avoids handwritten transport and protects both the admin workspace and the new sign-in continuation. No later-module capability or prototype fixture needs to ship.

**Alternatives considered:** A separate admin application or temporary mock transport (duplicates session and privilege behavior), and database-independent acceptance tests alone (cannot prove transaction, migration or refresh semantics).
