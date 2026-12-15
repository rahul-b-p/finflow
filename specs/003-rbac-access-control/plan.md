# Implementation Plan: Module 3 — Role-Based Access Control (RBAC)

**Branch**: `feat/spec-003` | **Feature**: `003-rbac-access-control` | **Date**: 2026-12-15 | **Spec**: [spec.md](spec.md)

**Input**: `specs/003-rbac-access-control/spec.md` and the FinFlow constitution, module references, and design handoff.

**Implementation baseline**: `dev` at `75e2438`, with Modules 1 and 2 present. Its tracked tree matches the `699f38b` planning baseline. Spec Kit resolves the feature directory from `.specify/feature.json`.

## Summary

Make current effective privileges authoritative for authenticated operations. On onboarding, atomically grant the configured least-privilege baseline and activate the account. Let members request additional privileges and see their outcomes; authorized administrators review those requests and separately manage future defaults and built-in role assignments. Reuse the auth session, audit, and theme infrastructure. Store grants and decisions in PostgreSQL so changes take effect on the next protected action without reauthentication. Module 4 will call the internal approval command and consume the audit coverage; business modules will register their own capabilities.

## Technical Context

- **Language / version**: Java 17, Spring Boot 3.3.4 baseline; TypeScript 5.9, React 19, Vite 7, Node 22.12+.
- **Primary dependencies**: Spring Security method security, Spring Data JPA/JDBC, Liquibase, existing AES-GCM conversion and session ID services, Maven, OpenAPI 3.1, `openapi-typescript` and `openapi-fetch`. Pin a compatible Spring interface/DTO generator and verify the exact contract through code-generation smoke tests before writing controllers.
- **Storage**: PostgreSQL 15+ is authoritative for identity state, grants, policy, decisions and audit. Redis 7 uses existing active sessions and decryption-failure counters; do not cache grants across requests.
- **Testing**: JUnit/Spring Boot tests, disposable PostgreSQL/Redis integration and rollback tests, Vitest/Testing Library, contract compilation and drift checks, responsive desktop/mobile usability checks, SpotBugs and OWASP Dependency Check (CI quality gates).
- **Target / project type**: FinFlow's Linux/container modular monolith with same-origin responsive web client; no new runtime service.
- **Performance goals**: P95 ≤200 ms for non-workflow endpoints under normal load, per constitution. Use bounded pages, indexed grant/status lookups, and no per-row authorization queries on a page. Verify on a staging-like instance using the normal-load parameters and sample size documented in [quickstart](quickstart.md).
- **Constraints / scope**: Active account + explicit operation privilege + resource scope; write and audit together; no role-label bypass, raw internal IDs, reason/PII leaks, or temporary public account-approval route. Scope is the member access/request surfaces, admin queue/review/defaults/role assignment, and internal Module 4 seam. No service or payment features are introduced.

## Constitution Check

| Gate | Pre-design decision | Post-design check |
| --- | --- | --- |
| I. Security & Trust | Reuse Module 2 session validity and encryption; annotate every new protected entry point and make authorization fail closed. | [HTTP/integration contract](contracts/integration.md) defines explicit privilege, scope, stale-reference recovery, and log redaction. Protected MFA/logout join the live catalog, without changing their user flows. Existing public Auth bootstrap/challenge semantics remain Module 2 behavior, not an anonymous RBAC grant. |
| II. Contract-first | Approve OpenAPI 3.1 before backend/frontend implementation and generate both surfaces. | [OpenAPI](contracts/rbac-api.yaml) defines all twelve operations. Implementation must pin code generation, update build inputs and CI, and prohibit uncontracted endpoints. Generator and breaking-change checks are delivery gates, not claimed as complete. |
| III. Audit Everything | Write immutable revisions with privacy-safe changed values in the transaction; cover role join changes. | [Data model](data-model.md) specifies JSONB shadows, audited writes, and failure rollback. Introduce a shared `AuditCoverageRegistry` / `ModuleAuditCoverage` seam in `core/audit` and register all RBAC `*_aud` tables (`user_roles_aud` and RBAC shadows) into it at startup so Module 4 Administration's audit viewer consumes the live coverage map without inverting the module build order. |
| IV. RBAC at Every Layer | Use finite catalog entries and explicit grants for every role; service and UI observe the same effective privilege semantics. | [Research](research.md) and [integration contract](contracts/integration.md) specify live lookups, explicit seeded grants, authority/resource checks, and no bypass. Register any added operation before implementation. |
| V. Versioned Rollbacks | Add a release changelog; no edits to applied changesets; separate schema from seed/backfill. | [Data model](data-model.md) and [quickstart](quickstart.md) define migration preflight, reverse-order rollback and PostgreSQL coverage. CI must gate promotion on rollback/reapply. |

**Post-design assessment**: No design exception requested. The plan does not certify existing Auth endpoints or shared infrastructure as fully constitution-compliant; maintain the existing bootstrap contract and meet the gates above for changed/new operations. Do not merge with an unmet audit registration, generation, migration, or security gate.

## Project Structure

### Documentation (this feature)

```text
specs/003-rbac-access-control/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── checklists/
│   └── validation.md
└── contracts/
    ├── rbac-api.yaml
    └── integration.md
```

### Source Code (repository root)

```text
backend/
├── api/openapi/                           # mirror the approved RBAC contract beside Auth
├── pom.xml                               # Spring interfaces/DTOs and verification
└── src/
    ├── main/java/com/finflow/
    │   ├── modules/rbac/                 # new evaluator, use cases, domain, persistence, controllers
    │   ├── modules/foundation/          # identity and role persistence through a public seam
    │   ├── modules/auth/                # existing protected actions and session boundary
    │   └── core/                        # shared audit (including AuditCoverageRegistry), security, and Problem Details seams
    ├── main/resources/db/changelog/     # new versioned schema and separate data changesets
    └── test/java/com/finflow/            # proxy, transaction, integration, rollback, and fixture coverage
frontend/
├── package.json                          # generation and drift checks
└── src/
    ├── api/                              # generated RBAC types and shared session transport
    ├── components/guards/                # session guard plus effective-privilege guard
    ├── pages/rbac/                       # member and admin RBAC views
    └── context/                          # session-scoped effective access, separate from Auth
.github/workflows/                        # contract, rollback, and frontend validation in CI
deploy/docker/                            # include API build inputs in backend image
```

**Structure Decision**: Extend the current `backend/` and `frontend/` applications. Reuse `WorkspaceLayout`, `theme.css`, and shared controls. Use module interfaces for identity/approval and audit consumption; do not expose repository or entity types across module boundaries. No separate authorization service, mock business runtime, or Module 4 workspace is required.

## Phase 0: Research

[research.md](research.md) records decisions, alternatives, and the verified gaps in existing security, audit, contract generation, and responsive navigation. All planning-level decisions are resolved. Initial catalog choices intentionally permit an empty production requestable catalog until a real later feature is available; acceptance uses a test-only registered capability.

## Phase 1: Design and Delivery Order

1. **Contract and foundation (`FR-001`, `FR-002`, `FR-010`)**: Approve the contract, wire Maven/client generation and drift checks, add the catalog and audit schema, seed explicit role grants, and establish live operation/resource authorization and reference resolution. Exercise the existing auth/session contracts and non-workflow performance baseline. Use forward migrations and one audited writer per domain change.
2. **Approval baseline (`FR-003`)**: Provide the in-process activation and grant transaction, upgrade the minimum baseline for legacy active members, and prove retry/audit-failure behavior before building feature screens.
3. **Member requests and reviewer decisions (`FR-004`–`FR-007`, `FR-011`)**: Add request history, protected review, encrypted reasons, and transactional grant/decision writes. Implement member and admin flows with real session-aware state and an integration-only capability; cover duplicate and concurrent operations.
4. **Policy management and completion (`FR-008`–`FR-011`)**: Add future-default editing and narrow role assignment. Verify role change freshness, final Super Admin protection, and responsive usability. Run [quickstart](quickstart.md) scenarios for `SC-001`–`SC-005`, including the cross-module handoff and audit coverage registration.

**Phase 1 outputs**: [Data model](data-model.md), [HTTP contract](contracts/rbac-api.yaml), [internal and UI contract](contracts/integration.md), and [validation quickstart](quickstart.md). Task decomposition belongs to `/speckit-tasks`.
