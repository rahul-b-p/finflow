# Implementation Plan: Module 4 — Administration

**Branch**: `dev` (feature ID `004-admin-operations`) | **Date**: 2026-12-18 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/004-admin-operations/spec.md`

## Summary

Add an operations workspace for pending registrations, account lifecycle, RBAC handoffs, audit search and revision inspection, and global authentication policy. Keep identity, grants, and sessions owned by their current modules. Compose administrative writes transactionally, use guarded read adapters over existing audit evidence, and extend both Auth sign-in paths so saved policy has enforceable effects.

## Technical Context

**Language/Version**: Java 17, Spring Boot 3.3.4; TypeScript 5.9, React 19, Vite 7, Node 22.12+.  
**Primary Dependencies**: Spring MVC/Security/Data, Liquibase, OpenAPI Generator, `openapi-typescript`, `openapi-fetch`, React Router and existing workspace/theme components.  
**Storage**: PostgreSQL 15+ for account state, policy, and audit evidence; Redis for sessions, challenges, and continuation state. No new runtime services.  
**Testing**: Existing Maven/JUnit integration setup with real PostgreSQL and Redis for acceptance; Vitest and Testing Library; contract generation and migration rollback in CI.  
**Target Platform**: Existing Spring Boot/Vite deployment, desktop and mobile web.  
**Project Type**: Contract-first web application, modular monolith.  
**Performance Goals**: Non-workflow endpoint p95 ≤200 ms under normal staging load; ≥95% of directory and combined audit searches show a first page within two seconds at release-fixture scale.  
**Constraints**: Internal identifiers never cross the wire; encrypted PII, non-PII logs, fail-closed live authorization, immutable same-transaction audit evidence, no dependency on later modules.  
**Scale/Scope**: 10,000 managed accounts and 100,000 audit events for release validation; Admin designs 22–26 and 45–47 plus empty and existing RBAC/Auth states.

## Constitution Check

*Pre-research: pass for planning. Post-design: pass for the proposed design; the following are implementation and release gates, not claims about the existing code.*

| Gate | Design and verification |
| --- | --- |
| Security and trust | Keep AES-encrypted PII and use a keyed exact-email lookup, scoped AES references, live account/policy checks, and existing decode recovery. Proof-only enrollment and denial on missing eligibility are contract requirements. Test concurrent generation/policy changes, refresh grace, and protected references across sessions. |
| Contract first | Stage OpenAPI 3.1 designs and promote them before implementation; generate Spring interfaces and frontend clients and require drift checks, including Auth version and spec-copy synchronization. |
| Complete audit | Use same-transaction shadow revisions and enforce append-only writes. Register every shipped source once, sanitize newly written and displayed payloads, represent legacy gaps honestly, and block rollout if retained legacy privacy cannot be addressed under evidence retention. |
| RBAC at each layer | Register all new action/continuation privileges before code. Enforce them at the method boundary and in target eligibility where relevant; frontend gating is supplementary. RBAC remains the authoritative owner of grant and role changes. |
| Migration and rollback | Versioned Liquibase changesets with explicit rollback, separate data/schema work, preflight and automated fresh/upgrade rollback checks. An operational downgrade after new state exists requires an approved safe restore or forward fix, not automatic reactivation. |
| Architecture and quality | Module ports, shared Problem Details, no additional tooling dependencies at runtime. Verify performance, privacy, unit/contract/integration coverage, responsive flows, SpotBugs and dependency checks per the [constitution](../../.specify/memory/constitution.md). |

## Project Structure

### Documentation (this feature)

```text
specs/004-admin-operations/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
└── contracts/
    ├── admin-api.yaml
    ├── auth-api.yaml
    └── integration.md
```

### Source Code (repository root)

```text
backend/
├── api/openapi/                         # promote Admin and updated Auth contracts
├── src/main/java/com/finflow/
│   ├── core/audit/                     # extend coverage and capture primitives
│   ├── core/security/                  # live session admission
│   └── modules/
│       ├── admin/                      # proposed module: controller, orchestration, read adapters
│       ├── auth/                       # policy consumption and enrollment/session paths
│       ├── foundation/                 # account lifecycle/search ports and encrypted identity indexes
│       └── rbac/                       # reuse approval and role operations; seed new privileges
├── src/main/resources/db/changelog/    # versioned Module 4 changesets
└── src/test/java/com/finflow/           # unit, integration, acceptance
frontend/
├── scripts/openapi.mjs                 # generation and drift
└── src/
    ├── api/                            # generated transport and thin Admin adapter
    ├── pages/                          # proposed admin pages and existing RBAC/Auth integration
    ├── WorkspaceLayout.tsx
    └── theme.css
```

**Structure Decision**: Use canonical `backend/` and `frontend/`, not the `be`/`fe` aliases. Only owners write their domain records; the audit reader uses registered read adapters rather than cross-module entity or repository access.

## Implementation sequence

1. Promote the design contracts, add generation/drift gates, and register operation privileges with non-requestable/default-ineligible policy. Land Liquibase schema before entities: protected search index, management/auth generation, decision/actions/policy and shadows, audit guards and coverage. Separate data backfill and privilege seeds from schema changes.
2. Deliver approval/rejection and People workflows through the RBAC approval and Foundation lifecycle boundaries. Add common role/status concurrency control and session eligibility before enabling suspension/deletion; wire the existing RBAC handoff.
3. Implement normalized read-only audit adapters, filters and cursor paging before building Audit Trail and Revision History. Test each registered source and audit-write rollback, including legacy records and deleted entities.
4. Wire policy reads and writes, fixed new-session deadlines and MFA continuation through existing password and Google paths. Enable policy saves only when both paths, bearer admission and refresh/replay consume the policy. Add Configuration and enrollment screens.
5. Run the [quickstart matrix](quickstart.md), security and contract checks, migration/rollback, and both viewport and performance validation. No later-module UI or service implementation is needed.
