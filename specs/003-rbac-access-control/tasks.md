---
description: "Implementation tasks for FinFlow Module 3 RBAC"
---

# Tasks: Module 3 — Role-Based Access Control (RBAC)

**Input**: [Spec](spec.md), [plan](plan.md), [research](research.md), [data model](data-model.md), [OpenAPI](contracts/rbac-api.yaml), [integration contract](contracts/integration.md), and [quickstart](quickstart.md).

**Tests**: Each story has independent acceptance scenarios. Write its contract, integration, and UI tests before its implementation, and verify that they fail for the missing behavior. Use actual PostgreSQL and Redis for transaction, session, and migration checks; unit and component tests do not replace those checks.

## Format: `[ID] [P?] [Story] Description`

`[P]` means a task can run alongside the identified sibling tasks once its prerequisites are complete; it does not override phase gates. Paths are repository-relative. New paths identify planned files, not files that already exist.

## Phase 1: Setup (Shared Infrastructure)

- [X] T001 Confirm the Module 1/2 baseline and approved 12-operation OpenAPI 3.1 contract, then mirror `specs/003-rbac-access-control/contracts/rbac-api.yaml` to `backend/api/openapi/finflow-rbac-api.yaml`; do not change the Auth contract or implement uncontracted endpoints.
- [X] T002 [P] Pin compatible Spring Boot 3/Jakarta interface and DTO generation in `backend/pom.xml` and compile the RBAC output in a separate generated package; align inputs and generated compilation in `deploy/docker/backend.Dockerfile` (after T001).
- [X] T003 [P] Extend `frontend/package.json` to generate `frontend/src/api/generated/rbac.ts` and verify both canonical/backend contract copies and regenerated output without losing the Auth drift check (after T001).
- [X] T004 [P] Add isolated PostgreSQL 15 and Redis 7 test configuration and real bearer/fixture support in `backend/src/test/resources/application-rbac-test.yml` and `backend/src/test/java/com/finflow/modules/rbac/RbacTestSupport.java`; fail clearly if dependencies are missing or non-disposable. Set up the synthetic requestable capability and protected fixture action on the test classpath only (after T001).

## Phase 2: Foundational (Blocking Prerequisites)

- [X] T005 Add a versioned include in `backend/src/main/resources/db/changelog/db.changelog-master.xml` and `backend/src/main/resources/db/changelog/v1.1.0/db.changelog-v1.1.0.xml`; add `backend/src/main/resources/db/changelog/v1.1.0/v1.1.0-001-rbac-schema.xml` with explicit rollback for shared RBAC schema, indexes and JSONB shadows (including `user_roles_aud`). Fail preflight for ambiguous legacy role assignments, then enforce: “Built-in roles only. Enforce at most one assignment in storage and one for an eligible account in domain logic.” Preserve existing changesets.
- [X] T006 Add separate audited catalog/role seed and legacy baseline backfill changesets in `backend/src/main/resources/db/changelog/v1.1.0/v1.1.0-002-rbac-seed.xml` and `backend/src/main/resources/db/changelog/v1.1.0/v1.1.0-003-rbac-backfill.xml`, each with rollback. Enforce “Code is immutable and unique,” “register only supported operations by migration; no runtime privilege creation,” and role policy “Unique pair; explicit membership for all roles, no wildcard.” Use the research role grants, including `RBAC:ACCOUNT_APPROVAL_APPLY` and separate `RBAC:SUPER_ADMIN_ASSIGN`; seed no mock financial privileges. Backfill only the initial baseline for already-active end users, idempotently.
- [X] T007 [P] Implement typed indexed catalog, role policy, baseline, and member-grant access in `backend/src/main/java/com/finflow/modules/rbac/persistence/RbacAccessRepository.java`. Enforce a “Singleton header, monotonic revision”; “Retain required member access/request codes; accept only eligible codes”; “No duplicate entries; identical replacement is a no-op”; and member-grant “origin `BASELINE` or `REQUEST`,” “source baseline revision or approved request ID,” and “One active row per pair.” Use constraints from T005, including no duplication on baseline/request overlap (after T006).
- [X] T008 [P] Expose locked identity reads and mutations via `backend/src/main/java/com/finflow/modules/foundation/service/RbacIdentityPort.java` and `backend/src/main/java/com/finflow/modules/foundation/service/RbacIdentityService.java`, backed by `backend/src/main/java/com/finflow/modules/foundation/repository/UserRepository.java`. Project account UUID/status and one built-in role with assignment time, lock accounts in stable UUID order, and keep identity entities and repositories inside Foundation (after T006).
- [X] T009 [P] Implement fail-on-error, one-writer-per-change revisions in `backend/src/main/java/com/finflow/modules/rbac/audit/RbacAuditWriter.java` using `backend/src/main/java/com/finflow/core/audit/EntityAuditService.java`. Record “Affected entity key, insert/update/delete, protected actor reference, protected origin IP if attributable, UTC revision time, allowlisted JSONB diff.” Enforce append-only application access and same-transaction writes, including `users` activation and `user_roles` assignment, without duplicate generic revisions; trust forwarded IP only through the configured trusted proxy boundary (after T006).
- [X] T010 [P] Add purpose-scoped account/request references in `backend/src/main/java/com/finflow/modules/rbac/security/RbacReferenceResolver.java` using `backend/src/main/java/com/finflow/core/security/IdObfuscationService.java` and `backend/src/main/java/com/finflow/modules/auth/service/SessionService.java`. Make the Redis consecutive-failure/reset transitions atomic: first/second genuine decode failure `449`, third revokes session and returns `401`, successful decode resets; valid out-of-scope references do not count (after T006).
- [X] T011 [P] Implement shared RBAC Problem Details and privacy rules in `backend/src/main/java/com/finflow/core/exception/GlobalExceptionHandler.java` and `backend/src/main/java/com/finflow/core/filter/RequestLoggingFilter.java`: field/message only, no plaintext reasons, PII, or session-reference values in validation errors, path logging or diagnostics. Preserve existing Auth behavior; wire RBAC conflict codes and unavailable-state handling from the integration contract (after T006).
- [X] T012 [P] Wire typed RBAC transport in `frontend/src/api/rbacClient.ts` and `frontend/src/api/apiClient.ts`; use the contract base path and existing same-origin bearer transport, re-fetch source data on stale references, never substitute the signed-in user ID for a target, preserve `403` as denial rather than sign-out, and avoid automatic replay when a write's outcome is uncertain (after T003; may overlap T007–T011).
- [X] T013 Add the live, fail-closed operation evaluator in `backend/src/main/java/com/finflow/modules/rbac/security/RbacPrivilegeEvaluator.java`; resolve principal/session validity, current `ACTIVE` status, explicit role policy and `END_USER` member grants without consulting snapshot roles for authorization. No cross-request entitlement cache; allow read-only request-local memoization and perform fresh checks inside writes. Distinguish denial from unavailable storage and keep resource scope separate (after T007–T011).
- [X] T014 Migrate protected MFA/logout to catalog-backed `@PreAuthorize` checks in `backend/src/main/java/com/finflow/modules/auth/controller/MfaController.java` and `backend/src/main/java/com/finflow/modules/auth/controller/AuthController.java`; remove injected protected MFA authorities from `backend/src/main/java/com/finflow/core/security/JwtAuthenticationFilter.java` where no longer needed. Preserve public bootstrap and challenge-token behavior and run existing Auth session/MFA regression tests (after T013).

**Checkpoint**: Contract generation compiles, reversible catalog/audit schema and explicit grants are available, and protected operations can use current access independently of the UI.

## Phase 3: User Story 1 — Receive baseline access on account approval (P1, minimum MVP)

**Goal**: A newly active member receives precisely the onboarding baseline and can only use operations within their privilege and resource scope.

**Independent test**: Through the in-process approval boundary, activate a pending member, allow a baseline operation, and deny a non-default or out-of-scope operation using a valid session. Repeat approval and inject audit failure to prove no duplicate grants or partial activation.

### Tests

- [X] T015 [P] [US1] Add contract coverage for `GET /me/access` in `backend/src/test/java/com/finflow/modules/rbac/MyAccessContractTest.java`: current codes, no raw IDs, inactive/unauthenticated/missing privilege/unavailable outcomes, and no authorization from admin role labels or session snapshots.
- [X] T016 [P] [US1] Add independent baseline and proxied-operation coverage in `backend/src/test/java/com/finflow/modules/rbac/AccountApprovalIntegrationTest.java`: exact baseline, active retry without regrant, denied scope, failed eligibility and audit rollback, plus migration backfill isolation from pending identities.

### Implementation

- [X] T017 [US1] Implement proxied `approvePendingEndUser(targetAccountId)` in `backend/src/main/java/com/finflow/modules/rbac/service/AccountApprovalService.java` using the live approver privilege, baseline-header lock before account locks, audited activation and all grants in one transaction, `ACTIVATED`/`ALREADY_ACTIVE` results and typed conflicts. Do not expose a public approval route (after T015–T016).
- [X] T018 [US1] Implement `GET /me/access` on generated interfaces in `backend/src/main/java/com/finflow/modules/rbac/controller/MyAccessController.java` and `backend/src/main/java/com/finflow/modules/rbac/service/MyAccessService.java`, with `RBAC:SELF_READ`, private/no-store responses, and current codes only. Run T015–T016 to close the MVP checkpoint.

## Phase 4: User Story 2 — Request and track additional access (P1)

**Goal**: Members can view their own accessible and requestable features and safely submit and track requests, including resubmission after rejection.

**Independent test**: With an eligible synthetic feature, submit a valid reason and see `Requested`; verify the action remains denied, duplicate submission creates no extra request, and a seeded rejection remains visible when a new request is submitted. No reviewer UI required.

### Tests

- [X] T019 [P] [US2] Add contract tests for `GET /me/features`, `GET /me/requests`, and `POST /me/requests` in `backend/src/test/java/com/finflow/modules/rbac/MemberRequestContractTest.java`: member visibility/scope, pagination, input validation, encrypted-reference responses, and Problem Details for duplicate, already-held, or ineligible requests.
- [X] T020 [P] [US2] Add PostgreSQL request tests in `backend/src/test/java/com/finflow/modules/rbac/MemberRequestIntegrationTest.java`: simultaneous submissions yield one pending row, rejected history survives resubmission, pending access stays denied, and encrypted reasons never appear in audits or validation errors.
- [X] T021 [P] [US2] Add responsive member-flow and guard tests in `frontend/src/pages/rbac/MemberAccessPage.test.tsx` and `frontend/src/components/guards/PrivilegeRoute.test.tsx`: own status, rejected-and-retry, labeled reason validation, mobile keyboard navigation, unavailable/denied states, and no false success.

### Implementation

- [X] T022 [US2] Add `backend/src/main/resources/db/changelog/v1.1.0/v1.1.0-004-rbac-requests.xml` and its include in `backend/src/main/resources/db/changelog/v1.1.0/db.changelog-v1.1.0.xml`: request UUID, requester UUID and privilege code, “encrypted reason (trimmed, 1–1000 characters before encryption),” status `REQUESTED`/`APPROVED`/`REJECTED`, UTC submission time, reviewer UUID and decision time. Enforce “Decision metadata is absent until terminal state and mandatory thereafter,” “PostgreSQL partial unique index on requester + privilege where `REQUESTED`,” and both queue/member indexes, JSONB shadow and rollback (after T019–T021).
- [X] T023 [US2] Implement request persistence, submission, and current-feature/history projection in `backend/src/main/java/com/finflow/modules/rbac/persistence/PrivilegeRequestRepository.java` and `backend/src/main/java/com/finflow/modules/rbac/service/MemberRequestService.java`. Require active `END_USER`, eligible unheld code and valid reason, settle duplicate atomically, keep rejected history, encrypt the reason with the existing converter, and append a privacy-safe revision with the write. “No business-reason text outside the encrypted domain field and authorized review response.”
- [X] T024 [US2] Bind the three member endpoints to generated interfaces in `backend/src/main/java/com/finflow/modules/rbac/controller/MemberRequestController.java`. Enforce the two catalog codes from the contract, obtain the account from the principal, return scoped projections with session-bound request IDs, and map conflicts without leaking input.
- [X] T025 [P] [US2] Build capability state and reusable route/nav gating in `frontend/src/context/EffectiveAccessContext.tsx`, `frontend/src/components/guards/PrivilegeRoute.tsx`, `frontend/src/WorkspaceLayout.tsx` and `frontend/src/workspace.css`. Clear state on session change, revalidate on entry/in-app refresh and drift, and provide the same capability-filtered links in a keyboard-operable mobile menu (after T018 and T021; may overlap T022–T024).
- [X] T026 [US2] Implement the Feature access and Request a privilege screens in `frontend/src/pages/rbac/MemberAccessPage.tsx` and `frontend/src/pages/rbac/PrivilegeRequestPage.tsx`; connect routes in `frontend/src/App.tsx` and the member entry in `frontend/src/MemberHome.tsx`. Use `frontend/src/theme.css` tokens and both screen-map widths; show previous rejection and eligibility without claiming a grant. Reconcile from confirmed submission or refreshed state (after T024–T025).

## Phase 5: User Story 3 — Review and decide privilege requests (P1)

**Goal**: A reviewer can approve or reject a request once; approval adds only the named access, and both outcomes are auditable.

**Independent test**: Seed pending requests, approve one and reject another, verify live access with the same member token, and prove that a competing review returns the persisted outcome without another grant or revision. Policy-management screens are not required.

### Tests

- [X] T027 [P] [US3] Add contract tests for `GET /requests`, `GET /requests/{requestRef}`, and `PUT /requests/{requestRef}/decision` in `backend/src/test/java/com/finflow/modules/rbac/RequestReviewContractTest.java`. Verify masks, review-only reason, allowed decisions, empty vs. unavailable queue, self-review denial, stale/scope distinctions, decode failure/reset/revocation, and terminal response on competing decisions.
- [X] T028 [P] [US3] Add real-transaction and same-session tests in `backend/src/test/java/com/finflow/modules/rbac/RequestDecisionIntegrationTest.java`: approval and rejection, ineligible requester or privilege still rejectable, active already-held grant, competing outcomes, privacy-safe actor/outcome revision, and rollback if audit fails.
- [X] T029 [P] [US3] Add reviewer UI tests in `frontend/src/pages/rbac/AccessReviewPage.test.tsx`: masked queue/detail, reason rendered as text, permitted actions, rejected/ineligible outcomes, actual response after a competing decision, and 449/503 recovery without unsafe replay.

### Implementation

- [X] T030 [US3] Implement pending queue and transactional review in `backend/src/main/java/com/finflow/modules/rbac/service/RequestReviewService.java` and extend `backend/src/main/java/com/finflow/modules/rbac/persistence/PrivilegeRequestRepository.java`. Lock actor/target accounts before the request; recheck scope and live reviewer privileges. Enforce `REQUESTED` → `APPROVED`/`REJECTED` once, record reviewer/UTC decision time, grant only the named privilege without duplication; atomically persist allowlisted audit and return prior terminal outcome on retry (after T027–T029).
- [X] T031 [US3] Implement the three review endpoints in `backend/src/main/java/com/finflow/modules/rbac/controller/RequestReviewController.java`; apply `RBAC:REQUEST_REVIEW`, resolve purpose-bound references, produce a stable paginated pending list and no-store masked detail, and normalize unavailable, ineligible and committed decision outcomes.
- [X] T032 [US3] Implement Access control queue and Privilege request review in `frontend/src/pages/rbac/AccessControlPage.tsx` and `frontend/src/pages/rbac/AccessReviewPage.tsx`; wire capability-gated routes in `frontend/src/App.tsx`. Provide independent panel states for queue and (when US4 lands) role catalog, refresh the list after decisions, and show empty, unavailable, and committed outcomes at both reference widths (after T031 and T026).

## Phase 6: User Story 4 — Manage future defaults and role assignments (P2)

**Goal**: Authorized policy managers can prospectively change defaults and assign supported roles without leaking or retaining obsolete access.

**Independent test**: Revise defaults, compare an existing member with a newly approved member, assign a role to another active account, and confirm both immediate permission changes and reviewer denial of policy edits. Request review need not run to test these commands.

### Tests

- [X] T033 [P] [US4] Add contract tests for `GET /roles`, `GET/PUT /defaults`, `GET /role-targets`, and `PUT /role-targets/{accountRef}/role` in `backend/src/test/java/com/finflow/modules/rbac/RbacPolicyContractTest.java`: explicit read/write privileges, expected revision/role, mandatory defaults, masked picker, 403/404/409/449 outcomes, review-only principals, and no raw account IDs.
- [X] T034 [P] [US4] Add transactional policy tests in `backend/src/test/java/com/finflow/modules/rbac/RbacPolicyIntegrationTest.java` for prospective baseline, no-op repeats, same-token privilege removal, return to `END_USER` with only the current baseline, protected audit before/after state and rollback, self-change denial, and concurrent role changes preserving an active Super Admin.
- [X] T035 [P] [US4] Add settings UI tests in `frontend/src/pages/rbac/AccessPolicyPage.test.tsx`: fixed required defaults, eligible choices, masked role picker, direct-link denial for reviewers, no overwrite on stale revision/role, and accessible save/failure feedback.

### Implementation

- [X] T036 [P] [US4] Implement future-default replacement in `backend/src/main/java/com/finflow/modules/rbac/service/DefaultPolicyService.java`, enforcing explicit policy privilege, locked current revision, eligible unique choices including required codes, audited membership replacement/revision increment, and no updates to existing member grants (after T033–T035).
- [X] T037 [P] [US4] Implement narrow active-account projection and audited assignment in `backend/src/main/java/com/finflow/modules/rbac/service/RoleAssignmentService.java`. Require another active account, a matching expected role and built-in destination; transition to/from `SUPER_ADMIN` only for an explicitly authorized active Super Admin. Acquire the shared PostgreSQL administrative guard before baseline/account locks, preserve the last active Super Admin and expose the guard for future lifecycle commands. Remove member-specific grants on departure, apply only the current baseline on entry, and leave identical assignments unchanged (after T033–T035; consume existing ports, stay disjoint from T036).
- [X] T038 [US4] Implement role/defaults/picker REST contracts in `backend/src/main/java/com/finflow/modules/rbac/controller/RbacPolicyController.java`, securing each generated operation by its catalog code; use masked labels/opaque references and authoritative conflict responses (after T036–T037).
- [X] T039 [US4] Implement role catalog, Default privileges and Assign role in `frontend/src/pages/rbac/AccessControlPage.tsx`, `frontend/src/pages/rbac/DefaultPrivilegesPage.tsx`, and `frontend/src/pages/rbac/AssignRolePage.tsx`; add routes in `frontend/src/App.tsx`. Use a paginated narrow picker, not a People directory; display future-only baseline semantics, fixed minimum defaults, and expected-state conflict recovery (after T032 and T038).

## Final Phase: Polish & Cross-Cutting Concerns

- [X] T040 [P] Introduce the shared `AuditCoverageRegistry` / `ModuleAuditCoverage` seam in `backend/src/main/java/com/finflow/core/audit/` and register all RBAC shadows (`rbac_privileges_aud`, `rbac_role_privileges_aud`, `rbac_default_policy_aud`, `rbac_default_privileges_aud`, `rbac_member_grants_aud`, `rbac_requests_aud`) plus `user_roles_aud` via `backend/src/main/java/com/finflow/modules/rbac/audit/RbacAuditCoverage.java`. Add an integration check verifying registration in the live registry, and document the Module 4 consumer obligations in `specs/003-rbac-access-control/contracts/integration.md` (do not build the Module 4 viewer here).
- [X] T041 [P] Add PostgreSQL fresh install, Module 2 upgrade, invalid legacy preflight, rollback/reapply, and append-only/audit failure checks in `backend/src/test/java/com/finflow/modules/rbac/RbacMigrationTest.java`; cover data rollback before schema rollback and run the Liquibase command in the quickstart against disposable infrastructure.
- [X] T042 [P] Assemble the quickstart acceptance suite at `backend/src/test/java/com/finflow/modules/rbac/RbacAcceptanceTest.java` and add the bounded loopback opt-in browser fixture in `backend/src/test/java/com/finflow/modules/rbac/RbacBrowserReviewFixture.java`. Exercise the 12-operation access matrix with real bearer sessions and confirm production builds contain no fixture capability or route.
- [X] T043 [P] Add CI build/verification in `.github/workflows/rbac-validation.yml` for canonical/backend contract parity, generated artifacts, versioned contract compatibility, backend/frontend tests and code generation, real PostgreSQL/Redis acceptance and Liquibase rollback/reapply, and Constitution-mandated static analysis (SpotBugs and OWASP Dependency Check); retain Auth drift/test coverage.
- [X] T044 Run [quickstart](quickstart.md) end to end (including the documented normal-load P95 latency benchmark) and record results in `specs/003-rbac-access-control/checklists/validation.md`: `SC-001`–`SC-005`, P95 ≤200 ms under documented normal load, auth regressions, manual keyboard and 1440/390 px reviews with the timed 90% completion targets, and audit log/PII checks. Mark unrun or failing gates explicitly; do not claim release readiness until requirements and merge gates pass (after T040–T043).

## Dependencies & Execution Order

```mermaid
flowchart TD
    Setup[Setup and code generation] --> Foundation[Shared catalog and enforcement]
    Foundation --> US1[US1 · Baseline and activation]
    US1 --> US2[US2 · Member submissions]
    US2 --> US3[US3 · Reviewer decisions]
    US1 --> US4[US4 · Defaults and roles]
    US3 --> UI[Integrate policy UI into Access control]
    US4 --> UI
    UI --> Verify[Release validation and merge gates]
```

- **Phase gates:** Setup → Foundation → US1. US2 uses US1 access and baseline. US3 uses US2 request storage and routing, but its tests seed requests directly. US4 backend/tests depend on US1 and can run alongside US2/US3; T039 waits for T032 to avoid parallel edits to the shared shell and router. Final validation requires all stories.
- **Within a story:** Start with its contract/integration/UI test tasks and observe meaningful failures, then work from schema and services to controllers to integration. Where the HTTP API is not yet available, UI tests can use contract-shaped mocks.
- **Traceability:** T001–T014 cover the shared work for `FR-001`, `FR-002`, `FR-010`; US1 adds `FR-003`; US2 covers `FR-004`–`FR-005`; US3 covers `FR-006`–`FR-007`; US4 covers `FR-008`–`FR-009`. The three UI stories cover `FR-011`, and T040–T044 close cross-cutting validation.

## Parallel Execution Examples

| Scope | Tasks that can run together |
| --- | --- |
| Setup and foundation | After T001, backend generation T002, frontend generation T003, and fixtures T004. After schema/seeds, persistence T007, identity T008, audit T009, references T010, and Problem Details/logging T011. |
| US1 | Contract coverage T015 and activation/enforcement integration tests T016. |
| US2 | Contract, transaction, and UI tests T019–T021. After its prerequisites, navigation/provider T025 can run while request schema/service/controller T022–T024 proceed. |
| US3 | Contract, competing-decision integration, and UI tests T027–T029. |
| US4 | Contract, policy integration, and UI tests T033–T035; then default policy T036 and assignment T037 in disjoint services. Defer shared route edits to T039. |
| Final | Audit registration, migration tests, acceptance harness, and CI definitions T040–T043 can be prepared in separate files after the story work. Run T044 only after all are ready. |

## Implementation Strategy

1. **Minimum MVP:** Complete setup, foundation, and US1. Demonstrate atomic activation, exact default grants, and operation/resource enforcement using a real session. This is an independently testable onboarding increment, not the full RBAC release.
2. **Member/reviewer increment:** Add US2 and US3. Validate the full request-to-decision loop with the test-only capability while the production requestable catalog can remain empty.
3. **Policy and release:** Add US4 and run the final gates. Module 4 owns registration review and the audit viewer; do not ship mock financial features or a temporary public approval endpoint to complete the demo.
