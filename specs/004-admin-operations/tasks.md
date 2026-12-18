---
description: "Dependency-ordered implementation tasks for Module 4 — Administration"
---

# Tasks: Module 4 — Administration

**Input**: [Spec](spec.md), [plan](plan.md), [research](research.md), [data model](data-model.md), [contracts](contracts/integration.md), and [quickstart](quickstart.md).

**Tests**: The specification defines independent acceptance scenarios, and the plan and constitution require unit, contract, integration, rollback, and frontend validation. Write each story’s tests before its implementation and verify they fail for missing behavior, not broken test setup. Run each story’s tests again at its checkpoint.

## Format: `[ID] [P?] [Story] Description`

`[P]` tasks can run alongside the identified independent work after their prerequisites are complete; `[US1]`–`[US5]` identify the only story that owns a task. Paths are repository-relative. Use canonical `backend/` and `frontend/`; proposed files are named explicitly. Use production authorization and generated transport, not test-only routes or fixtures outside test paths.

## Phase 1: Setup (Shared Infrastructure)

- [ ] T001 Promote `specs/004-admin-operations/contracts/admin-api.yaml` to `backend/api/openapi/finflow-admin-api.yaml`; verify the staged `specs/004-admin-operations/contracts/auth-api.yaml` against the current Auth baseline and reserve its promotion for US5 before any new Auth endpoint code, keeping the earlier increments buildable.
- [ ] T002 [P] Add Admin Spring interface/DTO generation from the canonical contract in `backend/pom.xml`; keep generated sources separate from RBAC and verify generated interfaces compile.
- [ ] T003 [P] Register the Admin contract and spec-copy comparison in `frontend/scripts/openapi.mjs`; generate `frontend/src/api/generated/admin.ts` and confirm `npm run check:api-drift` detects divergence.
- [ ] T004 Add an Administration validation workflow in `.github/workflows/admin-validation.yml` following existing Auth and RBAC jobs: contract generation and drift, PostgreSQL/Redis tests, Liquibase rollback, frontend tests/build and security scans. Require the full release checks before publishing the complete module.

## Phase 2: Foundational (Blocking Prerequisites)

- [ ] T005 Add the versioned `backend/src/main/resources/db/changelog/v1.2.0/db.changelog-v1.2.0.xml` and include it from `backend/src/main/resources/db/changelog/db.changelog-master.xml`. Require explicit rollback for each changeset, no destructive implicit rollback of audit evidence, and separate schema, data migration and privilege seed changesets. Serialize subsequent edits to the manifest.
- [ ] T006 Register all `ADMIN:*` action codes and `AUTH:MFA_ENROLLMENT_SETUP`/`AUTH:MFA_ENROLLMENT_CONFIRM` in `backend/src/main/resources/db/changelog/v1.2.0/v1.2.0-001-admin-privileges.xml` and its manifest. Seed administrative role privileges per the integration contract, retain the `RBAC:ACCOUNT_APPROVAL_APPLY` prerequisite, make continuation privileges purpose-only, and exclude new codes from end-user defaults and member requests. Audit seed mutations.
- [ ] T007 [P] Add shared secure Admin transport and error handling in `frontend/src/api/adminClient.ts` using `frontend/src/api/generated/admin.ts` and existing session recovery; enforce no caching of protected data, clear unusable references/cursors, and reload on ambiguous writes instead of silently resending stale destructive actions.
- [ ] T008 [P] Add `backend/src/main/java/com/finflow/modules/admin/security/AdminReferenceResolver.java` and `backend/src/main/java/com/finflow/modules/admin/web/AdminProblemException.java`; integrate the existing scoped encryption, decode recovery and `backend/src/main/java/com/finflow/core/exception/GlobalExceptionHandler.java`. Distinguish invalid input, missing scope, stale revision, ordinary not-found, unavailable dependencies and genuine decode errors; never echo references or search terms.
- [ ] T009 Harden new audit capture in `backend/src/main/java/com/finflow/core/audit/AuditInterceptor.java`, `backend/src/main/java/com/finflow/core/audit/EntityDiffGenerator.java` and `backend/src/main/java/com/finflow/core/audit/EntityAuditService.java`; write true allowlisted before/after changes with trusted protected attribution and no raw PII, internal identifiers or secrets. Route custom writes through the mandatory transaction path and avoid duplicate listener writes. Protect trusted attribution in `backend/src/main/java/com/finflow/modules/rbac/audit/RbacAuditWriter.java` and cover failure propagation in `backend/src/test/java/com/finflow/core/audit/AuditInterceptorTest.java`.
- [ ] T010 Add missing append-only protections to Auth shadows via `backend/src/main/resources/db/changelog/v1.2.0/v1.2.0-002-audit-protections.xml`; register it and verify runtime UPDATE/DELETE cannot alter evidence. Register `users_aud` exactly once under Foundation in `backend/src/main/java/com/finflow/modules/foundation/audit/FoundationAuditCoverage.java` and the two Auth shadows under Auth in `backend/src/main/java/com/finflow/modules/auth/audit/AuthAuditCoverage.java`; retain existing RBAC ownership.
- [ ] T011 Create the reusable real PostgreSQL/Redis acceptance fixtures and executable `AdminAcceptanceTest` suite in `backend/src/test/java/com/finflow/modules/admin/AdminAcceptanceTest.java` and `backend/src/test/java/com/finflow/modules/admin/AdminFixtures.java`; allow targeted story test classes and generate synthetic accounts and sessions via existing boundaries. Do not enable fixture endpoints or bypass approval in production code.

**Checkpoint**: Generated contracts and shared admission/error/audit infrastructure are ready; service and UI implementation can start. The generated Auth delta and policy stay inactive until US5.

## Phase 3: User Story 1 — Decide pending registrations (P1, MVP)

**Goal**: Operations Overview and People show pending work; an authorized decision results in exactly the approved baseline or no grants.

**Independent test**: Register two applicants, approve one and reject the other, verify sign-in and grants, then race/retry a decision and inject audit failure. No final disposition is overwritten or partially committed.

- [ ] T012 [P] [US1] Write contract tests for `getOperationsOverview`, `listPendingRegistrations`, `getRegistration`, and `decideRegistration` in `backend/src/test/java/com/finflow/modules/admin/RegistrationContractTest.java`. Cover read versus decision privileges, replay shape, paging/count, and invalid or cross-session references.
- [ ] T013 [P] [US1] Write PostgreSQL/Redis race, exact-grant and rollback tests in `backend/src/test/java/com/finflow/modules/admin/RegistrationDecisionIntegrationTest.java`, and first-write/stale/empty and keyboard review tests in `frontend/src/pages/admin/RegistrationReviewPage.test.tsx`.
- [ ] T014 [US1] Define the registration decision and shadow in `backend/src/main/resources/db/changelog/v1.2.0/v1.2.0-003-registration-decisions.xml`, register them in the manifest and `backend/src/main/java/com/finflow/modules/admin/audit/AdminAuditCoverage.java`, and map `backend/src/main/java/com/finflow/modules/admin/registration/RegistrationDecisionRepository.java`. Apply “Applicant reference unique, `APPROVED`/`REJECTED`, reviewer, UTC decision time, optional baseline revision (approval only)” and “No manufactured decisions for historical activations.”
- [ ] T015 [US1] Extend `backend/src/main/java/com/finflow/modules/rbac/service/AccountApprovalService.java` and `backend/src/main/java/com/finflow/modules/foundation/service/RbacIdentityService.java` to support an audited transition from `PENDING_APPROVAL` to `ACTIVE` or `REJECTED`, preserving baseline-then-accounts locking for approvals and the existing RBAC authorization check. Recheck reviewer authority under lock and fail closed on anomalous pending-account grants.
- [ ] T016 [US1] Implement final decision orchestration and oldest-first pending count/page/detail in `backend/src/main/java/com/finflow/modules/admin/registration/RegistrationService.java` and `backend/src/main/java/com/finflow/modules/admin/web/RegistrationsController.java` using generated interfaces. Enforce “Same transaction as account transition, grants and audit” and “A repeat returns the persisted decision and current account status”; a reject writes no grants.
- [ ] T017 [US1] Build `frontend/src/pages/admin/OperationsOverviewPage.tsx`, `frontend/src/pages/admin/PeoplePage.tsx` and `frontend/src/pages/admin/RegistrationReviewPage.tsx` with `frontend/src/App.tsx` and `frontend/src/WorkspaceLayout.tsx`. Use Admin 22–24, text status/decision feedback and independent registration gating; update the count and queue after commit; omit fake metrics and future-module panels. Keep member sign-in feedback from the existing Auth behavior.

**Checkpoint**: Deliver or demo the registration MVP without waiting for general lifecycle, audit viewer or configuration work.

## Phase 4: User Story 2 — Find and manage existing accounts (P1)

**Goal**: Search the directory and safely suspend, reinstate or confirm deletion, with immediate loss of authorization on the next use of stale credentials.

**Independent test**: Find an active member with two sessions, suspend and reinstate, cancel then confirm deletion, and verify no old session comes back, no duplicate identity is provisioned, and retained history stays intact.

- [ ] T018 [P] [US2] Write contract tests for `searchManagedAccounts`, `getManagedAccount`, `suspendManagedAccount`, `reinstateManagedAccount`, and `confirmManagedAccountDeletion` in `backend/src/test/java/com/finflow/modules/admin/PeopleContractTest.java`. Test action-specific and read prerequisites, expiry/cursor, target scope, confirmation, management revision, no-store and error shape.
- [ ] T019 [P] [US2] Add tests in `backend/src/test/java/com/finflow/modules/admin/AccountLifecycleIntegrationTest.java` for concurrent demotion versus suspension, stale confirmation over intervening updates, rollback on audit failure, suspension/reinstatement refresh-grace invalidation, and deleted-identity reservation through register/Google/recovery. Add responsive People, details, cancel/confirm and no-match tests in `frontend/src/pages/admin/PeopleManagementPage.test.tsx`.
- [ ] T020 [US2] Add account management/auth generations, `DELETED` support, protected email index and lifecycle evidence/shadow schema in `backend/src/main/resources/db/changelog/v1.2.0/v1.2.0-004-account-management.xml`. Add separate canonical email preflight/backfill/uniqueness in `backend/src/main/resources/db/changelog/v1.2.0/v1.2.0-005-email-index-backfill.xml`; register both with rollback and audit evidence. Apply “Unique indexed email including deleted accounts” and retain federated identity links. Register lifecycle coverage in `backend/src/main/java/com/finflow/modules/admin/audit/AdminAuditCoverage.java`.
- [ ] T021 [US2] Implement `backend/src/main/java/com/finflow/modules/foundation/entity/User.java`, `backend/src/main/java/com/finflow/modules/foundation/repository/UserRepository.java` and `backend/src/main/java/com/finflow/modules/foundation/service/EmailLookupKey.java` for the independently keyed email lookup and bounded narrow-projection name scan. Paginate matches, not scanned rows; keep randomized encrypted PII and avoid plaintext indexes, terms in URLs and request-body logging. Route registration, bootstrap, password login/recovery, and Google through the same indexed identity rules, including `backend/src/main/java/com/finflow/modules/auth/service/GoogleOAuth2Service.java`.
- [ ] T022 [US2] Add the identity lifecycle port and implementation in `backend/src/main/java/com/finflow/modules/foundation/service/AccountLifecyclePort.java` and `backend/src/main/java/com/finflow/modules/foundation/service/RbacIdentityService.java`. Share `backend/src/main/java/com/finflow/modules/rbac/service/RoleAssignmentService.java`'s active-Super-Admin guard and account lock order. Apply “Status and role changes advance management revision. Suspension and deletion advance auth generation; reinstatement does not reset it.” Reject self/unauthorized administrative targets and stale revisions; do not modify grants on reinstatement.
- [ ] T023 [US2] Add generation-aware eligibility in `backend/src/main/java/com/finflow/modules/auth/service/SessionData.java`, `backend/src/main/java/com/finflow/modules/auth/service/SessionService.java`, `backend/src/main/java/com/finflow/modules/auth/service/SignInSessionService.java`, `backend/src/main/java/com/finflow/modules/auth/service/MfaChallengeStore.java` and `backend/src/main/java/com/finflow/core/security/JwtAuthenticationFilter.java`. Deny non-active/stale sessions on admission, rotation and grace replay and stale challenges at exchange. Treat legacy missing account generation as initial, never wildcard; make cleanup best effort without revoking new sessions.
- [ ] T024 [US2] Implement `backend/src/main/java/com/finflow/modules/admin/people/AccountManagementService.java` and `backend/src/main/java/com/finflow/modules/admin/web/PeopleController.java`. Within one transaction write the state and “Immutable evidence of target, actor, time, action and previous/new status, linked to managed account” plus both matching shadows. Enforce `ACTIVE` → `SUSPENDED`, `SUSPENDED` → `ACTIVE`, and `ACTIVE` or `SUSPENDED` → `DELETED`, with no restore. Apply “Lifecycle requests with stale revisions conflict; a current-version suspend of an already suspended account or reinstatement of an already active account is a no-op.” Do not enable write operations before T023.
- [ ] T025 [US2] Extend `frontend/src/pages/admin/PeoplePage.tsx` and add `frontend/src/pages/admin/AccountDetailsPage.tsx` and `frontend/src/pages/admin/DeleteAccountPage.tsx`; register guarded routes in `frontend/src/App.tsx`. Use Admin 23, 25–26 and User Search Empty; distinguish clearable empty vs. failure; confirm the named target with the reviewed revision, and return focus without mutation on cancel.

**Checkpoint**: Account lifecycle is ready only after regular and grace refresh, retained enrollment, stale confirmation, and last-Super-Admin tests pass.

## Phase 5: User Story 3 — Administer access from the Admin workspace (P2)

**Goal**: Let authorized operators use the existing RBAC workflows from Account Details and Admin navigation without new role or direct grant APIs.

**Independent test**: With a pending privilege request and separate reviewer/policy-manager accounts, verify reviewer-only access, role handoff for an eligible account, future-only default changes, and no registration/privilege queue mixing.

- [ ] T026 [P] [US3] Add a narrow RBAC handoff contract test to `backend/src/test/java/com/finflow/modules/admin/RoleHandoffContractTest.java` and a UI privilege/target handoff test in `frontend/src/pages/rbac/RoleHandoffPage.test.tsx`; exercise default editor denial, normal picker fallback and direct attempts with a wrong-purpose Admin reference.
- [ ] T027 [US3] Expose an eligible RBAC-issued target reference from `backend/src/main/java/com/finflow/modules/rbac/security/RbacReferenceResolver.java` through an RBAC role-target port, and populate `roleTargetRef`/`EDIT_ROLE` in `backend/src/main/java/com/finflow/modules/admin/people/AccountManagementService.java` only when RBAC permits it. Keep `backend/api/openapi/finflow-rbac-api.yaml` operations unchanged and reuse current role guard and privileges.
- [ ] T028 [US3] Wire `frontend/src/pages/admin/AccountDetailsPage.tsx` to `frontend/src/pages/rbac/AssignRolePage.tsx` using the protected target reference, retaining the standalone picker, and keep Access Control, request review and defaults under existing guards in `frontend/src/App.tsx` and `frontend/src/WorkspaceLayout.tsx`. Follow designs 27–30 and Review Queue; do not reimplement Module 3 decisions.

**Checkpoint**: The role/default/request controls work with ordinary RBAC permissions, not a new broad Administration permission.

## Phase 6: User Story 4 — Investigate changes across modules (P2)

**Goal**: Read a privacy-safe, immutable view of revisions across modules using combined filters, including when targets have been deleted.

**Independent test**: Seed audit revisions with different source formats and equal timestamps, combine all filters over UTC boundaries, inspect masked/legacy details, and deny direct lookup without audit permission.

- [ ] T029 [P] [US4] Write contract tests for `listAuditSources`, `listAuditRevisions`, and `getAuditRevision` in `backend/src/test/java/com/finflow/modules/admin/AuditTrailContractTest.java`. Cover all six filters, UTC boundaries and invalid range, scope-bound cursors, protected revision references and list/detail access denial.
- [ ] T030 [P] [US4] Add registered-source, tied-order paging, protected attribution and legacy/new comparison tests in `backend/src/test/java/com/finflow/modules/admin/AuditTrailIntegrationTest.java` and responsive filter/reset/inspect tests in `frontend/src/pages/admin/AuditTrailPage.test.tsx`. Verify deleted targets are still inspectable without a live directory join.
- [ ] T031 [US4] Add audit paging indexes in `backend/src/main/resources/db/changelog/v1.2.0/v1.2.0-006-audit-paging-indexes.xml` with explicit rollback and implement allowlisted source projections from `backend/src/main/java/com/finflow/core/audit/AuditCoverageRegistry.java` in `backend/src/main/java/com/finflow/modules/admin/audit/AuditReadRepository.java`. Use fixed source identifiers and bound values, time/source/local-ID descending keyset order, trusted masked IPv4/IPv6 and keyed actor equality. Enforce “The external cursor is opaque, filter-bound and session-bound; no table names, internal IDs, or unmasked values appear in responses.” Add selective indexes only when measured.
- [ ] T032 [US4] Implement safe field projection and service/controller in `backend/src/main/java/com/finflow/modules/admin/audit/AuditProjection.java`, `backend/src/main/java/com/finflow/modules/admin/audit/AuditTrailService.java` and `backend/src/main/java/com/finflow/modules/admin/web/AuditTrailController.java`. Keep “Each before/after slot is `VALUE` (including explicit `null`), `MASKED`, `NOT_APPLICABLE`, or `NOT_CAPTURED`.” Never infer history or return raw payloads; label snapshots and make unrecognized payloads metadata-only. Preserve “One source registration each, explicit allowed fields, protected stable filter keys, and no dependency on current directory records.” Support adding the policy source in US5.
- [ ] T033 [US4] Build `frontend/src/pages/admin/AuditTrailPage.tsx` and `frontend/src/pages/admin/RevisionHistoryPage.tsx` and guard their routes in `frontend/src/App.tsx` and `frontend/src/WorkspaceLayout.tsx`. Follow Admin 45–46, preserve filters on navigation, label UTC and legacy capture, and clarify masked/unavailable/not-applicable/null values with no edit/delete controls.

**Checkpoint**: Audit search and detail are independently testable with the registered sources and synthetic revisions; US5 adds the configuration source before full release.

## Phase 7: User Story 5 — Manage authentication policy (P2)

**Goal**: Read and save an audited global session lifetime and two-factor policy that both sign-in methods and existing sessions actually enforce.

**Independent test**: Save a new lifetime and move Optional → Required → Optional, checking password and Google enrollment/verification, old and new sessions, forced sign-in on unverified credentials, stale and invalid saves, and no revival of revoked sessions.

- [ ] T034 [US5] Promote the staged Auth delta to `backend/api/openapi/finflow-auth-api.yaml` and `specs/002-authentication/contracts/auth-api.yaml`; regenerate `frontend/src/api/generated/auth.ts`. Extend `backend/pom.xml` to generate Spring interfaces for the affected Auth operations (existing Auth backend is not generated like RBAC) and include them in drift verification. Land generated contract and compatible consumers together before enabling saves or new sign-in behavior.
- [ ] T035 [P] [US5] Write tests for `getAuthenticationPolicy`, `saveAuthenticationPolicy`, `beginRequiredMfaEnrollment`, `completeRequiredMfaEnrollment`, and changed login/Google/refresh behavior in `backend/src/test/java/com/finflow/modules/admin/AuthenticationPolicyContractTest.java`. Cover reader/editor split, both prerequisites, validation, cooldown, no-store and proof-only authorization.
- [ ] T036 [P] [US5] Write policy lifecycle and issuance/refresh race tests in `backend/src/test/java/com/finflow/modules/admin/AuthenticationPolicyIntegrationTest.java` with existing/new/legacy sessions and password and Google primary proof. Cover no full session before enrollment, MFA disable denial, policy rollback and no revival on Optional; add configuration and required-enrollment UI tests in `frontend/src/pages/admin/ConfigurationPage.test.tsx` and `frontend/src/pages/auth/RequiredEnrollmentPage.test.tsx`.
- [ ] T037 [US5] Add singleton policy and immutable shadow in `backend/src/main/resources/db/changelog/v1.2.0/v1.2.0-007-authentication-policy.xml` and register the source in `backend/src/main/java/com/finflow/modules/admin/audit/AdminAuditCoverage.java`. Implement `backend/src/main/java/com/finflow/modules/admin/config/AuthenticationPolicyService.java` and the read port `backend/src/main/java/com/finflow/modules/auth/service/AuthenticationPolicyReader.java`, preserving inherited settings until the first save. Apply “Whole minutes 1–1,440; `REQUIRED` or `OPTIONAL`; compare version before saving, no audit for no-op. Only transition to Required advances enforcement generation.” Store policy and revision atomically; Auth does not import Admin persistence.
- [ ] T038 [US5] Implement fixed deadlines for new configured sessions and current-policy admission in `backend/src/main/java/com/finflow/modules/auth/service/SessionData.java`, `backend/src/main/java/com/finflow/modules/auth/service/SessionService.java`, `backend/src/main/java/com/finflow/modules/auth/service/SignInSessionService.java`, and `backend/src/main/java/com/finflow/core/security/JwtAuthenticationFilter.java`; cap access, refresh, and grace to remaining lifetime without shortening other sessions’ index retention. Apply “When policy advances, unverified sessions from earlier generations remain ineligible even on Optional. Verified sessions retain their original lifetime. Legacy sessions without proof are treated as unverified by design.” Order issuance/refresh against policy updates or stamp and deny obsolete credentials immediately.
- [ ] T039 [US5] Add restricted enrollment state in `backend/src/main/java/com/finflow/modules/auth/service/RequiredEnrollmentService.java` and integrate the shared password/Google path in `backend/src/main/java/com/finflow/modules/auth/service/AuthService.java` and `backend/src/main/java/com/finflow/modules/auth/service/TotpService.java`. Apply “Pre-session continuation: purpose, account, auth generation, bounded expiry, attempt state and provisional enrollment where applicable.” Rate-limit proof, recheck current state under contention, and only mint a full session after verified enrollment commits. Existing enrolled accounts still verify in Optional mode.
- [ ] T040 [US5] Implement generated policy and affected Auth operations in `backend/src/main/java/com/finflow/modules/admin/web/ConfigurationController.java`, `backend/src/main/java/com/finflow/modules/auth/controller/AuthController.java`, `backend/src/main/java/com/finflow/modules/auth/controller/OAuth2Controller.java` and `backend/src/main/java/com/finflow/modules/auth/controller/MfaController.java`. Require continuation privileges at the method boundary, deny MFA disable under Required, and do not expose policy writes until both sign-in paths, bearer and replay consume the policy.
- [ ] T041 [US5] Build the Admin 47 form and Sign-in 53 continuation in `frontend/src/pages/admin/ConfigurationPage.tsx` and `frontend/src/pages/auth/RequiredEnrollmentPage.tsx`. Handle the continuation from `frontend/src/pages/auth/LoginPage.tsx` and `frontend/src/pages/auth/GoogleCallbackPage.tsx`, keep it in `frontend/src/context/AuthContext.tsx` memory only, wire guarded admin and restricted enrollment routes in `frontend/src/App.tsx` and `frontend/src/WorkspaceLayout.tsx`, and render actual policy effects, validation and stale-save feedback.

**Checkpoint**: Policy is ready only when both Auth paths, bearer admission, refresh/replay, and audit source registration pass together.

## Phase 8: Polish & Cross-Cutting Concerns

- [ ] T042 [P] Add release coverage in `backend/src/test/java/com/finflow/modules/admin/AdminAcceptanceTest.java` and `backend/src/test/java/com/finflow/modules/admin/AdminAccessMatrixTest.java` for every generated endpoint and registered source, inactive/unavailable/missing privilege cases, no disclosure or unauthorized mutation, three consecutive reference decode failures, and same-transaction coverage for all committed writes.
- [ ] T043 [P] Validate browser flows against both pairs of design exports and shared tokens, recording keyboard/focus, labels, empty/error states and representative timing results in `specs/004-admin-operations/checklists/validation.md`. Record any unmet design or accessibility criteria.
- [ ] T044 Execute performance checks from `specs/004-admin-operations/quickstart.md`; record per-endpoint staging p95 ≤200 ms and 95% browser first-page time ≤2 seconds on 10,000 accounts and 100,000 revisions in `specs/004-admin-operations/checklists/validation.md`. Tune measured query plans before adding indexes or a more revealing name search structure.
- [ ] T045 Exercise fresh and Module 3 upgrade migrate/rollback/reapply in `.github/workflows/admin-validation.yml` and review protected legacy evidence, role/default seeds, collision preflight and append-only behavior. Document rollback isolation/session invalidation and forward-fix/restore requirements in `deploy/README.md`; block live rollout if legacy privacy or safe downgrade is unresolved. Record the findings in `specs/004-admin-operations/checklists/validation.md` after T043–T044.
- [ ] T046 Run full backend, frontend, API generation/drift, SpotBugs, dependency checks and the quickstart acceptance matrix; document actual pass/fail and unverified gates in `specs/004-admin-operations/checklists/validation.md`. Verify the menu exposes no mock data or later-module operations.

## Dependencies & Execution Order

### Phase and story dependencies

```mermaid
flowchart TD
    Setup[Setup] --> Foundation[Foundational]
    Foundation --> US1[US1 Registration MVP]
    Foundation --> US2[US2 Account lifecycle]
    Foundation --> US4[US4 Audit reader]
    Foundation --> US5[US5 Policy and MFA]
    US1 -->|People queue merge| US2
    US2 --> US3[US3 RBAC handoff]
    US2 -->|Shared session eligibility| US5
    US1 -->|Decision coverage at release| US4
    US2 -->|Lifecycle coverage at release| US4
    US3 --> Final[Full release validation]
    US4 --> Final
    US5 --> Final
```

The audit read model can begin after Foundation using registered source fixtures; final coverage includes registration/lifecycle and the policy source from US5. US2 service work can start before US1 UI completes; T025 integrates into T017. US3 reuses US2 account details and existing Module 3 policy, not US4 or US5. Land US2 session eligibility before US5 edits the same Auth services (T023 → T038). Never concurrently edit the changelog manifest, Admin coverage registration, `App.tsx`, `WorkspaceLayout.tsx`, or the same Auth service. Run phases sequentially when staffing is limited.

### Parallel execution examples

| Slice | Independent work after prerequisites |
| --- | --- |
| Setup | T002 backend generation and T003 frontend generation after T001. |
| US1 | T012 contract tests alongside T013 integration and UI tests. |
| US2 | T018 contract tests alongside T019 lifecycle and UI tests; start schema only after test expectations are recorded. |
| US3 | Within T026, the backend role-handoff contract test and frontend route/guard test have separate paths and can be written together. |
| US4 | T029 contract tests alongside T030 integration and UI tests while US2 finishes account/session code; serialize manifest integration. |
| US5 | T035 contract tests alongside T036 integration and UI tests after promotion; T038 starts after shared eligibility and policy schema. |
| Release | T042 access/coverage tests alongside T043 browser validation. Serialize writes to the shared validation report after T043. |

## Implementation Strategy

1. **MVP**: Finish Setup, Foundation, and US1 only. Demonstrate approved baseline grants, rejection and blocked sign-in, safe replay, and audit rollback.
2. **Operational access**: Add US2, then connect US3 to the authoritative RBAC workflows. Do not expose lifecycle operations without verified credential invalidation.
3. **Oversight and policy**: Deliver US4 independently with registered-source tests, then complete US5 and validate policy revisions in the Audit Trail. Keep later-module surfaces out of the workspace.
4. **Release**: Pass the compatibility, privacy, migration, access, responsive and performance gates before calling Module 4 complete.
