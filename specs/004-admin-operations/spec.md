# Feature Specification: Module 4 — Administration

**Feature Branch**: Not created; the feature directory identifies this specification.

**Created**: 2026-12-18

**Status**: Draft

**Input**: Specify Module 4 — Administration from the application module reference and the corresponding FinFlow design kit screens.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Decide pending registrations (Priority: P1)

An authorized reviewer uses Operations Overview or People to find pending registrations, opens a registration, and approves or rejects it. Approval lets the applicant sign in as an end user with the current default privileges.

**Why this priority**: It completes the registration flow and prevents unreviewed access.

**Independent Test**: Seed two pending registrations and a default privilege set. Approve one, reject the other, and verify the queue, sign-in eligibility, grants, and recorded decisions.

**Acceptance Scenarios**:

1. **Given** a reviewer with registration read access, **when** they open Overview or People, **then** they see the live pending registration count on Overview and can open a pending registration for review from either screen.
2. **Given** a pending registration, **when** an authorized reviewer approves it, **then** it leaves the queue, the account becomes `ACTIVE`, and it receives exactly the default end-user privileges in effect at approval. If granting or auditing fails, the account stays pending and no partial grant survives.
3. **Given** a pending registration, **when** an authorized reviewer rejects it, **then** it leaves the queue as `REJECTED`, receives no approval grants, and cannot start a session. A stale or duplicate decision shows the recorded outcome without changing it.

---

### User Story 2 - Find and manage existing accounts (Priority: P1)

An authorized operator searches the People directory, inspects an account, and suspends, reinstates, or deletes it as appropriate.

**Why this priority**: Operators need to stop access promptly and distinguish temporary suspension from removal.

**Independent Test**: Find an active account with two sessions, suspend it, reinstate it, and delete it after confirming the target. Verify directory visibility, sign-in and session behavior, and audit history at each step.

**Acceptance Scenarios**:

1. **Given** authorized directory access, **when** an operator searches by a displayed name or exact registered email, **then** they see matching accounts and their statuses and can open an account to see its assigned role. An unmatched search shows a clear empty state and can be cleared to restore the list.
2. **Given** an active account with open sessions, **when** an authorized operator suspends it, **then** no existing session can authorize another action or refresh and new sign-ins are denied. Reinstatement returns the account to active with its existing role and grants, requires a fresh sign-in, and does not revive old sessions.
3. **Given** an eligible account and an authorized operator, **when** they open Delete Account, **then** the screen identifies the target and explains the effects. Canceling leaves it unchanged; confirming removes it from ordinary directory results and blocks sign-in, recovery, and existing sessions without erasing retained history.
4. **Given** an operator targeting themself, an ordinary admin targeting another administrator, or a change that would remove the last active Super Admin, **when** the operator attempts an account lifecycle action, **then** it is denied with no state change.

---

### User Story 3 - Administer access from the Admin workspace (Priority: P2)

An authorized access administrator moves between People, Account Details, and Access Control to review privilege requests, inspect role policy, change future defaults, or assign a built-in role.

**Why this priority**: It connects account operations to the existing privilege workflows without creating a second source of access decisions.

**Independent Test**: Seed a pending privilege request and two administrators with different access management privileges. Verify each sees and can use only the workflows their privileges allow.

**Acceptance Scenarios**:

1. **Given** an operator with privilege-review access but no policy-management access, **when** they enter Access Control, **then** they can open and decide an eligible request but cannot change defaults or roles. A privilege request is never processed as a registration.
2. **Given** an operator with the corresponding policy privilege, **when** they change future defaults or use Edit Role from Account Details for an eligible account, **then** the existing RBAC workflow applies the change and its safeguards; an update to defaults does not retroactively change existing grants.

---

### User Story 4 - Investigate changes across modules (Priority: P2)

An authorized audit reader filters the Audit Trail and opens a matching revision to understand what changed, when, and by whom without exposing protected data.

**Why this priority**: A single read-only view lets operators investigate activity without losing module context or the chain of custody.

**Independent Test**: Seed audit revisions from several registered modules with different actors, operations, timestamps, and masked addresses. Combine filters and inspect a resulting revision.

**Acceptance Scenarios**:

1. **Given** audit revisions across multiple modules, **when** a reader combines module, entity, actor, operation, UTC date range, and masked IP filters, **then** only matching revisions are shown, newest first. Clearing filters restores the unfiltered view, and an invalid date range is reported instead of appearing as an empty result.
2. **Given** an authorized reader opening a revision, **when** they inspect the record, **then** they see its event metadata and privacy-safe before and after values for changed fields, with missing values distinguished from values that are masked. There are no edit or delete controls.
3. **Given** an account without audit-read access, **when** it attempts to open either the list or a revision directly, **then** no audit data is disclosed. Revisions for a deleted account remain inspectable by authorized readers.

---

### User Story 5 - Manage authentication policy (Priority: P2)

An authorized policy operator views and saves the global session lifetime and two-factor authentication policy and can tell when the settings take effect.

**Why this priority**: Operators need a controlled way to change security policy without an application release.

**Independent Test**: Save a new lifetime and set two-factor authentication to Required. Check a new session, an existing session without second-factor verification, and sign-in for both enrolled and unenrolled users. Check that an invalid save leaves both settings unchanged.

**Acceptance Scenarios**:

1. **Given** a valid lifetime change, **when** it is saved, **then** newly issued sessions follow it and existing sessions keep their previous lifetime policy. Reopening Configuration shows the saved values, and the change has a matching audit revision.
2. **Given** Optional changes to Required, **when** an active user signs in by any supported method, **then** enrolled users must verify their second factor and unenrolled users must complete enrollment and verification before receiving a full session. Existing sessions without verified two-factor authentication are denied on their next protected action or refresh and must sign in again.
3. **Given** Required changes to Optional, **when** an already enrolled user signs in again, **then** their configured second factor is still required. Invalid, stale, or unauthorized saves cannot change either setting.

### Edge Cases

- Concurrent decisions or lifecycle actions on the same account must not overwrite a committed decision or silently apply to a changed account. Show the current state and require the operator to review it before retrying.
- A no-op save or unchanged status must not create a duplicate grant or audit change. A failed change or failed audit must not be reported as successful.
- Missing actor or IP attribution is shown as unavailable, not guessed. Historical events remain intelligible if an actor or target no longer exists in the directory.
- Queues, directory search, and audit results distinguish loading, no results, and load failure; a row disappearing because another operator acted is not treated as a successful change by the current operator.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: FinFlow MUST enforce explicit action privileges for the Overview, directory, registration review, account lifecycle, access-control, audit, and configuration capabilities. Privilege checks apply to lists, details, and changes regardless of entry point; hidden navigation is not an authorization control. Only authenticated, active accounts may perform protected operations, and inability to verify authorization MUST result in denial.
- **FR-002**: Operations Overview MUST show the current pending registration count and a path to review pending registrations for users with registration read access. People MUST provide a pending registration queue and a user directory, subject to their respective privileges. Registration review MUST identify the applicant and pending status and explain the default access granted on approval.
- **FR-003**: Authorized reviewers MUST be able to decide only pending registrations. Approval MUST record the decision, activate the account as an end user, and assign the then-current Module 3 default grants as one successful outcome. Rejection MUST record the decision and leave the applicant ineligible for sessions and approval grants. Each registration has one final decision; record the reviewer and decision time.
- **FR-004**: People MUST provide a pageable directory search by case-insensitive partial display name or exact registered email and show account status with a path to details and assigned role. Results MUST exclude deleted accounts and MUST be clearable. Show only the identity information needed for the authorized operation.
- **FR-005**: Authorized operators MUST be able to suspend `ACTIVE` accounts and reinstate `SUSPENDED` accounts; reinstatement MUST NOT alter grants. Deletion MUST require a separate target-specific confirmation and be irreversible from the Admin workspace. It MUST remove the account from normal use without purging audit records or dependent business history. Deleted accounts cannot authenticate or use self-service recovery.
- **FR-006**: Suspension and deletion MUST block all existing sessions on their next protected operation or refresh and MUST block new sign-ins. Reinstatement MUST NOT restore old sessions. FinFlow MUST deny self-suspension, self-deletion, and any lifecycle change targeting another administrative account unless the operator is a Super Admin with the appropriate action privilege. Concurrent changes MUST NOT leave the platform without an active Super Admin.
- **FR-007**: The Admin workspace MUST link authorized operators to the Module 3 role catalog, default grant editor, role assignment from Account Details, and privilege request queue and review. Module 3 remains authoritative for review, eligibility, grants, and policy changes; only applicable actions appear, and no separate direct grant or custom role editor is introduced.
- **FR-008**: The read-only Audit Trail MUST cover registered audit records across shipped modules, including Foundation, Authentication, RBAC, and Administration at this release. Users MUST be able to combine filters for module, entity type scoped to the selected module, protected actor reference, operation type, inclusive UTC calendar date range, and the displayed masked IP value. Results MUST be pageable, newest first with consistent ordering for ties. Future modules MUST register their auditable records before release.
- **FR-009**: Each revision MUST show the module and affected entity, protected actor reference, operation, UTC timestamp, protected client IP when available, and privacy-safe before and after values for changed fields. Raw personal data, internal identifiers, credentials, authentication secrets, and unmasked IP addresses MUST NOT appear in audit results or revisions. Missing values and masked values MUST be distinguishable.
- **FR-010**: Authorized configuration readers MUST see the current global session lifetime in minutes and two-factor policy. A separate edit privilege MUST govern saves. FinFlow MUST accept only a whole-number lifetime of 1–1,440 minutes and a two-factor policy of Required or Optional, save both together, and preserve the last committed values on invalid, stale, or failed saves.
- **FR-011**: The saved lifetime MUST govern new sessions without changing the lifetime applied to existing sessions. Required MUST enforce second-factor verification, including enrollment for unenrolled active accounts, across all supported sign-in methods; sessions without verified two-factor authentication MUST cease to authorize or refresh when Required takes effect. Optional MUST NOT disable verification for already enrolled accounts.
- **FR-012**: Each committed administrative mutation MUST have a matching immutable audit revision recorded as part of the same change. If its audit revision cannot be recorded, the mutation MUST NOT commit. Personal data MUST remain protected at rest and out of operational logs; account and record references exposed to the client MUST NOT reveal internal identifiers.
- **FR-013**: Module 4 workflows MUST be usable by keyboard and fit the matched desktop and mobile layouts. Present statuses and outcomes as text, provide accessible labels and error feedback, and distinguish empty results, authorization denial, conflicts, and service failures. No demo records, preview routing, or inactive future-module controls appear as live data or actions.

### Key Entities *(include if feature involves data)*

- **Registration decision**: Applicant reference, pending or final status, reviewer, and decision time; approval determines the account's initial grants.
- **Managed account**: Protected identity reference, status, assigned role, effective account access, and deletion state where applicable.
- **Audit revision**: Immutable record linking a module, affected entity, actor, operation, time, protected address, and privacy-safe field changes.
- **System authentication policy**: Current session lifetime and two-factor enforcement mode, with a record of changes.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In acceptance testing, 100% of approved accounts receive exactly the configured baseline once; no pending, rejected, suspended, or deleted account can start a session, and no pre-suspension or pre-deletion session can authorize or refresh after the action commits.
- **SC-002**: At least 90% of representative operators, including desktop and mobile users, can independently find and decide a pending registration within one minute and find and suspend a named user within two minutes.
- **SC-003**: At least 95% of directory searches and combined audit-filter requests display their first page within two seconds in release checks with 10,000 accounts and 100,000 revisions.
- **SC-004**: In the release access matrix, 100% of unauthorized actions are denied without disclosure or mutation. Every committed administrative change in the acceptance suite has a matching audit revision, and no revision displays protected raw data.
- **SC-005**: In 100% of policy acceptance cases, new sessions use the saved lifetime, existing sessions retain their lifetime policy, and both supported sign-in methods enforce the selected two-factor policy without bypassing an enrolled second factor.

## Assumptions

- **Authority and dependencies**: The [module reference](../../sources/application-modules.md) defines scope; the [SRS](../../sources/finflow-srs.md) provides `FR-AUTH-01` and `FR-AUD-01`–`03`, interpreted subject to the [constitution](../../.specify/memory/constitution.md). Foundation supplies audit capture and the seeded administrator; [Authentication](../002-authentication/spec.md) owns account identity, session enforcement, and authenticator flows; [RBAC](../003-rbac-access-control/spec.md) owns access rules and administration of grants and roles. Module 4 orchestrates those capabilities rather than duplicating them.
- **Account deletion**: Treat Delete as permanent administrative removal of access, not a hard purge or a data-erasure workflow. Offer it for active or suspended accounts; rejection is the action for pending applicants. A deleted identity is retained for history and cannot be automatically re-provisioned by signing in or re-registering with the same identity.
- **Initial policy**: Keep the deployed Authentication lifetime and enrollment behavior until a policy is saved; the design's displayed values are examples. The lifetime range is a release assumption. Configuration covers only the two visible authentication settings, not secrets or arbitrary application settings.
- **Design references**: Use the matched 1440 px and 390 px exports in the [screen map](../../sources/FinFlow-design-kit/Screen-map.csv): Admin 22–26 (Operations Overview through Delete Account), 45–47 (Audit Trail, Revision History, System Configuration), and User Search Empty; use Admin 27–30 and Review Queue for the existing RBAC handoff and Sign-in Awaiting Approval, Registration Rejected, and Account Suspended for the corresponding status feedback. The [design handoff](../../sources/FinFlow-design-kit/Readme.md) and prototype are interaction references, not product data or production routes.
- **Out of scope**: Building Services, Workflows, Payments, or Notifications from the Admin mockups; outbound decision notifications; bulk account actions; audit export or edit; custom roles or direct grant/revocation; and account erasure. The Overview omits later-module metrics and actions until their modules supply them.
