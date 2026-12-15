# Feature Specification: Module 3 — Role-Based Access Control (RBAC)

**Feature Branch**: `feat/spec-003`

**Created**: 2026-12-15

**Status**: Draft

**Input**: Specify Module 3 from the application module reference, supporting requirements, and FinFlow design screens.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Receive baseline access on account approval (Priority: P1)

As a newly approved member, I want to use the core features of my account without filing separate access requests, while keeping my financial data protected from other members.

**Why this priority**: Baseline access and reliable enforcement are prerequisites for every protected feature.

**Independent Test**: Approve a pending end-user account through the account-approval boundary and exercise one default and one non-default protected operation. No request or settings screens are needed.

**Acceptance Scenarios**:

1. **Given** a pending end-user account and a configured default set, **when** account approval succeeds, **then** the account becomes active with exactly that baseline, and it can use baseline operations from its first valid session.
2. **Given** an active member who lacks the privilege for an operation, **when** they attempt it directly, **then** access is denied without disclosing protected data or changing protected state, regardless of what the screen displays.
3. **Given** a user who has a privilege for their own records, **when** they try to use it on a record outside their permitted scope, **then** they cannot see or change that record.
4. **Given** a role label but no effective grant for a protected operation, or a grant but no valid session for an active account, **when** the operation is attempted, **then** it is denied, including for administrative accounts.

### User Story 2 - Request and track additional access (Priority: P1)

As an active member, I want to see my current access and explain why I need an additional feature so I can request it and track the result.

**Why this priority**: Members need a self-service path to features beyond the baseline without receiving broader access by default.

**Independent Test**: Sign in as an active member with one granted and one requestable privilege. Request the second privilege and confirm that its pending state is visible but that the operation remains denied.

**Acceptance Scenarios**:

1. **Given** the member's Feature access screen, **when** they view it, **then** they can distinguish granted features from features available to request and see the status of their own requests. Internal and administrative privileges are not offered.
2. **Given** an available feature, **when** the member opens Request a privilege and submits a non-blank business reason, **then** FinFlow acknowledges the request and shows `Requested` without granting access. A blank reason does not create a request.
3. **Given** an existing pending request or effective grant for that privilege, **when** the member attempts to request it again, **then** FinFlow creates no additional request and shows the current state.
4. **Given** a rejected request whose privilege is still available, **when** the member views Feature access, **then** they can see the rejection and submit a fresh request without changing the earlier decision.

### User Story 3 - Review and decide privilege requests (Priority: P1)

As an authorized reviewer, I want to see pending requests and the members' reasons so I can grant only justified access and leave an auditable decision.

**Why this priority**: Requests provide no value without a trusted review process, and approval must not grant more access than intended.

**Independent Test**: Seed two pending requests, approve one and reject the other, and verify the resulting request status, effective access, and audit history.

**Acceptance Scenarios**:

1. **Given** an administrator with review access, **when** they open the Access control queue and select a request, **then** they see the requester, requested feature and privilege, and submitted reason before choosing Approve and grant or Reject request.
2. **Given** a pending request for an active, eligible member and an authorized reviewer, **when** the reviewer approves, **then** the request is marked approved and only the requested privilege is granted. The member sees `Granted` on their next visit or refresh and can use it on their next eligible action without signing in again.
3. **Given** another pending request, **when** an authorized reviewer rejects it, **then** it leaves the pending queue, the member sees the rejection, and no grant is added.
4. **Given** two reviewers attempting conflicting decisions, **when** a decision has already been recorded, **then** the second reviewer sees that outcome instead of overwriting it or duplicating a grant.
5. **Given** a completed review, **when** its audit history is examined, **then** it identifies the reviewer, affected request and privilege, outcome, time, and required origin metadata without revealing a raw personal identifier or reason text.

### User Story 4 - Manage future defaults and role assignments (Priority: P2)

As an administrator explicitly authorized to manage access policy, I want to set the baseline for new members and assign approved roles so each account receives only its intended access.

**Why this priority**: Ongoing access administration matters, but seeded roles and a safe baseline support onboarding and request review without settings screens.

**Independent Test**: With accounts representing a policy manager, a reviewer, and a member, save a revised baseline, approve a new member, and change a separate account's role. Verify the new baseline, the role change, and denial of the same actions to the reviewer.

**Acceptance Scenarios**:

1. **Given** a policy manager on Access control, **when** they view the role catalog and edit Default privileges, **then** they can save only eligible member privileges. The saved set is used on subsequent approvals and does not rewrite grants for previously approved members.
2. **Given** a permitted role change for another active account, **when** a policy manager saves it through Assign role, **then** access from the old role is removed and access attributable to the new role applies on the next protected action, including in existing sessions.
3. **Given** a reviewer without policy-management privileges, **when** they open or directly attempt to save settings or change roles, **then** no change is applied. A policy manager cannot change their own role or remove the last active `SUPER_ADMIN` through role assignment.
4. **Given** a successful baseline or role change, **when** its audit history is examined, **then** the before-and-after access state and responsible actor can be identified without exposing raw personal data.

### Edge Cases

- Repeated account-approval attempts do not duplicate grants or apply a newer baseline to an already approved account. Saving an account's unchanged role likewise does not reassign its baseline. If baseline assignment or its audit fails, the account does not become active.
- Simultaneous submissions for the same account and privilege produce at most one pending request. Repeated decisions cannot replace a recorded decision.
- A pending request does not authorize anything if the requester becomes inactive, loses member eligibility, or the privilege stops being requestable. On attempted approval in any of those cases, no grant is made; a reviewer can still reject the request. If the privilege is already effective for an otherwise eligible requester, approval records the decision without duplicating the grant.
- A saved change to request status, grants, or policy cannot succeed without its audit history. When a save fails, the last committed state remains authoritative and the screen must not report success.
- An unavailable permission decision is not treated as permission. A stale screen or an already-open session cannot preserve access removed by a committed change.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: FinFlow MUST provide the built-in roles `SUPER_ADMIN`, `ADMIN`, and `END_USER`, and maintain a catalog of unique atomic privileges named `{MODULE}:{OPERATION}`. Each new protected operation MUST have a registered privilege before it is made available. The catalog MUST distinguish privileges eligible for end-user defaults, member requests, or neither.
- **FR-002**: Every protected operation MUST enforce its required privilege at the operation itself for an authenticated, active account. The check MUST apply regardless of role or entry point, deny access if entitlement cannot be verified, and preserve record ownership and other resource-level restrictions. Workspace navigation and controls MUST reflect effective privileges; hiding a control MUST NOT substitute for enforcement.
- **FR-003**: FinFlow MUST grant newly approved end-user accounts the configured least-privilege baseline as part of making them active. Approval and baseline assignment MUST succeed or fail together, and reprocessing the same approval MUST NOT change or duplicate that baseline.
- **FR-004**: An active end user MUST be able to view granted member features, eligible features that can be requested, and their own request status. FinFlow MUST NOT show another member's requests or offer administrative or non-requestable privileges as request targets.
- **FR-005**: An active end user MUST be able to submit a request for one eligible privilege with a non-blank business reason. FinFlow MUST reject requests for unknown, ineligible, or already-held privileges and MUST permit at most one pending request per account and privilege. A previously rejected request MUST remain on record if a new request is submitted.
- **FR-006**: An administrator with the explicit review privilege MUST be able to list pending requests, inspect the requester, feature, privilege, and reason, and approve or reject a request. FinFlow MUST prevent self-review, reject an approval when eligibility no longer holds, and report the recorded outcome if a request has already been decided.
- **FR-007**: Approving a pending request MUST grant only the named privilege to the requester, without changing their role or creating a duplicate effective grant. The recorded approval and effective grant MUST succeed or fail together. Rejection MUST record the decision without changing grants. A committed approval MUST apply to the member's next eligible operation in an existing session.
- **FR-008**: FinFlow MUST show the built-in role catalog to authorized administrators and MUST require explicit policy-management privileges for changes to the end-user baseline or account roles; review privileges alone MUST NOT allow either change. FinFlow MUST reject ineligible baseline entries and apply a newly saved baseline only to future account approvals or future assignments of `END_USER`.
- **FR-009**: FinFlow MUST permit only authorized role changes for another active account using built-in roles, MUST reserve assignment or removal of `SUPER_ADMIN` for explicitly authorized Super Admins, and MUST preserve at least one active `SUPER_ADMIN` when processing role changes. A committed change MUST replace the former role's access on the next protected operation. On leaving `END_USER`, member-specific grants cease to apply and MUST NOT be restored automatically if the account later returns to `END_USER`; that assignment uses the then-current baseline.
- **FR-010**: Every committed RBAC mutation MUST have a corresponding immutable audit revision recorded as part of the same change. Revisions MUST identify the affected entity, operation, protected actor reference, protected client IP when attributable, UTC time, and changed values with sensitive contents masked or omitted. Reviewer identity, decision, and grant changes MUST remain traceable without copying business reasons into audit or operational logs. Personal data MUST remain protected at rest, and user-facing account and request references MUST NOT expose internal identifiers.
- **FR-011**: The member and administrator flows MUST be usable on desktop and mobile, present text labels for access and request states, distinguish an empty queue from inability to load it, and show clear validation, denial, and save outcomes without suggesting that a failed action succeeded.

### Key Entities *(include if feature involves data)*

- **Role and role assignment**: Built-in access category, the account assigned to it, and the role's applicable privilege policy.
- **Privilege catalog entry**: Unique operation code, user-facing label where applicable, and eligibility for default grant or member request.
- **Default grant set**: Current collection of baseline privileges assigned to newly approved or newly assigned end users.
- **Privilege grant**: An account's permission to perform an operation, with its origin (role policy, approval baseline, or approved privilege request).
- **Privilege request**: One member's request for one privilege; includes reason, submission time, pending/approved/rejected status, and reviewer and decision time when decided.
- **RBAC audit revision**: Immutable account of a change to access policy, assignment, request, or grant, with protected actor details and a privacy-safe change record.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In the release access matrix, 100% of authorized cases succeed and 100% of unauthorized cases are denied without protected data exposure or mutation. The matrix covers each Module 3 operation, all three roles, and negative cases for inactive accounts, missing grants, and out-of-scope records.
- **SC-002**: In all account-approval acceptance cases, the member receives exactly the baseline in effect on approval; retries produce zero extra grants and failed assignments leave zero newly active accounts.
- **SC-003**: In all simultaneous-submission and decision test cases, each member–privilege pair has at most one pending request and each decided request has one final outcome and no duplicate grant. A grant or role change is reflected on the next protected action without a new sign-in.
- **SC-004**: At least 90% of representative members in a usability check can submit a valid access request without assistance within two minutes on their first attempt. At least 90% of representative reviewers can open a pending request and record a decision without assistance within one minute. Include both desktop and mobile participants for each workflow.
- **SC-005**: 100% of committed RBAC changes in the acceptance suite have complete matching audit revisions; zero revisions or operational logs contain raw personal data or submitted business-reason text.

## Assumptions

- **Authority**: The [module reference](../../sources/application-modules.md) defines the numbered scope. The [BRD](../../sources/finflow-brd.md) supplies the business goals; [SRS](../../sources/finflow-srs.md) `FR-AUTH-01`–`04` describe broad admin capability, member requests, review, and grants; the [technical overview](../../sources/finflow-technical-overview.md) and [constitution](../../.specify/memory/constitution.md) govern privacy, audit, and enforcement. Broad administrative capability means explicit administrative grants, never exemption from the same privilege check. Ordinary admins can review requests when granted that access; governance of defaults and role assignments is reserved for designated policy managers, initially the seeded Super Admin.
- **Dependencies and ownership**: Module 1 provides the seeded Super Admin and shared operational safeguards. [Module 2](../002-authentication/spec.md) owns identity, account status, and valid sessions. Module 3 owns privilege decisions, baseline assignment, the request queue, and the narrow access-policy screens. Module 4 owns registration review and initiates account approval, provides the broader People and administration workflows, and displays the audit history. Module 3 can be validated through its account-approval boundary before the Module 4 screens exist.
- **Baseline and catalog rollout**: Include the member's own Feature access and request actions in the initial baseline. Later modules register their own privileges and may propose additions needed for core use. The design's `SERVICE:READ`, `PAYMENT:READ`, and `PAYMENT:EXPORT` examples illustrate baseline versus optional access; they do not require shipping Services, Payments, or statement export with Module 3. Only available member-facing capabilities should be offered for request. There is no runtime creation of custom roles or privilege codes in this module.
- **Design references**: The matched 1440 px and 390 px pairs in the [screen map](../../sources/FinFlow-design-kit/Screen-map.csv) are Member: Feature access, Request a privilege, Access Requested, Access Granted, Access Rejected; Admin: Access control, Review Queue, Privilege request review, Default privileges, Assign role. The [handoff](../../sources/FinFlow-design-kit/Readme.md) demonstrates the end-to-end request flow and notes that fixtures and preview controls are illustrative. The rejected export restores Request access; this spec additionally makes the previous rejection visible so members can track the outcome. No prototype demo identity, data, or preview switch is part of this feature.
- **Out of scope**: Sign-in changes, user suspension/reinstatement/deletion, general-purpose direct grant/revocation tools, request escalation or expiry policies, outbound decision notifications, the cross-module audit viewer, and implementation of the business features whose privileges appear in the design.
