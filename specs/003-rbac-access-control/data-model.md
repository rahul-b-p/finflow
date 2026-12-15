# Data Model: Module 3 RBAC

This is a logical schema and transaction design, not a migration. The existing identity schema remains authoritative. All timestamps are UTC; database keys never form the client contract.

## Entities

| Entity / proposed table | Key fields and relationships | Rules |
| --- | --- | --- |
| Account and role assignment (`users`, `roles`, `user_roles`, existing) | Account UUID, account status; role name; one assignment with assigned time | Built-in roles only. Enforce at most one assignment in storage and one for an eligible account in domain logic. Validate existing role cardinality before adding the uniqueness constraint. A pending role assignment is not permission to act. |
| Privilege (`rbac_privileges`) | Code `{MODULE}:{OPERATION}`, display label, default-eligible and requestable flags | Code is immutable and unique. Register only supported operations by migration; no runtime privilege creation. Admin and auth session controls cannot be member-requestable. |
| Role policy (`rbac_role_privileges`) | Role name + privilege code | Unique pair; explicit membership for all roles, no wildcard. `END_USER` role-bound privileges are separate from the per-account baseline. |
| Baseline (`rbac_default_policy`, `rbac_default_privileges`) | Singleton header, monotonic revision; membership rows referencing privilege codes | Read and replace one committed version. Retain required member access/request codes; accept only eligible codes. No duplicate entries; identical replacement is a no-op. The revision is returned to prevent lost updates. |
| Member privilege grant (`rbac_member_grants`) | Account UUID + privilege code; origin `BASELINE` or `REQUEST`; source baseline revision or approved request ID, timestamp | One active row per pair. A baseline/request overlap never creates a duplicate. Grant rows are removed in the same role-change transaction when the account leaves `END_USER`; immutable revisions preserve history. |
| Privilege request (`rbac_requests`) | Request UUID; requester UUID and privilege code; encrypted reason (trimmed, 1–1000 characters before encryption); status and submission time; reviewer UUID and decision time if decided | PostgreSQL partial unique index on requester + privilege where `REQUESTED`. Queue index on status, submitted time and ID; member history index on requester, submitted time and ID. Decision metadata is absent until terminal state and mandatory thereafter. No business-reason text outside the encrypted domain field and authorized review response. |
| Audit revisions (`*_aud`) | Affected entity key, insert/update/delete, protected actor reference, protected origin IP if attributable, UTC revision time, allowlisted JSONB diff | Cover all new domain tables plus `user_roles` and approval's `users` mutation. An append-only writer shares the business transaction. Failed audit writes abort that transaction. Avoid generic entity dumps, raw reason text, and session tokens. Use durable actor tokens rather than user-facing session references. |

## Effective access

A valid session for an `ACTIVE` account permits an operation only when the current role policy or an active member grant confers the operation's code and resource scope permits the target. Only `END_USER` member grants contribute to effective access. The client receives effective access codes and never asserts them. Missing access data denies execution; an unavailable dependency is not reported as an empty result.

## Lifecycle and write boundaries

| Command | Preconditions | Committed outcome |
| --- | --- | --- |
| Approve account (internal) | Authorized approver; target is pending `END_USER` | Grant exactly the locked baseline snapshot and activate in one transaction. An already-active end-user retry does not apply a new baseline. Audit includes grant creation and the account transition. |
| Submit request | Active `END_USER`; own account; available requestable code not held; valid reason | Insert `REQUESTED`. Multiple simultaneous submissions yield one pending row; losers receive the existing state or a conflict, not an extra request. A new submission after rejection does not alter earlier history. |
| Approve request | Explicit review privilege; another account; requested state; requester is still active `END_USER`; code remains requestable | `REQUESTED` → `APPROVED`; grant named privilege if not already effective. Record decision and any grant together. An ineligible request can still be rejected. |
| Reject request | Explicit review privilege; another account; requested state | `REQUESTED` → `REJECTED`; no grant. If already terminal, return the persisted decision as the authoritative result; do not write another revision. |
| Replace baseline | Explicit policy privilege; current revision supplied; valid eligible set including minimum codes | Replace membership and increment revision atomically. No updates to existing per-account grants. |
| Assign role | Explicit role-write privilege; another active account; expected role matches; legitimate destination; elevated privilege and Super Admin actor for a transition to/from `SUPER_ADMIN`; last active Super Admin preserved | Replace role assignment. Remove old member grants on departure from `END_USER`; on entry, grant the current baseline. Identical assignment is a no-op. Existing tokens do not preserve prior rights. |

**Ordering:** For role changes take an application-wide PostgreSQL transaction guard dedicated to active Super Admin mutations; future lifecycle commands that can alter that count must take the same guard. Where a transaction needs the baseline, lock its header before account locks. Serialize authorization-sensitive account mutations by locking the affected accounts (including actor where applicable) in stable UUID order, and take request locks last. Re-read state used for authorization and transition after locking. Use a constraint-aware insert or a new read after a rolled-back unique conflict; do not continue within an aborted PostgreSQL transaction. Retain request history independently of live grant rows.

**Migration order:** Validate legacy role cardinality, provision new schema and shadows (including `user_roles_aud`), then seed catalog and role mappings and backfill the minimum baseline for already-active end users in separate, auditable changesets. Rollback reverses seed/backfill before schema; verify upgrade, rollback, and reapply on disposable PostgreSQL. Register audit coverage for RBAC-owned entities and the role-assignment transition without duplicating identity-owned revisions.
