# Data Model: Module 4 — Administration

Logical design; actual columns and Liquibase changesets belong to implementation. `*_aud` evidence is append-only, with no cascading deletes or runtime UPDATE/DELETE permissions. Each committed mutation and its matching revision share the primary transaction.

| Entity / owner | Fields and relationships | Rules |
| --- | --- | --- |
| Managed account / Foundation | Existing `User` identity, encrypted fields, role, status; add canonical email blind index, management revision, auth generation. Existing federated identity remains linked. | Internal IDs remain server-side. Unique indexed email including deleted accounts. Status and role changes advance management revision. Suspension and deletion advance auth generation; reinstatement does not reset it. |
| Registration decision / Administration | Applicant reference unique, `APPROVED`/`REJECTED`, reviewer, UTC decision time, optional baseline revision (approval only). | Immutable, never inferred from current status. Same transaction as account transition, grants and audit. A repeat returns the persisted decision and current account status. No manufactured decisions for historical activations. |
| Lifecycle action / Administration | Immutable evidence of target, actor, time, action and previous/new status, linked to managed account. | Audit its insertion and capture account status revision; show separate entity types, not duplicate projections of one physical row. No restore after deletion. |
| Global authentication policy / Administration | Singleton, version, lifetime minutes, enforcement mode, MFA enforcement generation; absence uses deployed defaults. | Whole minutes 1–1,440; `REQUIRED` or `OPTIONAL`; compare version before saving, no audit for no-op. Only transition to Required advances enforcement generation. Auth consumes a read port, not the Admin repository. |
| Session and continuation / Authentication | Redis session: account ID, auth generation, verification proof flag, policy enforcement generation, issuance time and optional fixed deadline. Pre-session continuation: purpose, account, auth generation, bounded expiry, attempt state and provisional enrollment where applicable. | Deny non-active or stale-generation sessions and continuations. When policy advances, unverified sessions from earlier generations remain ineligible even on Optional. Verified sessions retain their original lifetime. Legacy sessions without proof are treated as unverified by design. |
| Audit revision / original module | Physical source, local audit ID, entity ref/type, operation, actor, UTC timestamp, trusted masked address, protected values. | Viewer normalizes but does not rewrite evidence. One source registration each, explicit allowed fields, protected stable filter keys, and no dependency on current directory records. |

## Account state transitions

| From | Action | To | Transaction rules |
| --- | --- | --- | --- |
| `PENDING_APPROVAL` | Approve | `ACTIVE` | Lock baseline then accounts; apply exact RBAC grants and final decision. |
| `PENDING_APPROVAL` | Reject | `REJECTED` | Record final decision; no grants. |
| `ACTIVE` | Suspend | `SUSPENDED` | Increment auth generation and check last-active-Super-Admin invariant. |
| `SUSPENDED` | Reinstate | `ACTIVE` | Keep existing grants; old sessions stay invalid. |
| `ACTIVE` or `SUSPENDED` | Confirm deletion | `DELETED` | Retain identity reservation and history; increment auth generation; protect last admin. |

Other transitions are unavailable. A repeat decision returns the original result. Lifecycle requests with stale revisions conflict; a current-version suspend of an already suspended account or reinstatement of an already active account is a no-op. Only an explicitly privileged Super Admin can act on another administrative target. Deleted details and directory rows are unavailable; historical revisions remain readable.

## Audit read projection

- Sources at launch: Foundation `users_aud`; Authentication `federated_identities_aud` and `user_totp_credentials_aud`; the seven RBAC shadows already declared by `RbacAuditCoverage`; and Administration decision, lifecycle, and policy shadows. New Foundation-owned supporting data, if persisted beyond the account row, also needs audit registration.
- Candidate indexes: per-source descending time and audit ID, supplemental normalized actor/IP only when query plans warrant. The external cursor is opaque, filter-bound and session-bound; no table names, internal IDs, or unmasked values appear in responses.
- Each before/after slot is `VALUE` (including explicit `null`), `MASKED`, `NOT_APPLICABLE`, or `NOT_CAPTURED`. A legacy snapshot is labeled as such; unknown payloads may be metadata-only. Privacy-protected actor references are pseudonyms, not navigation handles. Entity and revision navigation references use per-session obfuscation.

## Migration and rollback

Separate schema, data backfill, and privilege seeding. Preflight email collisions and audit source coverage against a Module 3 upgrade fixture; test fresh install and migrate/rollback/reapply on disposable databases. Supply explicit rollback for all changesets. Live rollback is gated: older builds cannot safely enforce `DELETED`, auth generations, or Required MFA. Do not truncate audit or silently reactivate accounts during rollback. Require maintenance-mode isolation, session invalidation and an operator-approved restore/forward-fix strategy before deploying an older binary against data written with new lifecycle or policy semantics.
