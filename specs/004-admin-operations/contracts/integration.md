# Integration Contract: Module 4 — Administration

## Contract sources and operation access

`admin-api.yaml` defines the new `/api/v1/admin` boundary. `auth-api.yaml` is a staged version of the existing Auth contract, adding required-enrollment continuations and documenting changed eligibility. Promote both in implementation before editing generated interfaces, controllers, or clients. Update the Module 2 contract reference/copy along with the canonical Auth version for drift; register the Module 4 Admin contract in Maven generation and `frontend/scripts/openapi.mjs`. `/api/v1/rbac` remains unchanged on the wire.

- `ADMIN:REGISTRATION_READ` gates Overview and registration list/detail; `ADMIN:REGISTRATION_DECIDE` additionally gates decision and invokes the existing `RBAC:ACCOUNT_APPROVAL_APPLY` protected boundary for approval. `ADMIN:ACCOUNT_READ` gates directory and details and is a prerequisite to suspend, reinstate, or delete; each requires its own action privilege. `ADMIN:CONFIG_READ` gates policy read and is a prerequisite for `ADMIN:CONFIG_WRITE`. `ADMIN:AUDIT_READ` gates both audit views and source discovery.
- Seed capabilities as administrative-only, never default-eligible or requestable. Seed the Super Admin with all Module 4 administrative privileges; standard Admin is initially eligible to handle registration and end-user lifecycle operations and view audit history, not to edit global policy or manage administrative targets. Granular policy management remains explicit; administrative role alone grants no exemption. Validate action privileges and actor/target constraints in the operation, including after locks for writes.
- Register `AUTH:MFA_ENROLLMENT_SETUP` and `AUTH:MFA_ENROLLMENT_CONFIRM` as continuation-only. Authorize them against the purpose-bound enrollment token at the method boundary, following the existing MFA challenge pattern. They do not accept an ordinary bearer session as a substitute. An expired, stale, consumed, or wrong-purpose continuation issues no full credentials. Rate-limit verification, permit idempotent retrieval of the same provisional configuration on setup retry, never log the URI or proof, and reconcile abandoned or concurrently completed enrollment safely on fresh sign-in.
- Create no general-purpose direct grants, preview entry points, or new role APIs. `roleTargetRef` comes from the Module 3 role-target boundary only when eligible; route the operator into the existing assignment screen using that purpose-specific reference, never by reinterpreting a Module 4 account token. Keep the existing list-picker entry intact. All role changes advance the shared account management revision.

## Transport and recovery

Protected references and cursors are opaque, server-validated, session-scoped and bound to the operation purpose. Directory search uses a read-only POST with no body logging or caching. Masked audit actor and IP filters accept displayed safe values; they are not record handles. Responses containing identity data, audit detail, session credentials, or enrollment material use `Cache-Control: no-store`.

Use shared Problem Details without echoing request bodies, search terms, raw refs, or credentials. `400` denotes invalid input/range or query-bound cursor mismatch; `401`, invalid session or auth continuation; `403`, missing privilege or forbidden lifecycle target; `404`, absent/out-of-scope detail; `409`, stale revision, last-admin protection, or incompatible state; `449`, protected identifier decode recovery according to the existing protocol; and `503`, unavailable policy, audit or authorization dependency. A decided registration returns `200` with the recorded result, even if another reviewer decided it. Clear pagination and reload list/detail when protected references are no longer usable. After an ambiguous mutation failure, reload current state before retrying; do not quietly replay a stale destructive confirmation.

## UI contract

| Route | View and design reference |
| --- | --- |
| `/admin` | Operations Overview (22); show pending registrations, omit future-module tiles and demo controls. |
| `/admin/people` | People (23) and User Search Empty; independently gate queue and directory. |
| `/admin/people/registrations/:registrationRef` | Registration Review (24); update the count and queue on a committed decision. |
| `/admin/people/:accountRef` and `/admin/people/:accountRef/delete` | Account Details (25) and Delete Account (26); require fresh target revision and explicit confirmation; cancel never sends a mutation. |
| `/admin/access-control` family | Keep existing Module 3 routes (27–30 and Review Queue); add only the entry handoff. |
| `/admin/audit` and `/admin/audit/:revisionRef` | Audit Trail and Revision History (45–46); preserve filters on return, mark all dates UTC, distinguish masked, missing, and null values. |
| `/admin/configuration` | System Configuration (47); show inherited vs. saved policy, distinct read/edit access, and effects on sessions. |
| `/mfa/enroll` | Sign-in enrollment, reusing the authenticator design (53) without navigating through a protected workspace or storing the continuation persistently. Preserve the existing pending, rejected, and suspended sign-in feedback. |

Routes are implementation design, not prototype hashes. Mirror effective privileges in navigation and actionable controls; direct routes still enforce authorization. Use the paired 1440 px and 390 px [screen references](../../../sources/FinFlow-design-kit/Screen-map.csv), shared `WorkspaceLayout`/theme, semantic forms and responsive list/detail layouts. Render statuses textually and return focus after confirmation or errors.
