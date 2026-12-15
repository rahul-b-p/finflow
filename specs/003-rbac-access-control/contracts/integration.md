# RBAC Integration and UI Contract

The HTTP contract is [rbac-api.yaml](rbac-api.yaml). `x-finflow-privilege` is the required method-level privilege, not just documentation for a menu. Apply Spring Security checks to externally callable application operations as well as generated controller implementations. Recheck authorization-sensitive state at write time. There is no superuser bypass.

## HTTP outcomes and privacy

| Status | Client meaning |
| --- | --- |
| `400` | Invalid input or unknown/ineligible privilege on submission or baseline edit. Return field/message only, not submitted values. |
| `401` | Missing, expired or revoked session, or account not currently active. Preserve normal Auth recovery for expiry. On third consecutive decode failure, end the revoked session and require sign-in. |
| `403` | Active session lacks an operation privilege or the requested transition is forbidden (including self-review/self-assignment or missing elevated policy). Do not clear a valid session for permission denial. |
| `404` | Resource missing or its existence cannot be disclosed to this caller. |
| `409` | Existing pending request, already-effective requested access on submission, ineligible pending approval, changed baseline/role expectation, or last-active-Super-Admin guard. Refetch and reconcile. A concurrent already-decided request is different: `200` contains the actual terminal outcome, including if it differs from the submitted decision. |
| `449` | Session-valid decode failure before domain work. Discard the invalid reference and re-fetch the originating queue or role-target list; do not substitute the current user's ID or blindly replay a write. If the item is no longer visible, show that it changed or is unavailable. |
| `503` | Entitlements or required shared services unavailable. Fail closed; do not represent errors as an empty queue or saved state. |

Use the shared Problem Details handler. Error codes distinguish conflicts (`REQUEST_ALREADY_PENDING`, `PRIVILEGE_ALREADY_GRANTED`, `REQUEST_NO_LONGER_ELIGIBLE`, `RBAC_POLICY_CHANGED`, `RBAC_ROLE_CHANGED`, `LAST_ACTIVE_SUPER_ADMIN`) and preserve Auth's `ID_DECRYPTION_FAILED` handling. Access reads and review details are private/non-cacheable. Omit reason text and redact account/request reference path segments from errors, access logs and diagnostics. Responses must not include raw primary keys. Use stable ordering with an internal ID tie-breaker for page boundaries; clients refresh lists when writes change membership.

## Internal module boundaries

- **Identity → RBAC:** expose an identity-owned interface for account status, role lookups, and locked approval/assignment mutations; the RBAC application layer coordinates the transaction via interfaces, not direct access to another module's entity or repository. Redis sessions supply current principal and session ID; display roles in legacy auth responses are not grants.
- **Administration → RBAC:** in-process `approvePendingEndUser(targetAccountId)` authenticates the operator from the server-side security context and requires catalog privilege `RBAC:ACCOUNT_APPROVAL_APPLY` (initial explicit Super Admin grant). The command joins or starts a single transaction with identity activation, grants and audit. Return `ACTIVATED` or `ALREADY_ACTIVE` for valid completion/retry; return a typed conflict for another status or role and roll back on errors. Future Module 4 may delegate the capability through approved policy; it must not update account status directly. No public registration-approval endpoint is defined here.
- **Later modules → RBAC:** register atomic capability codes and eligibility through release migrations before exposing an operation. Check privilege at the operation boundary, then apply module-owned ownership/record scope. Register RBAC audit tables (`rbac_privileges_aud`, `rbac_role_privileges_aud`, `rbac_default_policy_aud`, `rbac_default_privileges_aud`, `rbac_member_grants_aud`, `rbac_requests_aud`) and `user_roles_aud` into the shared `core/audit` `AuditCoverageRegistry` (`ModuleAuditCoverage`) before merge; Module 4 consumes that registry and remains responsible for rendering/filtering revisions.
  - **Module 4 audit-viewer consumer obligations:**
    1. Discover RBAC shadows dynamically via `AuditCoverageRegistry` (`tablesForModule("rbac")` / `allTables()`) instead of hardcoding table lists; RBAC registers `entityKeyColumn = "entity_id"`, `jsonbDiff = true`, and `appendOnly = true`, while Foundation's legacy `users_aud` keeps its existing `id` key column.
    2. Treat `modified_by` (AES-GCM encrypted actor UUID) and `ip_address` (keyed HMAC-SHA256 origin fingerprint) as protected audit metadata; authorize and mask/resolve actor references only inside explicitly privileged Administration operations without leaking raw PII or internal IDs in responses.
    3. Render only allowlisted `diff_data` fields (`status`, `role_name`, `privilege_code`, `origin`, `baseline_revision`, `revision`); never attempt to read or expose `rbac_requests.reason` through the audit viewer.

## UI behavior by surface

| Surface | Behavior |
| --- | --- |
| **Feature access / Request a privilege** | Use current member feature access and personal history; show explicit Granted, Requested and Rejected labels. Effective grant takes precedence over the last request on the feature card; history retains rejected and approved outcomes. Rejected-but-eligible can be requested again. Present a labeled reason field and render text as text, not HTML. Confirm only a committed pending request. |
| **Access control / Review** | Display a privilege-gated queue and role catalog independently; distinguish truly empty from unavailable. The review view shows masked requester, privilege, and reason, with server-advertised allowed decisions. After a concurrent decision, display the actual returned outcome. Use a queue entry or current session deep link for review. |
| **Default privileges / Assign role** | Offer eligible choices only, show mandatory defaults as fixed, explain that changes affect future onboarding, and use the narrow role-target picker until Module 4 supplies the People entry. Send the expected version/role; never overwrite fresher data on a conflict without user review. |

Use a separate effective-access provider scoped to the current bearer session. Revalidate on entry, explicit in-app refresh, mutation completion and drift-indicating errors; clear on sign-out/session replacement. Reuse the generated `openapi-fetch` transport, configure its RBAC base path, and opt out of automatic replay for RBAC writes with unknown outcomes. On return from a save, re-fetch current state where necessary. Use a capability-filtered, keyboard-operable menu at mobile widths, normal focus order, and accessible text feedback for pending, empty, denied, unavailable and saved states. The [screen map](../../../sources/FinFlow-design-kit/Screen-map.csv) supplies matched 1440 px and 390 px references; preview controls and demo fixtures are not production behavior.
