# Quickstart: Validate Module 3 RBAC

Run these after implementation on a checkout containing Modules 1 and 2. `RbacAcceptanceTest` and the RBAC drift checks below are planned additions, not commands that can verify the planning artifacts today. Use disposable accounts and infrastructure only.

## 1. Local prerequisites and infrastructure

- Java 17, Maven wrapper, Node 22.12+, Docker Engine and the Compose plugin.
- Follow the repository's [deployment instructions](../../deploy/README.md) for database, Redis, encryption/JWT secrets and required Google OAuth settings. Keep secrets local. For host mode set the configured callback URI to `http://localhost:5173/oauth2/google/callback`. Module 3 doesn't need a Google login to exercise its acceptance flows.
- Use the existing [Foundation quickstart](../001-app-foundation/quickstart.md) and [Auth quickstart](../002-authentication/quickstart.md) for environment and sign-in details. Do **not** directly set a member's status to `ACTIVE` as a shortcut: that bypasses baseline assignment.

From the repository root:

```sh
docker compose -f deploy/docker-compose.infra.yml up -d --wait
```

Use separate fresh test databases or schemas for the Maven suite and rollback checks, with a disposable Redis instance/database for test sessions. Do not point acceptance or rollback tests at a shared or production database. Fail the RBAC acceptance suite if PostgreSQL or Redis is missing rather than silently falling back to H2.

## 2. Contract, backend, and frontend checks

From `backend/`, using the disposable test configuration:

```sh
./mvnw -Dtest=RbacAcceptanceTest test
./mvnw test
./mvnw liquibase:updateTestingRollback
./mvnw spotbugs:check org.owasp:dependency-check-maven:check
```

The RBAC suite must use real bearer sessions, the proxied service and controller boundaries, PostgreSQL and Redis. It creates an active reviewer, a seeded or explicitly authorized policy manager, and distinct member identities via test fixtures. Use the account-approval boundary for member activation and a test-only registered requestable capability with a protected test action. No fixture API or capability is exposed by a production build. Verify migrate/rollback/reapply for both an empty database and a Module 2 upgrade fixture; verify that ambiguous legacy role data fails preflight without modification.

From `frontend/`:

```sh
npm ci
npm run check:api-drift
npm test
npm run build
```

Drift checks must cover both versioned RBAC copies and regenerated client output; backend build must compile generated RBAC interfaces and DTOs. Run drift checks on a writable test checkout because the existing script regenerates tracked output. Complete the auth session and MFA regression tests after moving their protected actions to the live catalog.

## 3. Acceptance matrix

| Check | Steps and expected result |
| --- | --- |
| **SC-001 — Enforce access** | Exercise every HTTP operation as permitted and denied principals, including missing grants, inactive users, another user's resource, unavailable entitlement storage, and a reviewer attempting policy edits. Expect no leaked data or mutation on denial. Check decode recovery: the first two consecutive genuine failures return 449, successful decode resets the count, and a third consecutive failure revokes the session. Verify an out-of-scope but valid reference is not counted as a decode failure. |
| **SC-002 — Baseline** | Approve a pending member and compare exact baseline grants. Change defaults and approve another account; the first member is unchanged. Retry the first approval and inject an audit write failure on approval of a third pending account; expect no duplicate grants and no partial activation. |
| **SC-003 — Requests, decisions, and role changes** | Submit an eligible request twice concurrently and verify one pending row. Race approval and rejection; both responses reconcile to one terminal state. A denied protected action becomes available after a committed approval with the same token; a rejected request adds no access and permits an eligible new request. Remove the member role, verify old grants no longer authorize with the same token, and reassign `END_USER` to check that the current baseline, not old member grants, applies. Exercise concurrent role edits and the active Super Admin guard. |
| **SC-004 — Responsive flows** | In a local acceptance environment with synthetic accounts and the test-only capability fixture, use separate member and reviewer sessions. At 1440 px and 390 px compare Feature access, Request a privilege, Access control, review, defaults, and role assignment to the paired [design references](../../sources/FinFlow-design-kit/Screen-map.csv). Check mobile navigation, keyboard focus, visible validation, rejection history, empty vs. unavailable queue, and no false success. Time representative first attempts: at least 90% of members within two minutes and at least 90% of reviewers within one minute, with both viewport groups represented. Revisit or refresh the view in-app, not by hard-reloading the in-memory Auth session. |
| **SC-005 — Audit/privacy** | Inspect revisions for each create, update and delete performed by the matrix, including seeded policy changes and role-grant removal. Confirm actor, changed values, operation, UTC time and protected origin data; confirm no plaintext reason or PII in revisions, and no secrets or reference tokens in operational logs. Inject audit failure on request approval and role change and confirm each operation rolls back completely. |

### Performance baseline (`P95 <= 200 ms`)

Against a staging-like disposable PostgreSQL + Redis instance seeded with the RBAC catalog, at least 100 active member accounts, and at least 250 pending/historical requests, perform a 100-request warmup followed by at least 1,000 requests at 10–25 concurrent authenticated callers across `GET /api/v1/rbac/me/access`, `GET /api/v1/rbac/me/features`, `GET /api/v1/rbac/me/requests?page=0&size=25`, `GET /api/v1/rbac/requests?page=0&size=25`, `GET /api/v1/rbac/roles`, and `GET /api/v1/rbac/role-targets?page=0&size=25` (using `k6`, `wrk`, or an equivalent reproducible benchmark runner). Confirm 0 unexpected 5xx responses, P95 latency `<= 200 ms` per endpoint, and record sample size, concurrency, and observed P95 in `checklists/validation.md`.

For browser shell review, run `./mvnw spring-boot:run -Dspring-boot.run.profiles=dev` in `backend/` and `npm run dev` in `frontend/`, then open `http://localhost:5173`. To run the full request workflow before a real requestable capability exists, use the acceptance fixture below rather than enabling the test capability in either normal dev or production.

The implementation should provide an **opt-in**, test-classpath fixture mode for `RbacAcceptanceTest`: `./mvnw -Dtest=RbacAcceptanceTest -Drbac.browserReview=true test` in `backend/`, with the disposable host configuration and a loopback-only server on port 8080. This mode prepares synthetic accounts through the approval boundary, prints the local sign-in instructions, and keeps the fixture available for a bounded review window. Use Vite on 5173 pointed at that server instead of running the normal backend at the same time. Do not run this fixture mode in CI or against non-local infrastructure.
