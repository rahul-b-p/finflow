# Quickstart: Validate Module 4 — Administration

Run after implementation. The planned `AdminAcceptanceTest` suite will require real PostgreSQL and Redis, not H2 or mocked session admission. Use disposable local infrastructure, synthetic accounts, and the repository's [deployment configuration](../../deploy/README.md). Install JDK 17, Node 22.12+, and Docker Compose. Configure local secrets and Google OAuth settings as described there; never copy them into fixtures or test output.

From the repository root:

```sh
docker compose -f deploy/docker-compose.infra.yml up -d --wait
```

From `backend/`, with disposable test configuration:

```sh
./mvnw -Dtest=AdminAcceptanceTest test
./mvnw test
./mvnw liquibase:updateTestingRollback
./mvnw spotbugs:check org.owasp:dependency-check-maven:check
```

Run rollback on a separate fresh database and a disposable Module 3 upgrade fixture. Check migrations, privacy-safe shadow coverage, data preflight failure on duplicate normalized email, and rollback/reapply. Do not run the rollback suite against retained operational evidence.

From `frontend/`:

```sh
npm ci
npm run check:api-drift
npm test
npm run build
```

For browser review, run `./mvnw spring-boot:run` in `backend/` and `npm run dev` in `frontend/`. Open `http://localhost:5173`; use the seeded local Super Admin and synthetic applicants registered through the actual sign-in flow. Seed distinct authorized reviewers, an audit-only reader, and a member without admin privileges through integration fixtures; never enable a production fixture API. Open separate browser sessions for members and operators. Use the [design screen map](../../sources/FinFlow-design-kit/Screen-map.csv) at 1440 px and 390 px; verify keyboard navigation, labels, modal confirmation and focus return, and loading/empty/error states.

| Scenario | Exercise and expected outcome |
| --- | --- |
| Registration | Register two applicants; verify Overview count and People queue. Race approve vs. reject on one and inject audit failure on another. Verify one recorded outcome per applicant, exact baseline only after committed approval, and no partial grant or duplicate decision. Verify rejected sign-in is denied. |
| Lifecycle and RBAC | Search by partial name and exact email; clear a no-match result. Suspend a member with two sessions, check protected calls and refresh including grace replay, reinstate and sign in again, then cancel and confirm deletion. Old sessions never recover; neither registration nor Google provisions that deleted identity. Try stale confirmation after role or status changes and race demotion vs. lifecycle actions on active Super Admins. Verify the assignment link uses the existing RBAC screen and privileges. |
| Audit | Create records from Foundation, Auth, RBAC and Admin; filter by each field and in combination, with UTC midnight boundaries, equal timestamps, and multiple pages. Inspect true changes, masked/null slots and legacy snapshots. Try direct access without privilege. Check append-only behavior, persistence after deletion, no raw data in new revisions/logs, and unchanged business state on audit-write failure. |
| Configuration | Try separate reader and editor roles; save new TTL, then Required, then Optional, including stale and invalid saves. Verify new absolute deadline versus existing sessions, both sign-in paths, required enrollment without a full access token, retained enrollment, verified versus unverified existing sessions, and no revival after changing back. Exercise concurrent policy save versus challenge completion and refresh. |
| Release metrics | Record unaided completion rates at both widths; at least 90% complete registration review in one minute and account search/suspension in two minutes. With 10,000 accounts and 100,000 revisions, at least 95% of first-page directory/combined audit searches render in two seconds. Also record per-endpoint p95 ≤200 ms under normal staging load, workload parameters, and zero unexpected failures; review query plans before adding field indexes. |

API boundaries and response semantics are in [Admin OpenAPI](contracts/admin-api.yaml) and [Auth OpenAPI](contracts/auth-api.yaml); [integration notes](contracts/integration.md) describe privilege and UI handoffs.
