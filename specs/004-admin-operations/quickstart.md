# Quickstart: Validate Module 4 — Administration

## Backend acceptance fixtures

`AdminAcceptanceTest` currently verifies the fixture foundation using existing Auth and RBAC boundaries. It requires real PostgreSQL and Redis, not H2 or mocked session admission. **Use dedicated disposable services, never a development, user, or production database or Redis instance.** The tests are opt-in and don't read application database settings. Each test migrates a fresh PostgreSQL schema and drops it afterward; Redis is not flushed. The PostgreSQL role needs permission to create schemas in the test database.

For example, start fresh containers (choose other unused loopback ports if needed):

```sh
docker run -d --rm --name finflow-admin-test-pg -p 127.0.0.1:15432:5432 \
  --tmpfs /var/lib/postgresql/data -e POSTGRES_DB=admin_test -e POSTGRES_USER=admin_test \
  -e POSTGRES_PASSWORD=admin_test postgres:15-alpine
docker run -d --rm --name finflow-admin-test-redis -p 127.0.0.1:16379:6379 \
  --tmpfs /data redis:7-alpine redis-server --save '' --appendonly no
```

Once both services are ready, run from `backend/` (JDK 17+):

```sh
FINFLOW_ADMIN_INTEGRATION=true \
ADMIN_TEST_JDBC_URL=jdbc:postgresql://127.0.0.1:15432/admin_test \
ADMIN_TEST_DB_USERNAME=admin_test ADMIN_TEST_DB_PASSWORD=admin_test \
ADMIN_TEST_REDIS_HOST=127.0.0.1 ADMIN_TEST_REDIS_PORT=16379 \
./mvnw -Dtest=AdminAcceptanceTest test
```

The JDBC URL must name a `*_test` database and omit connection options. For Maven in Docker, use the disposable service names and internal ports on the same Docker network. CI points these variables at its disposable `mfa_test` PostgreSQL and Redis services. Future story classes can extend `AdminFixtures` and run with the same configuration and `-Dtest=<StoryTestClass>`. When finished with the example containers, stop them with `docker stop finflow-admin-test-pg finflow-admin-test-redis`.

## Full module validation

Run the following as the corresponding stories are implemented. See the [deployment configuration](../../deploy/README.md) for browser-review infrastructure and Google OAuth setup; those settings are not needed for the fixture suite.

From `backend/`, with disposable test configuration:

```sh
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
