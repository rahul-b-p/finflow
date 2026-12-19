# Module 4 Validation Report (`004-admin-operations`)

Generated during release verification against real PostgreSQL 15, Redis 7, Vite + React frontend, and Spring Boot 3.3 backend.

---

## T043 — Browser, Design Kit, Token & Accessibility Validation

### 1. Design Exports & Shared Tokens Reviewed
- Desktop (`1440x960`) & Mobile (`390x844`) pairs in `sources/FinFlow-design-kit/SVG/{Desktop,Mobile}/`:
  - Admin screens: `22-admin.svg`, `23-people.svg`, `24-registration.svg`, `25-person.svg`, `26-delete.svg`, `45-audit.svg`, `46-revision.svg`, `47-config.svg`, `user-search-empty.svg`.
  - Sign-in / Account states: `49-register.svg`, `50-pending.svg`, `53-enroll.svg`, `account-suspended.svg`, `registration-rejected.svg`.
- Verified live CSS custom properties via headless Google Chrome (`159.0.8154.58`) `getComputedStyle` against `frontend/src/theme.css`:
  - `--ff-color-canvas`: `#f6f7f2`
  - `--ff-color-primary`: `#284b38`
  - `--ff-color-navigation`: `#163c30`
  - `--ff-color-focus`: `#d18835`
  - Fonts: `body` = `Arial, sans-serif`, `h1` = `Georgia, serif`
- Styling alignment fixes applied in `frontend/src/workspace.css` and Admin pages:
  - Replaced undefined `--ff-color-surface-muted` / `--ff-color-muted` fallbacks on `.audit-slot-*` and `.audit-meta-list dt` with shared tokens `var(--ff-color-canvas)` and `var(--ff-color-text-muted)`.
  - Styled `.workspace-stack`, `.workspace-page-header`, `.workspace-breadcrumb-row`, `.workspace-back-link`, `.workspace-action-link`, `.workspace-field`, `.workspace-callout`, `.workspace-hint`, `.workspace-empty`, `.workspace-success`, `.workspace-badge`, and responsive `< 767px` wrapping for `.audit-meta-list`.
  - Added `<h1 ref={heading} tabIndex={-1}>` mount focus to `AuditTrailPage.tsx`, `RevisionHistoryPage.tsx`, and `ConfigurationPage.tsx` for parity with `OperationsOverviewPage.tsx`, `PeoplePage.tsx`, `AccountDetailsPage.tsx`, `DeleteAccountPage.tsx`, and `RequiredEnrollmentPage.tsx`.

### 2. Live Browser Flow Checks (Google Chrome CDP, Live 10,000-account / 100,000-revision Dataset)
| Check | Scope & Target | Observed Result |
| --- | --- | --- |
| Desktop viewport (`1440x960`) | `/login`, `/admin`, `/admin/people`, `/admin/audit`, `/admin/audit/:ref`, `/admin/configuration` | Horizontal overflow `scrollWidth - innerWidth <= 0` on all views (`0` / `-15` with vertical scrollbar). |
| Mobile viewport (`390x844`) | Sidebar collapse, `.workspace-menu-toggle`, Admin views including Audit table | Sidebar hidden (`display: none`), zero horizontal body overflow (`0` including on `/admin/audit` table container with `overflow-x: auto`). |
| Keyboard & focus management | Navigation mount focus, Mobile `Menu` + `Escape`, `Delete account` cancel -> `Keep account` | `document.activeElement` lands on `<h1>` on Admin routes; Mobile `Menu` focuses nav link (`aria-expanded="true"`) and `Escape` restores `aria-expanded="false"` with focus back on `Menu` button; `Keep account` returns focus to `"Delete account"` link after account detail load. |
| Form labels & accessible alerts | Login inputs (`Email`, `Password`), People search, Audit date range validation, Config TTL validation | Explicit labels verified; invalid date range displays `"From date must be on or before To date (UTC)."` (`role="alert"`); out-of-range TTL (`0`) displays `"Session TTL must be a whole number between 1 and 1,440 minutes."` (`role="alert"`); empty directory search displays `"No matching users."`. |
| Navigation & zero-mock check | Admin sidebar links & Overview KPI card | Sidebar exposes strictly `Overview`, `People`, `Access control`, `Audit trail`, `Configuration`, `Member overview`. Live Overview renders real count (`500`) and pending applicants (`Member09200+`) — zero mock KPIs (`4`, `1`) or unbuilt later-module nav entries. |

### 3. Representative Browser Timings
- Cold navigation to `/login` (`n = 20` runs in headless Chrome against Vite dev server):
  - `min`: **56.52 ms**, `p50`: **73.93 ms**, `p95`: **106.67 ms**, `max`: **195.09 ms** (threshold: `<= 2,000 ms`).
- First authenticated Admin route renders on live 10,000-account / 100,000-revision dataset:
  - `/admin` (Operations overview KPI + first queue page): **150.11 ms**.
  - `/admin/audit` (Audit sources + first 100k revision page): **153.44 ms**.

### 4. Recorded Differences / Unmet Design or Accessibility Items
1. **Unbuilt Module Suppression (Intentional)**: Design SVGs depict sidebar items (`Service catalog`, `Workflows`, `Payment operations`, `Communications`) and preview cards (`Active services = 4`, `Proofs to review = 1`, `Statement export`); deliberately excluded until Modules 5–8 per Module 4 release rules.
2. **Audit Filters URL Persistence**: `AuditTrailPage` preserves applied filter state across detail/back navigation via React Router `location.state.auditFilters` rather than rewriting URL search parameters on every Apply (still honoring initial URL query parameters on direct navigation) so `EffectiveAccessProvider` does not remount on filter updates.
3. **Authenticator Enrollment Rendering**: `RequiredEnrollmentPage` renders the manual setup key extracted from `otpauthUri` (`Manual setup` pattern matching `Mobile/Sign-in/53-enroll.svg`) rather than generating an image/canvas QR bitmap; copy/manual entry is directly accessible via keyboard/screen reader.
4. **Origin Constraint during Dev Preview**: `SecurityConfig` restricts CORS `allowedOrigins` to configured origin (`http://localhost:5173`), so accessing Vite via `http://127.0.0.1:5173` cross-origin is rejected with `403` whereas `http://localhost:5173` succeeds; production assumes same-origin reverse proxy or explicit allowed origin configuration.

---

## T044 — Staging Performance Benchmark (10,000 Accounts & 100,000 Audit Revisions)

Dataset seeded in isolated schema `bench_admin` on `postgres:15-alpine` (`finflow-admin-validation-pg`, Redis `redis:7-alpine`):
- **10,000 accounts** in `users` (`9,199` seeded `ACTIVE` + `1` bootstrap `SUPER_ADMIN`, `500` `PENDING_APPROVAL`, `200` `SUSPENDED`, `100` `REJECTED`) with AES-256-GCM encrypted PII and HMAC-SHA256 `email_lookup_hash`.
- **100,000 audit revisions** across 6 shadow tables (`55,000` `users_aud`, `15,000` `federated_identities_aud`, `10,000` `user_totp_credentials_aud`, `10,000` `admin_registration_decisions_aud`, `9,990` `admin_lifecycle_actions_aud`, `10` `admin_authentication_policy_aud`).

### 1. Per-Endpoint API Latency (5 warmup + 40 sequential requests per endpoint)
| Endpoint | min (ms) | p50 (ms) | p95 (ms) | max (ms) | Target (`<= 200 ms`) |
| --- | ---: | ---: | ---: | ---: | --- |
| `GET /api/v1/admin/overview` | 9.57 | 17.97 | **26.05** | 27.01 | PASS |
| `GET /api/v1/admin/registrations?size=25` | 20.49 | 42.96 | **71.93** | 105.61 | PASS |
| `GET /api/v1/admin/registrations?size=25&cursor=...` | 16.33 | 38.70 | **58.90** | 68.32 | PASS |
| `GET /api/v1/admin/registrations/{ref}` | 7.06 | 11.83 | **22.59** | 24.61 | PASS |
| `POST /api/v1/admin/accounts/search` (unfiltered p1) | 12.93 | 31.05 | **46.79** | 50.91 | PASS |
| `POST /api/v1/admin/accounts/search` (unfiltered p2 cursor) | 21.31 | 34.33 | **57.76** | 88.57 | PASS |
| `POST /api/v1/admin/accounts/search` (`REGISTERED_EMAIL`) | 8.83 | 11.73 | **19.81** | 22.64 | PASS |
| `POST /api/v1/admin/accounts/search` (`DISPLAY_NAME` common) | 17.95 | 48.28 | **65.93** | 78.81 | PASS |
| `POST /api/v1/admin/accounts/search` (`DISPLAY_NAME` tail row 9950) | 52.74 | 96.82 | **134.42** | 168.99 | PASS |
| `POST /api/v1/admin/accounts/search` (`DISPLAY_NAME` 10k empty scan) | 52.98 | 76.25 | **110.21** | 123.94 | PASS |
| `GET /api/v1/admin/accounts/{ref}` | 8.46 | 13.86 | **19.47** | 20.77 | PASS |
| `GET /api/v1/admin/audit/sources` | 3.93 | 7.17 | **10.69** | 11.24 | PASS |
| `GET /api/v1/admin/audit/revisions?size=25` | 10.86 | 19.42 | **27.52** | 29.40 | PASS |
| `GET /api/v1/admin/audit/revisions?size=25&cursor=...` | 10.42 | 20.68 | **30.21** | 30.89 | PASS |
| `GET /api/v1/admin/audit/revisions?module=FOUNDATION&entityType=ACCOUNT` | 8.86 | 19.33 | **24.92** | 36.13 | PASS |
| `GET /api/v1/admin/audit/revisions` (actor + ip + op filters) | 20.54 | 33.59 | **56.26** | 62.11 | PASS |
| `GET /api/v1/admin/audit/revisions/{ref}` | 4.44 | 9.15 | **13.09** | 16.99 | PASS |
| `GET /api/v1/admin/configuration/authentication` | 3.92 | 7.11 | **10.32** | 10.86 | PASS |

### 2. Query Plan Analysis & Applied Tuning
- `users` (`COUNT` pending via `idx_users_pending_registration`): `Index Only Scan`, `Heap Fetches: 0`, `shared hit=5`, **0.229 ms**.
- `users` pending keyset (`idx_users_pending_registration`): `Index Scan`, `shared hit=4`, **0.048 ms**.
- `users` directory keyset (`idx_users_directory_active_keyset`): `Index Scan`, `shared hit=4`, **0.070 ms**.
- `users_aud` latest page (`idx_users_aud_rev_timestamp_audit_id`): `Index Scan`, `shared hit=4`, **0.069 ms**.
- `users_aud` filtered (`modified_by` + `rev_type` + `ip_address`): `Bitmap Index Scan` on `idx_users_aud_actor` + `top-N heapsort` (`39 kB`), **22.990 ms** (no extra index needed).
- **`DISPLAY_NAME` search**: Batch AES-256-GCM decryption scan measured `65.93 ms` p95 (common) and `110.21–134.42 ms` p95 (full 10k / tail row 9950 scan). Meets `<= 200 ms` p95 cleanly without weakening PII encryption at rest with plaintext/trigram name indexes.
- **Measured Cursor Tuning Applied (`AuditReadRepository.java`)**:
  - `EXPLAIN (ANALYZE, BUFFERS)` on `users_aud` keyset seek using `(rev_timestamp < ? OR (rev_timestamp = ? AND audit_id < ?))` showed `Rows Removed by Filter: 3162`, `shared hit=115`, `0.744 ms` at offset ~3.1k (O(N) scan growth at deeper cursors).
  - Updated `AuditReadRepository.java` to PostgreSQL row-value comparison `(rev_timestamp, audit_id) < (?, ?)`, eliminating filter discards (`Index Cond: (ROW(rev_timestamp, audit_id) < ROW(...))`, `0` rows removed, `shared hit=4`, **0.149 ms** O(log N) seek at any depth).

---

## T045 — Migration, Upgrade, Rollback Guards, Legacy Privacy & Runbook Review

### 1. Migration & Rollback Verification (PostgreSQL 15)
- **Fresh install cycle** (`liquibase:updateTestingRollback` on empty database): Applied all 18 changesets (`v1.0.0` through `v1.2.0`), rolled back all 18 changesets, and reapplied all 18 cleanly (`BUILD SUCCESS`).
- **Module 3 -> Module 4 CLI upgrade cycle** (added in `.github/workflows/admin-validation.yml` via `liquibase:rollback -Dliquibase.rollbackCount=10` + `liquibase:updateTestingRollback`): Verified rolling back the 10 `v1.2.0` changesets to Module 3 (`8` changesets), upgrading back through all 10 Module 4 changesets, rolling back all 10 cleanly, and reapplying all 10 (`BUILD SUCCESS`).
- **Integration migration verification (`AdminMigrationTest`)**:
  - Fresh install -> 10-changeset rollback -> reapply restores all 6 Admin tables, 24 `rbac_privileges` (13 RBAC + 9 `ADMIN:*` + 2 `AUTH:MFA_ENROLLMENT_*`), 9 `SUPER_ADMIN` grants, 7 `ADMIN:*` + `RBAC:ACCOUNT_APPROVAL_APPLY` grants for `ADMIN`, and 2 `END_USER` baseline `rbac_default_privileges`.
  - Module 3 (`db.changelog-through-rbac.xml`) upgrade with pre-existing `PENDING_APPROVAL`/`ACTIVE` users and `MIGRATION:*` legacy audit rows (`users_aud`, `federated_identities_aud`, `user_totp_credentials_aud`): backfills non-null `email_lookup_hash`, preserves legacy rows without inference, and preserves baseline defaults.
  - Note on CI cleanup ordering: `liquibase:dropAll` in PostgreSQL leaves standalone PL/pgSQL functions such as `rbac_reject_protected_write()` behind, so `.github/workflows/admin-validation.yml` uses `liquibase:rollbackCount=10` + `liquibase:updateTestingRollback` rather than `dropAll`.

### 2. Safety Guards, Preflight & Privacy Review
- **Email collision preflight (`v1.2.0-005` / `EmailLookupBackfillChange`)**: Tested in `AdminMigrationTest` with two distinct AES-GCM ciphertexts for case/whitespace duplicates (`Collide@Example.Test` and `  collide@example.test  `); aborts cleanly under `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE` with `"duplicate normalized email detected"` before unique index creation.
- **Append-only enforcement**: Confirmed `SQLState 55000` (`rbac_reject_protected_write()`) rejects `DELETE`, `UPDATE`, and `TRUNCATE` across all 8 protected evidence/shadow tables (`users_aud`, `federated_identities_aud`, `user_totp_credentials_aud`, `admin_registration_decisions`, `admin_registration_decisions_aud`, `admin_lifecycle_actions`, `admin_lifecycle_actions_aud`, `admin_authentication_policy_aud`).
- **Guarded rollback safety**: Verified `DO $rollback$` guards in `v1.2.0-003`, `v1.2.0-004`, and `v1.2.0-007` abort destructive downgrade whenever decision, lifecycle, deleted/versioned account, or policy evidence is non-empty.
- **Legacy evidence privacy**: Confirmed `AuditTrailIntegrationTest` & `AdminAccessMatrixTest` withhold raw UUIDs, unparseable payloads (`METADATA_ONLY`), missing legacy priors (`NOT_CAPTURED` on `SNAPSHOT`), and masked secrets (`MASKED`) across every registered source.
- **Runbook (`deploy/README.md`)**: Documented Module 4 collision preflight, role seeds, guarded rollback boundaries, mandatory forward-fix / backup-restore policy once live evidence exists, and Redis session invalidation / generation isolation requirements across policy shifts or downgrades.
- **Go/No-Go Result**: **PASS — no unresolved legacy privacy or unsafe downgrade blockers**.

---

## T046 — Final Validation (2026-12-19)

| Check | Result |
| --- | --- |
| Backend API generation and compilation (`mvn test-compile`) | **Pass.** Generated Spring interfaces and test sources compiled. |
| Backend suite (`mvn test`) | **Pass.** 234 tests, none failed or skipped, using disposable PostgreSQL 15 and Redis 7. The first run could not launch RBAC fixtures; the rerun with the Docker CLI and daemon available passed. |
| Frontend API drift, tests, and build | **Pass.** `npm run check:api-drift`, `npm test` (126 tests), and `npm run build`. Canonical Admin and Auth OpenAPI files also matched their feature spec copies and, for Auth, the Module 2 copy. |
| Liquibase | **Pass.** Fresh `updateTestingRollback` and the Module 3 upgrade cycle (`rollbackCount=10`, then `updateTestingRollback`) ran against a disposable database. |
| SpotBugs (`mvn compile spotbugs:check`) | **Pass.** No findings at the configured threshold. |
| OWASP Dependency Check (`mvn org.owasp:dependency-check-maven:check`) | **Unverified.** The 80-second run expired during the NVD data update without an API key. A 60-second retry with cached data reached analysis but did not finish or produce a result. Run the CI dependency-check job with a current vulnerability database and the configured NVD key. |
| Admin navigation and data | **Pass (source review; prior live evidence in T043).** The menu exposes only Overview, People, Access control, Audit trail, Configuration, and Member overview; the Overview count and queue use the Admin API rather than prototype data. |

The automated [quickstart](../quickstart.md) scenarios passed for registration decisions, account lifecycle and RBAC handoff, audit access and privacy, and authentication policy for password and fixture-backed Google sign-in. Live Google OAuth and the full browser acceptance matrix were not rerun. The earlier T043–T044 results do not establish either SC-002 (unaided completion by representative operators at both widths) or SC-003 (95% first-page browser response for directory searches and combined audit filters at release scale). Those release gates and a completed dependency scan remain open.
