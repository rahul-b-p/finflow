# FinFlow Docker Deployment

Docker Compose builds two images: a Java 17 Spring Boot backend and a React SPA served by Nginx. Nginx serves the UI and proxies `/api/` to Spring Boot on the same origin. The backend connects to PostgreSQL 15 and Redis 7 on the Compose network.

## Run the full stack

From the repository root, copy `deploy/env/.env.example` to `deploy/env/.env` and set these required values for a Google OAuth **Web application** client (or export them in your shell):

| Variable | Value |
| --- | --- |
| `GOOGLE_CLIENT_ID` | OAuth client ID from Google Cloud |
| `GOOGLE_CLIENT_SECRET` | OAuth client secret; keep it on the backend |
| `GOOGLE_REDIRECT_URI` | `http://localhost:8080/oauth2/google/callback` for the default Docker setup |

Register the exact redirect URI in Google Cloud under **Authorized redirect URIs**. Use the same hostname and port in the browser when starting sign-in, so the callback can use the sign-in attempt cookie. For Vite on the host, use `http://localhost:5173/oauth2/google/callback`; for a public deployment, use the public frontend HTTPS origin. Do not use the `/api/v1/...` path as the Google redirect: the browser lands on the frontend, which then calls the API.

With Docker Engine and the Docker Compose plugin installed, run:

```sh
./deploy/up.sh
```

Open <http://localhost:8080> and sign in with an active FinFlow account to view the Member overview. The full stack publishes only Nginx on `127.0.0.1`. PostgreSQL, Redis, and Spring Boot (including Actuator) are not published.

The script reads `deploy/env/.env` when present, builds the images, and waits for readiness. Missing OAuth variables stop Compose before startup; Spring also rejects blank settings or a malformed callback URI. The former `GOOGLE_OAUTH_ENABLED` toggle is no longer used.

Change `FINFLOW_PORT` if host port 8080 is already in use. The database password and seed admin credentials are runtime settings. If overriding the encryption and JWT keys, use independent Base64-encoded secrets (32 bytes each) and keep the encryption key stable for the life of the database. The `.env` file is ignored by Git. Do not use the local defaults for staging or production.

### Verify, troubleshoot, and stop

If you exported the settings instead of creating `deploy/env/.env`, omit `--env-file deploy/env/.env` below.

```sh
docker compose --env-file deploy/env/.env -f deploy/docker-compose.yml ps
curl -fsS http://localhost:8080/
curl -fsS http://localhost:8080/not-a-route
# Run the readiness check inside the backend container.
docker compose --env-file deploy/env/.env -f deploy/docker-compose.yml exec -T backend wget -qO- http://127.0.0.1:8080/actuator/health/readiness
# Without credentials, the backend rejects this protected API request (401 or 403), not SPA HTML.
curl -i -X POST http://localhost:8080/api/v1/auth/logout
```

The root and deep link should both return the SPA HTML; opening the deep link in a browser renders the SPA's not-found page. For startup failures, run `docker compose --env-file deploy/env/.env -f deploy/docker-compose.yml logs backend postgres redis`.

Stop with `docker compose --env-file deploy/env/.env -f deploy/docker-compose.yml down`. The PostgreSQL volume survives `down`; `down -v` deletes the local database. Changing the database initialization settings in `.env` does not update an existing volume, and changing seed credentials does not replace an existing admin account.

## Run only PostgreSQL and Redis

Use this mode when running Spring Boot and Vite on the host:

```sh
docker compose -f deploy/docker-compose.infra.yml up -d --wait
```

PostgreSQL is available at `localhost:5432` (`finflow`, `finflow_user`, `finflow_secret` by default) and Redis at `localhost:6379`. The infrastructure-only mode uses a separate Compose project and database volume. Stop it with `docker compose -f deploy/docker-compose.infra.yml down`.

## Deployment files

- `up.sh`: starts the full stack and waits for readiness.
- `docker-compose.yml`: full stack with health checks and startup dependencies.
- `docker-compose.infra.yml`: host development, with loopback database and cache ports.
- `docker/backend.Dockerfile`: multi-stage Maven build and non-root Java runtime.
- `docker/frontend.Dockerfile` and `docker/nginx.conf`: lockfile-backed Vite build, SPA routing, and API proxy.
- `docker-compose.services.yml`: shared PostgreSQL and Redis definitions.
- `env/.env.example`: required Google OAuth settings, local Compose overrides, and commented settings for direct Spring Boot runs.

These Compose files are for local development. For staging or production, provide an environment-specific deployment with TLS, managed secrets, and database/cache access controls. Do not publish Actuator with the public frontend.

## Module 4 Upgrade, Rollback & Session Isolation

- **Pre-upgrade email collision preflight (`v1.2.0-005`)**: Upgrading from Module 3 runs `EmailLookupBackfillChange` under `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`, decrypting `users.email` with `PII_ENCRYPTION_KEY` / `EMAIL_LOOKUP_KEY`, normalizing case/whitespace, and aborting before creating unique index `uk_users_email_lookup_hash` if any normalized duplicates or blank emails exist. Resolve duplicates before retrying the upgrade.
- **Role seeds and legacy evidence**: `v1.2.0-001` adds the 9 `ADMIN:*` and 2 `AUTH:MFA_ENROLLMENT_*` privileges, grants all 9 `ADMIN:*` privileges to `SUPER_ADMIN` and 7 `ADMIN:*` plus `RBAC:ACCOUNT_APPROVAL_APPLY` to `ADMIN`, and leaves `rbac_default_privileges` (`END_USER` baseline) unchanged. `v1.2.0-002` adds append-only protection triggers (`rbac_reject_protected_write`) to `federated_identities_aud` and `user_totp_credentials_aud`; legacy `MIGRATION:*`, snapshot, and unparseable audit records are projected without inferring missing prior values or exposing plaintext PII.
- **Guarded rollbacks & forward-fix / restore requirement**: `v1.2.0-003`, `v1.2.0-004`, and `v1.2.0-007` abort automatic `liquibase rollback` (`DO $rollback$` guards) whenever registration decision records, lifecycle action evidence, `DELETED` / versioned (`management_revision > 1` or `auth_generation > 1`) account state, or saved authentication policy rows exist. Automatic schema rollback is valid only on an empty/pre-traffic upgrade verification; once Module 4 data or audit evidence is committed, recover via a forward-fix release or restore a pre-upgrade PostgreSQL snapshot after archiving audit evidence.
- **Rollback isolation & session invalidation**: Tightening `twoFactorMode` from `OPTIONAL` to `REQUIRED` increments `enforcement_generation` and immediately invalidates unverified Redis sessions, whereas lowering `sessionLifetimeMinutes` leaves existing verified sessions on their original fixed expiration while applying the shorter lifetime to newly issued sessions and enrollments. Suspending or deleting an account increments `users.auth_generation` and revokes/invalidates active sessions and continuation tokens. Before rolling back across schema or enforcement-generation boundaries, isolate/drain application traffic and flush or invalidate active Redis session keys (`auth:session:*`, `auth:refresh:*`, `auth:user_sessions:*`, `auth:mfa_enrollment:*`) so sessions issued under `v1.2.0` policy generations cannot be replayed against a downgraded schema.
