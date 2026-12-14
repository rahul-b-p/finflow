# FinFlow Docker Deployment

Docker Compose builds two images: a Java 17 Spring Boot backend and a React SPA served by Nginx. Nginx serves the UI and proxies `/api/` to Spring Boot on the same origin. The backend connects to PostgreSQL 15 and Redis 7 on the Compose network.

## Run the full stack

From the repository root, with Docker Engine and the Docker Compose plugin:

```sh
./deploy/up.sh
```

Open <http://localhost:8080>. The UI is the foundation shell; authentication screens are tracked in `specs/002-authentication/`. The full stack publishes only Nginx on `127.0.0.1`. PostgreSQL, Redis, and Spring Boot (including Actuator) are not published.

To override local defaults, copy `deploy/env/.env.example` to `deploy/env/.env`, edit it, and rerun `./deploy/up.sh`. The script picks up that file automatically, builds the images, and waits for all services to be ready.

Change `FINFLOW_PORT` if host port 8080 is already in use. The database password and seed admin credentials are runtime settings. If overriding the encryption and JWT keys, use independent Base64-encoded secrets (32 bytes each) and keep the encryption key stable for the life of the database. The `.env` file is ignored by Git. Do not use the local defaults for staging or production.

### Verify, troubleshoot, and stop

```sh
docker compose -f deploy/docker-compose.yml ps
curl -fsS http://localhost:8080/
curl -fsS http://localhost:8080/not-a-route
# Run the readiness check inside the backend container.
docker compose -f deploy/docker-compose.yml exec -T backend wget -qO- http://127.0.0.1:8080/actuator/health/readiness
# Without credentials, the backend rejects this protected API request (401 or 403), not SPA HTML.
curl -i -X POST http://localhost:8080/api/v1/auth/logout
```

The root and deep link should both return the SPA HTML; opening the deep link in a browser renders the SPA's not-found page. For startup failures, run `docker compose -f deploy/docker-compose.yml logs backend postgres redis`.

Stop with `docker compose -f deploy/docker-compose.yml down`. The PostgreSQL volume survives `down`; `down -v` deletes the local database. Changing the database initialization settings in `.env` does not update an existing volume, and changing seed credentials does not replace an existing admin account.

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
- `env/.env.example`: optional local overrides.

These Compose files are for local development. For staging or production, provide an environment-specific deployment with TLS, managed secrets, and database/cache access controls. Do not publish Actuator with the public frontend.
