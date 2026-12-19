#!/usr/bin/env bash
set -euo pipefail

POSTGRES_PASSWORD="$(openssl rand -hex 24)"
echo "::add-mask::$POSTGRES_PASSWORD"
export POSTGRES_PASSWORD

docker run --detach --rm --name finflow-ci-postgres \
  --publish 127.0.0.1:5432:5432 --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_DB=mfa_test -e POSTGRES_USER=mfa_test -e POSTGRES_PASSWORD postgres:15-alpine

for attempt in {1..30}; do
  if docker exec finflow-ci-postgres pg_isready -h 127.0.0.1 -U mfa_test -d mfa_test; then
    # Keep test-driven rollbacks off the database shared by the application tests.
    docker exec -e PGPASSWORD="$POSTGRES_PASSWORD" finflow-ci-postgres \
      createdb -h 127.0.0.1 -U mfa_test liquibase_test
    for key in LIQUIBASE_TEST_PASSWORD MFA_TEST_DB_PASSWORD ADMIN_TEST_DB_PASSWORD; do
      printf '%s=%s\n' "$key" "$POSTGRES_PASSWORD" >> "$GITHUB_ENV"
    done
    exit 0
  fi
  sleep 2
done

echo 'Disposable PostgreSQL did not start' >&2
exit 1
