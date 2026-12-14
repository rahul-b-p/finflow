#!/bin/sh
set -eu

cd -- "$(dirname -- "$0")"

env_file=/dev/null
if [ -f env/.env ]; then
    env_file=env/.env
fi

exec docker compose --env-file "$env_file" -f docker-compose.yml up --build -d --wait
