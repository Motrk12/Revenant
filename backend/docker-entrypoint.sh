#!/bin/sh
# Bring the schema up to date before serving, so a started container is always a usable one.
#
# Without this the container comes up "healthy" (/health only probes connectivity with SELECT 1)
# while every real request fails on missing tables. Alembic is idempotent: on an already-migrated
# database `upgrade head` is a no-op, so this is safe on every restart.
set -e

if [ -n "$REVENANT_DATABASE_URL" ]; then
  echo "revenant: applying migrations"
  alembic upgrade head
else
  echo "revenant: REVENANT_DATABASE_URL is not set, skipping migrations" >&2
fi

exec "$@"
