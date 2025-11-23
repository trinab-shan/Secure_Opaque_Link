#!/usr/bin/env bash
set -euo pipefail

HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-8080}"
WEB_CONCURRENCY="${WEB_CONCURRENCY:-2}"
GUNICORN_THREADS="${GUNICORN_THREADS:-2}"

# If you use an env file with secret vars, Docker run will mount it; the app reads env vars.
exec gunicorn \
  -k uvicorn.workers.UvicornWorker \
  -w "${WEB_CONCURRENCY}" \
  --threads "${GUNICORN_THREADS}" \
  --bind "0.0.0.0:${PORT}" \
  --access-logfile "-" \
  --error-logfile "-" \
  "app.main:app"
