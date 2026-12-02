#!/usr/bin/env bash
# One container, two processes: the poller and the dashboard, sharing $DB_PATH (SQLite, WAL).
# If either exits, stop the other and exit non-zero so the platform restarts the whole service.
set -u
export PYTHONUNBUFFERED=1  # also set in the Dockerfile; here too in case another builder runs this

echo "start.sh: DB_PATH=${DB_PATH:-<unset, using ./scamwatch.db (lost on redeploy)>}" >&2
if [ -n "${DB_PATH:-}" ] && [ ! -d "$(dirname "$DB_PATH")" ]; then
  echo "start.sh: $(dirname "$DB_PATH") does not exist; is the volume mounted there?" >&2
  exit 1
fi

python -u -m watcher.poller &
poller=$!
gunicorn app:app --bind "0.0.0.0:${PORT:-8000}" --workers 1 --access-logfile - &
web=$!

trap 'kill $poller $web 2>/dev/null; exit 0' TERM INT
while kill -0 "$poller" 2>/dev/null && kill -0 "$web" 2>/dev/null; do
  sleep 5
done
echo "a process exited; stopping the service so it restarts" >&2
kill "$poller" "$web" 2>/dev/null
exit 1
