#!/usr/bin/env bash
# One container, two processes: the poller and the dashboard, sharing $DB_PATH (SQLite, WAL).
# If either exits, stop the other and exit non-zero so the platform restarts the whole service.
set -u

python -m watcher.poller &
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
