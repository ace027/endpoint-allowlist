#!/bin/sh
# Starts a throwaway PostgreSQL for the tests and prints its address.
# Usage: export DATABASE_URL=$(scripts/test-db.sh start)
#        scripts/test-db.sh stop
set -eu
dir=${TEST_DB_DIR:-/tmp/allowlist-test-db}
port=${TEST_DB_PORT:-54329}
bin=$(ls -d /usr/lib/postgresql/*/bin | sort -V | tail -1)
# PostgreSQL refuses to run as root.
run() { if [ "$(id -u)" = 0 ]; then runuser -u postgres -- "$@"; else "$@"; fi; }
case ${1:-} in
start)
  if ! run "$bin/pg_ctl" -D "$dir" status >/dev/null 2>&1; then
    [ -d "$dir" ] || run "$bin/initdb" -D "$dir" -U postgres -A trust >/dev/null
    run "$bin/pg_ctl" -D "$dir" -l "$dir/log" -w \
      -o "-p $port -c listen_addresses=127.0.0.1 -c unix_socket_directories=$dir -c max_connections=300" start >/dev/null
  fi
  echo "postgres://postgres@127.0.0.1:$port/postgres"
  ;;
stop) run "$bin/pg_ctl" -D "$dir" -m fast stop >/dev/null ;;
*) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
