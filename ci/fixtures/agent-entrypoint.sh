#!/bin/sh
set -eu
/var/ossec/bin/wazuh-control start
tail -F /var/ossec/logs/ossec.log &
tail_pid=$!
stop() {
  /var/ossec/bin/wazuh-control stop
  kill "$tail_pid" 2>/dev/null || true
}
trap stop INT TERM
wait "$tail_pid"
