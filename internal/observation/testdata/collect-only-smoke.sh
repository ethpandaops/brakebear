#!/bin/sh
# Run ONLY in a disposable Linux container with NET_ADMIN, iproute2 and /brakebear.
# No host network, host PID namespace or Docker socket is needed.
set -eu
ip link add bbreadonly type dummy
ip link set bbreadonly up
tc qdisc add dev bbreadonly root handle 1: htb default 1
tc class add dev bbreadonly parent 1: classid 1:1 htb rate 10mbit
before=$(tc -j qdisc show dev bbreadonly)
cat >/tmp/observe.yaml <<'YAML'
log_level: info
observation:
  enabled: true
  collect_only: true
  host_id: lifecycle-fixture
  network: fixture
  instrumentation_revision: fixture
  host_namespace: /proc/1/ns/net
  host_interfaces: [bbreadonly]
  metrics_address: 127.0.0.1:9106
YAML
# No Docker daemon: observation discovery must fail without triggering shaping
# initialization, recovery or shutdown cleanup.
export DOCKER_HOST=unix:///tmp/absent-docker.sock
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://127.0.0.1:4318/v1/logs
/brakebear --config /tmp/observe.yaml run >/tmp/observe.log 2>&1 &
pid=$!
sleep 1
kill -TERM "$pid"
wait "$pid"
after=$(tc -j qdisc show dev bbreadonly)
[ "$before" = "$after" ]
printf '%s\n' 'Collect-only startup, discovery failure and shutdown preserved existing shaping.'
