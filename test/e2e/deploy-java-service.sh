#!/usr/bin/env bash
# End-to-end check of Java HTTPS capture in a cluster (kind by default),
# with the agent deployed from the published eBPF DaemonSet manifest
# (test/e2e/agent).
#
# Deploys three HTTPS services: Spring Boot on Tomcat (the JDK's SSLEngine)
# and plain Netty (its OpenSSL engine), which load the Postman Insights Java
# agent through -javaagent, and the same Spring Boot service started without
# it, into which the Insights agent attaches the Java agent. Sends each HTTPS
# requests, and checks the agent's ebpf-stats lines: Java frames reached the
# kernel programs and were parsed into HTTP messages. Captures also appear in
# Postman Insights under the cluster INSIGHTS_CLUSTER_NAME (see lib.sh).
#
# Prerequisites: docker, kubectl, and kind for a kind cluster; a Postman
# Insights API key for the backend POSTMAN_ENV names. See lib.sh for the
# settings (POSTMAN_ENV, KUBE_CONTEXT, INSIGHTS_CLUSTER_NAME).
#
# Usage:
#   export POSTMAN_ENV=BETA POSTMAN_INSIGHTS_API_KEY="$POSTMAN_API_KEY_BETA"
#   ./test/e2e/deploy-java-service.sh              # build images, deploy, check
#   ./test/e2e/deploy-java-service.sh --skip-build # reuse the images on the nodes
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

JAVA_IMAGE="${JAVA_IMAGE:-pia-java-service:test}"
NETTY_IMAGE="${NETTY_IMAGE:-pia-netty-service:test}"
SERVICES="java-service netty-service java-service-attach"
SKIP_BUILD=false
REQUESTS=3 # rounds of 3 requests each
# The Java agent's log prefix, with the jar's old name and the current one.
JAVA_LOG='\[postman-insights(-java)?-agent\]'

for arg in "$@"; do
  case "$arg" in
    --skip-build) SKIP_BUILD=true ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    *) echo "unknown arg: $arg" >&2; exit 1 ;;
  esac
done

require_backend
use_cluster

if building_images; then
  build_agent
  build_image "$REPO_ROOT/test/e2e/apps/java-service/Dockerfile" "$JAVA_IMAGE"
  build_image "$REPO_ROOT/test/e2e/apps/netty-service/Dockerfile" "$NETTY_IMAGE"
  load_images "$JAVA_IMAGE" "$NETTY_IMAGE"
fi

# A fresh JVM every run, so the Insights agent attaches to it anew.
echo "==> Java service deployments"
claim_namespace "$NS"
for svc in $SERVICES; do
  image=$JAVA_IMAGE
  [[ "$svc" == netty-service ]] && image=$NETTY_IMAGE
  deploy_service "$svc" "$image"
done
# shellcheck disable=SC2086 # SERVICES is a list
wait_services $SERVICES
POD_IPS=""
for svc in $SERVICES; do
  POD_IPS="$POD_IPS $(ip_of "$svc")"
done

deploy_agent
sleep 15

# The Java agents stay dormant until the Insights agent discovers their JVMs
# and writes their control files; into java-service-attach it first attaches
# the agent.
echo "==> Waiting for the Java agents to start capturing"
for svc in $SERVICES; do
  # Discovery runs every 2 s, a JVM is attached once it has run for 5 s, and
  # the agent checks its control file every 5 s.
  capturing=false
  for _ in $(seq 1 45); do
    # Not a pipe: under pipefail, grep -q exiting at the first match could
    # fail kubectl with SIGPIPE and the check with it.
    if grep -Eq "${JAVA_LOG}"' capturing HTTPS traffic' < <(kubectl logs -n "$NS" "deployment/$svc"); then
      capturing=true
      break
    fi
    sleep 1
  done
  kubectl logs -n "$NS" "deployment/$svc" | grep -E "${JAVA_LOG}" || true
  if [[ "$capturing" != true ]]; then
    echo "ERROR: the Java agent in ${svc} did not start capturing" >&2
    explain_discovery_ttl "$svc" "$(kubectl logs -n "$AGENT_NS" -l "$AGENT_POD_SELECTOR" --tail=-1)" >&2
    exit 1
  fi
done

echo "==> Sending HTTPS requests to${POD_IPS} (port 8443) from namespace ${CLIENT_NS}"
# -f: an HTTP error fails curl, and fails the client and this script.
run_client java-client "
  for ip in ${POD_IPS}; do
    for i in \$(seq 1 ${REQUESTS}); do
      curl -fsSk https://\$ip:8443/hello?name=kind-\$i; echo
      curl -fsSk https://\$ip:8443/orders/42; echo
      curl -fsSk -X POST -H 'Content-Type: application/json' -d '{\"item\":\"book\",\"qty\":2}' https://\$ip:8443/orders; echo
    done
  done"

collect_logs
fail=0
if grep -q 'ebpf: Java HTTPS capture enabled' <<<"$LOGS"; then
  echo "  PASS  Java programs loaded"
else
  echo "  FAIL  no 'Java HTTPS capture enabled' line"
  grep -E 'Java HTTPS capture' <<<"$LOGS" || true
  fail=1
fi
services=$(($(wc -w <<<"$SERVICES"))) # arithmetic drops the padding of macOS wc
per_service=$((REQUESTS * 3 * 2)) # a request and a response per call
java_events=$(sum_node_field java_events)
want=$((services * per_service))
if [[ "${java_events:-0}" -ge "$want" ]]; then
  echo "  PASS  java_events=${java_events}"
else
  echo "  FAIL  java_events=${java_events:-none}, want at least ${want}"
  fail=1
fi
for svc in $SERVICES; do
  pod=$(pod_of "$svc")
  check_at_least "$svc" msgs "$pod" "$per_service"
  # The pod's own Java events: the data frames routed to it.
  check_at_least "$svc" java_events "$pod" "$per_service"
done

# The kernel ties each Java connection to its socket, so every message has
# its IP addresses and ports: no data frame went out without them.
# java_conn_handoffs is not checked: Tomcat unwraps records that another
# worker thread read, which it counts, and the ties stay right.
v=$(max_field java_conn_unbound)
if [[ -n "$v" && "$v" -eq 0 ]]; then
  echo "  PASS  java_conn_unbound=0"
else
  echo "  FAIL  java_conn_unbound=${v:-none}, want 0"
  fail=1
fi
v=$(max_field java_conn_handoffs)
echo "  INFO  java_conn_handoffs=${v:-none} (not checked)"

# Each service's Java agent reports itself through HEARTBEAT frames.
# PIDs are per node, so an agent is a PID and a node.
agents=$({ grep -E 'ebpf: Java agent [^ ]+ in pid [0-9]+ is active' <<<"$LOGS" | sed -E 's/.*(pid [0-9]+) is active.*(\[node=[^]]*\])$/\1 \2/' | sort -u | wc -l; } || true)
if [[ "${agents// /}" -ge "$services" ]]; then
  echo "  PASS  ${agents// /} Java agents heard from, capturing"
else
  echo "  FAIL  ${agents// /} Java agents heard from capturing, want ${services}"
  fail=1
fi

finish_checks
echo "==> Java HTTPS capture works end to end; check Postman Insights (POSTMAN_ENV=${POSTMAN_ENV}) cluster '${INSIGHTS_CLUSTER_NAME}' for the endpoints"
