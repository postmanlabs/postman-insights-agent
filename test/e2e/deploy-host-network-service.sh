#!/usr/bin/env bash
# End-to-end check of the host-network pod security fix (INS-506 / AppSec
# SECOPS-19971 finding 7), through the production DaemonSet path (kube run
# --enable-https-capture, agent-daemonset-prod.yaml).
#
# A pod on the node's network shares that network with other pods and node
# processes, so attributing its packets or TLS plaintext to the pod would mix
# their traffic into its API. Deploys host-network-service and node-service as
# an ordinary control, and checks that the host-network pod gets neither HTTPS
# nor pcap capture while the control pod gets both.
#
# Prerequisites: docker, kubectl, and kind for a kind cluster; a Postman
# Insights API key for the backend POSTMAN_ENV names. See lib.sh for the
# settings (POSTMAN_ENV, KUBE_CONTEXT, INSIGHTS_CLUSTER_NAME).
#
# Usage:
#   export POSTMAN_ENV=BETA POSTMAN_INSIGHTS_API_KEY="$POSTMAN_API_KEY_BETA"
#   ./test/e2e/deploy-host-network-service.sh              # build images, deploy, check
#   ./test/e2e/deploy-host-network-service.sh --skip-build # reuse the images on the nodes
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

NODE_IMAGE="${NODE_IMAGE:-pia-node-service:test}"
SKIP_BUILD=false
REQUESTS=5
PCAP_PREFIX='HTTP/1.x request/response pairing: using TCP seq/ack (default), '

for arg in "$@"; do
  case "$arg" in
    --skip-build) SKIP_BUILD=true ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown arg: $arg" >&2; exit 1 ;;
  esac
done

require_backend
use_cluster

if building_images; then
  build_agent
  build_image "$REPO_ROOT/test/e2e/apps/node-service/Dockerfile.dynamic" "$NODE_IMAGE"
  load_images "$NODE_IMAGE"
fi

echo "==> node-service and host-network-service"
apply_tls_configmap
deploy_service node-service "$NODE_IMAGE" "$REPO_ROOT/test/e2e/node-service-workload-dynamic.yaml"
deploy_service host-network-service "$NODE_IMAGE" "$REPO_ROOT/test/e2e/host-network-service-workload.yaml"
wait_services node-service host-network-service

deploy_agent
# The agent attaches its uprobes once discovery finds the node process.
sleep 15

ctrl_ip=$(ip_of node-service)
host_ip=$(ip_of host-network-service)
echo "==> Sending ${REQUESTS} HTTPS requests to ${ctrl_ip}:8443 and ${host_ip}:8443 from namespace ${CLIENT_NS}"
run_client host-network-client "
  for ip in ${ctrl_ip} ${host_ip}; do
    for i in \$(seq 1 ${REQUESTS}); do
      curl -fsSk 'https://'\$ip':8443/phase5b2?from=kind&i='\$i
    done
  done"

collect_logs
fail=0
ctrl_pod=$(pod_of node-service)
host_pod=$(pod_of host-network-service)
check_at_least node-service msgs "$ctrl_pod" $((REQUESTS * 2)) # a request and a response each

# Keep the fixed-string pod checks on pcap startup lines; the line's interface
# and service ID vary before the pod name.
pcap_logs=$(grep -F -- "$PCAP_PREFIX" <<<"$LOGS") || true
check_present "node-service: pcap capture started" "pod=${ctrl_pod} [node=" "$pcap_logs"
check_absent "host-network-service: no pcap capture" "pod=${host_pod} [node=" "$pcap_logs"

check_present "host-network-service: HTTPS capture skipped" \
  "HTTPS capture is off for pod ${host_pod}: it is on the host network"
check_present "host-network-service: pcap capture skipped" \
  "no capture for pod ${host_pod}:"
check_absent "host-network-service: no HTTPS capture stats" "ebpf-stats: pod=${host_pod} "
finish_checks
echo "==> Host-network capture is skipped and ordinary-pod capture works end to end; check Postman Insights (POSTMAN_ENV=${POSTMAN_ENV}) cluster '${INSIGHTS_CLUSTER_NAME}' for the control endpoints"
