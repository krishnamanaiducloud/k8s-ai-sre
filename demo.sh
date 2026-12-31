#!/usr/bin/env bash
# =============================================================================
# K8s AI SRE — Demo launcher
# Works in: WSL + kind, bare-metal k8s, kubeadm, minikube, k3s
#
# Usage:
#   ./demo.sh           # start port-forwards for both UIs
#   ./demo.sh stop      # kill all port-forwards
#   ./demo.sh status    # show which ports are active
#   ./demo.sh apply     # Helm install/upgrade into namespace ai
#   ./demo.sh legacy-apply # dev/debug raw manifest install
#   ./demo.sh build     # build + load the agent image into kind
# =============================================================================

set -euo pipefail

NAMESPACE="ai"
KIND_CLUSTER_NAME="${KIND_CLUSTER_NAME:-aiops-demo}"
HELM_RELEASE="${HELM_RELEASE:-sre}"
AGENT_SVC="${AGENT_SVC:-sre-k8s-ai-sre}"
AGENT_LABEL="${AGENT_LABEL:-app.kubernetes.io/name=k8s-ai-sre}"
CUSTOM_UI_SVC="${CUSTOM_UI_SVC:-$AGENT_SVC}"
OPENWEBUI_SVC="open-webui"

AGENT_LOCAL_PORT=8000       # AI API / Custom UI backend
CUSTOM_UI_LOCAL_PORT=8800   # Custom React SPA  → http://localhost:8800/ui
OPENWEBUI_LOCAL_PORT=8083   # Open WebUI        → http://localhost:8083

PF_PID_DIR="/tmp/k8s-ai-demo-pids"

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${CYAN}[INFO]${NC}  $*"; }
success() { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; }
header()  { echo -e "\n${BOLD}${BLUE}$*${NC}"; }

# ── Helpers ───────────────────────────────────────────────────────────────────
check_kubectl() {
  if ! command -v kubectl &>/dev/null; then
    error "kubectl not found. Install it or add to PATH."
    exit 1
  fi
  if ! kubectl cluster-info &>/dev/null; then
    error "Cannot reach cluster. Check kubeconfig."
    exit 1
  fi
}

wait_for_pod() {
  local label="$1"
  local timeout="${2:-120}"
  info "Waiting for pod ${label} to be ready (timeout ${timeout}s)..."
  if kubectl wait pod -n "$NAMESPACE" -l "$label" \
    --for=condition=Ready --timeout="${timeout}s" 2>/dev/null; then
    success "Pod ${label} ready"
  else
    warn "Pod ${label} not ready within ${timeout}s — continuing anyway"
  fi
}

port_forward_bg() {
  local svc="$1" local_port="$2" remote_port="$3" label="$4"
  mkdir -p "$PF_PID_DIR"
  local pid_file="${PF_PID_DIR}/${svc}-${local_port}.pid"

  # Kill existing if running
  if [[ -f "$pid_file" ]]; then
    local old_pid
    old_pid=$(cat "$pid_file")
    kill "$old_pid" 2>/dev/null || true
    rm -f "$pid_file"
  fi

  kubectl port-forward "svc/${svc}" -n "$NAMESPACE" \
    "${local_port}:${remote_port}" \
    --address 0.0.0.0 \
    &>"/tmp/k8s-ai-pf-${svc}.log" &

  local pid=$!
  echo "$pid" > "$pid_file"
  sleep 1

  if kill -0 "$pid" 2>/dev/null; then
    success "${label}  pid=${pid}  → http://localhost:${local_port}"
  else
    warn "${label} port-forward failed. Check /tmp/k8s-ai-pf-${svc}.log"
  fi
}

# ── Commands ──────────────────────────────────────────────────────────────────
cmd_start() {
  header "K8s AI SRE — Starting Demo Port-Forwards"
  check_kubectl

  # Wait for deployments to be ready
  wait_for_pod "$AGENT_LABEL" 120
  if kubectl get svc "$OPENWEBUI_SVC" -n "$NAMESPACE" &>/dev/null; then
    wait_for_pod "app=open-webui" 90
  else
    warn "Open WebUI service not found; skipping optional Open WebUI port-forward"
  fi

  echo ""
  info "Starting port-forwards..."

  # Custom SRE UI (served by FastAPI at /ui)
  port_forward_bg "$CUSTOM_UI_SVC"  "$CUSTOM_UI_LOCAL_PORT"  8000 \
    "Custom SRE UI  "

  # Open WebUI
  if kubectl get svc "$OPENWEBUI_SVC" -n "$NAMESPACE" &>/dev/null; then
    port_forward_bg "$OPENWEBUI_SVC"  "$OPENWEBUI_LOCAL_PORT"  8080 \
      "Open WebUI     "
  fi

  # AI Agent API (for direct API testing)
  port_forward_bg "$AGENT_SVC"      "$AGENT_LOCAL_PORT"       8000 \
    "AI Agent API   "

  echo ""
  echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
  echo -e "${BOLD}  DEMO READY${NC}"
  echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
  echo ""
  echo -e "  ${GREEN}Custom SRE UI${NC}  →  ${BOLD}http://localhost:${CUSTOM_UI_LOCAL_PORT}/ui${NC}"
  echo -e "     Chat · Problems · Synthetic · Logs · Traces · Security"
  echo -e "     Maintenance · Status"
  echo ""
  echo -e "  ${YELLOW}Open WebUI${NC}     →  ${BOLD}http://localhost:${OPENWEBUI_LOCAL_PORT}${NC}"
  echo -e "     Standard chat interface (Ollama-compatible)"
  echo ""
  echo -e "  ${BLUE}AI API${NC}         →  ${BOLD}http://localhost:${AGENT_LOCAL_PORT}/docs${NC}"
  echo -e "     OpenAPI docs for all endpoints"
  echo ""
  echo -e "  ${RED}Stop:${NC}  ./demo.sh stop"
  echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

cmd_stop() {
  header "Stopping port-forwards..."
  if [[ -d "$PF_PID_DIR" ]]; then
    for pid_file in "$PF_PID_DIR"/*.pid; do
      [[ -f "$pid_file" ]] || continue
      pid=$(cat "$pid_file")
      svc=$(basename "$pid_file" .pid)
      if kill "$pid" 2>/dev/null; then
        success "Stopped ${svc} (pid=${pid})"
      else
        warn "${svc} was not running"
      fi
      rm -f "$pid_file"
    done
  fi
  # Fallback: kill any stray kubectl port-forward processes
  pkill -f "kubectl port-forward.*${NAMESPACE}" 2>/dev/null || true
  success "All port-forwards stopped."
}

cmd_status() {
  header "Port-Forward Status"
  if [[ ! -d "$PF_PID_DIR" ]] || [[ -z "$(ls -A $PF_PID_DIR 2>/dev/null)" ]]; then
    warn "No port-forwards tracked. Run ./demo.sh to start."
    return
  fi
  for pid_file in "$PF_PID_DIR"/*.pid; do
    [[ -f "$pid_file" ]] || continue
    pid=$(cat "$pid_file")
    svc=$(basename "$pid_file" .pid)
    if kill -0 "$pid" 2>/dev/null; then
      success "${svc}  pid=${pid}  RUNNING"
    else
      error  "${svc}  pid=${pid}  STOPPED"
    fi
  done
  echo ""
  echo -e "  Custom SRE UI : http://localhost:${CUSTOM_UI_LOCAL_PORT}/ui"
  echo -e "  Open WebUI    : http://localhost:${OPENWEBUI_LOCAL_PORT}"
  echo -e "  AI Agent API  : http://localhost:${AGENT_LOCAL_PORT}/docs"
}

cmd_apply() {
  header "Installing K8s AI SRE with Helm..."
  check_kubectl
  if ! command -v helm &>/dev/null; then
    error "helm not found. Install Helm or use ./demo.sh legacy-apply for raw dev manifests."
    exit 1
  fi
  helm upgrade --install "$HELM_RELEASE" "$(dirname "$0")/chart/k8s-ai-sre" \
    -n "$NAMESPACE" --create-namespace \
    -f "$(dirname "$0")/chart/k8s-ai-sre/values-kind.yaml"
  success "Helm release '${HELM_RELEASE}' installed."
  echo ""
  wait_for_pod "$AGENT_LABEL" 180
  echo ""
  info "Run ./demo.sh to start port-forwards or open http://localhost:8800/ui when using kind-cluster.yaml."
}

cmd_legacy_apply() {
  header "Applying legacy raw manifests to cluster..."
  check_kubectl
  warn "Raw manifests are for development/debugging. Helm is the supported pilot install path."
  kubectl apply -f "$(dirname "$0")/app/rbac.yaml"
  kubectl apply -f "$(dirname "$0")/app/api-deployment.yaml"
  kubectl apply -f "$(dirname "$0")/openwebui.yaml"
  kubectl apply -f "$(dirname "$0")/ui.yaml"
  success "Legacy manifests applied."
  echo ""
  info "Waiting for pods..."
  wait_for_pod "app=k8s-ai-agent" 180
  wait_for_pod "app=open-webui"   120
  echo ""
  info "Run ./demo.sh to start port-forwards."
}

cmd_build() {
  header "Building + loading agent image into kind..."
  if ! command -v kind &>/dev/null; then
    error "kind not found."
    exit 1
  fi
  info "Building image k8s-ai-agent:3.1.11..."
  IMAGE=k8s-ai-agent:3.1.11 sh "$(dirname "$0")/app/build-image.sh"
  info "Loading into kind cluster '${KIND_CLUSTER_NAME}'..."
  kind load docker-image k8s-ai-agent:3.1.11 --name "$KIND_CLUSTER_NAME"
  success "Image loaded. Run ./demo.sh apply to deploy."
}

# ── Entry point ───────────────────────────────────────────────────────────────
CMD="${1:-start}"
case "$CMD" in
  start|"")  cmd_start  ;;
  stop)      cmd_stop   ;;
  status)    cmd_status ;;
  apply)     cmd_apply  ;;
  legacy-apply) cmd_legacy_apply ;;
  build)     cmd_build  ;;
  *)
    echo "Usage: $0 [start|stop|status|apply|legacy-apply|build]"
    exit 1
    ;;
esac
