#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Current local layout:
#   kind cluster : aiops-demo
#   namespace    : ai
#   Helm release : sre
#   app deploy   : sre-k8s-ai-sre
#   app service  : sre-k8s-ai-sre:8000
#   ollama       : sre-k8s-ai-sre-ollama:11434
#
# The React UI is served by the FastAPI app from app/static/index.html.
# Do not apply ui.yaml by default; that legacy manifest creates
# k8s-ai-agent-v2/k8s-ai-sre-ui, which is not part of the current cluster.
CLUSTER_NAME="${CLUSTER_NAME:-aiops-demo}"
NAMESPACE="${NAMESPACE:-ai}"
HELM_RELEASE="${HELM_RELEASE:-sre}"
INSTALL_MODE="${INSTALL_MODE:-helm}" # helm | legacy
IMAGE="${IMAGE:-k8s-ai-agent:3.1.10}"
APP_DEPLOYMENT="${APP_DEPLOYMENT:-sre-k8s-ai-sre}"
APP_SERVICE="${APP_SERVICE:-sre-k8s-ai-sre}"
APP_SERVICE_PORT="${APP_SERVICE_PORT:-8000}"
OLLAMA_DEPLOYMENT="${OLLAMA_DEPLOYMENT:-sre-k8s-ai-sre-ollama}"
LOCAL_PORT="${LOCAL_PORT:-8800}"

BUILD_IMAGE="${BUILD_IMAGE:-true}"
LOAD_IMAGE="${LOAD_IMAGE:-true}"
APPLY_OLLAMA="${APPLY_OLLAMA:-true}"
CLEAN_LEGACY_UI="${CLEAN_LEGACY_UI:-true}"
START_PORT_FORWARD="${START_PORT_FORWARD:-false}"
PULL_FIRST="${PULL_FIRST:-false}"

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing required command: $1" >&2
    exit 1
  }
}

log() {
  printf '\n==> %s\n' "$*"
}

need_cmd docker
need_cmd kind
need_cmd kubectl
if [[ "$INSTALL_MODE" == "helm" ]]; then
  need_cmd helm
fi

if [[ "$NAMESPACE" != "ai" ]]; then
  echo "This local manifest set hard-codes namespace 'ai'. NAMESPACE=$NAMESPACE is not supported by clean.sh." >&2
  exit 1
fi

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  echo "Kind cluster '$CLUSTER_NAME' was not found." >&2
  echo "Create it first, for example: kind create cluster --name $CLUSTER_NAME --config kind-cluster.yaml" >&2
  exit 1
fi

kubectl config use-context "kind-${CLUSTER_NAME}" >/dev/null

if [[ "$PULL_FIRST" == "true" ]]; then
  log "Pulling origin/main"
  git pull origin main
fi

log "Ensuring namespace $NAMESPACE exists"
kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 || kubectl create namespace "$NAMESPACE"

log "Removing old $IMAGE from kind nodes, if present"
mapfile -t KIND_NODES < <(kind get nodes --name "$CLUSTER_NAME")
for node in "${KIND_NODES[@]}"; do
  if docker ps -a --format '{{.Names}}' | grep -qx "$node"; then
    docker exec "$node" sh -lc \
      "ctr -n k8s.io images ls -q | grep -E '(^|/)k8s-ai-agent(:|@)' | xargs -r ctr -n k8s.io images rm" \
      || true
  fi
done

if [[ "$BUILD_IMAGE" == "true" ]]; then
  log "Building $IMAGE from ./app"
  docker build -t "$IMAGE" ./app
fi

if [[ "$LOAD_IMAGE" == "true" ]]; then
  log "Loading $IMAGE into kind cluster $CLUSTER_NAME"
  kind load docker-image "$IMAGE" --name "$CLUSTER_NAME"
fi

if [[ "$INSTALL_MODE" == "helm" ]]; then
  log "Installing/upgrading Helm release $HELM_RELEASE"
  helm upgrade --install "$HELM_RELEASE" "$SCRIPT_DIR/chart/k8s-ai-sre" \
    -n "$NAMESPACE" --create-namespace \
    -f "$SCRIPT_DIR/chart/k8s-ai-sre/values-kind.yaml"
else
  log "Applying legacy RBAC and app manifests"
  echo "Raw manifests are for development/debugging; Helm is the supported pilot path." >&2
  kubectl apply -f app/rbac.yaml

  if [[ "$APPLY_OLLAMA" == "true" ]]; then
    kubectl apply -f ollama.yaml
  fi

  kubectl apply -f app/api-deployment.yaml
  APP_DEPLOYMENT="${LEGACY_APP_DEPLOYMENT:-k8s-ai-agent}"
  APP_SERVICE="${LEGACY_APP_SERVICE:-k8s-ai-agent}"
  OLLAMA_DEPLOYMENT="${LEGACY_OLLAMA_DEPLOYMENT:-ollama}"
fi

if [[ "$CLEAN_LEGACY_UI" == "true" ]]; then
  log "Removing legacy split UI resources if they exist"
  kubectl delete deployment/k8s-ai-agent-v2 service/k8s-ai-sre-ui \
    -n "$NAMESPACE" --ignore-not-found=true
fi

if [[ "$APPLY_OLLAMA" == "true" ]]; then
  log "Waiting for $OLLAMA_DEPLOYMENT"
  kubectl rollout status "deployment/${OLLAMA_DEPLOYMENT}" -n "$NAMESPACE" --timeout=600s
fi

log "Restarting $APP_DEPLOYMENT to pick up $IMAGE"
kubectl rollout restart "deployment/${APP_DEPLOYMENT}" -n "$NAMESPACE"
kubectl rollout status "deployment/${APP_DEPLOYMENT}" -n "$NAMESPACE" --timeout=300s

log "Verifying service and health endpoint"
kubectl get deployment "$APP_DEPLOYMENT" -n "$NAMESPACE"
kubectl get service "$APP_SERVICE" -n "$NAMESPACE"
kubectl exec "deployment/${APP_DEPLOYMENT}" -n "$NAMESPACE" -- \
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:${APP_SERVICE_PORT}/api/health', timeout=10).read().decode())"

if [[ "$START_PORT_FORWARD" == "true" ]]; then
  log "Starting port-forward on localhost:$LOCAL_PORT"
  pkill -f "kubectl.*port-forward.*svc/${APP_SERVICE}.*${LOCAL_PORT}:${APP_SERVICE_PORT}" 2>/dev/null || true
  nohup kubectl -n "$NAMESPACE" port-forward "svc/${APP_SERVICE}" "${LOCAL_PORT}:${APP_SERVICE_PORT}" \
    >"${TMPDIR:-/tmp}/k8s-ai-agent-port-forward.log" 2>&1 &
  echo "Port-forward PID: $!"
fi

cat <<EOF

Done.
Cluster:   $CLUSTER_NAME
Namespace: $NAMESPACE
Deploy:    $APP_DEPLOYMENT
Service:   $APP_SERVICE:$APP_SERVICE_PORT

Open the UI with:
  kubectl -n $NAMESPACE port-forward svc/$APP_SERVICE $LOCAL_PORT:$APP_SERVICE_PORT
  http://localhost:$LOCAL_PORT/ui

Or run with START_PORT_FORWARD=true to start that tunnel automatically.
EOF
