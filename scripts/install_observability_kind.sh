#!/usr/bin/env bash
set -euo pipefail

PROM_RELEASE="${PROM_RELEASE:-kube-prometheus-stack}"
LOKI_RELEASE="${LOKI_RELEASE:-loki}"
TEMPO_RELEASE="${TEMPO_RELEASE:-tempo}"
METRICS_RELEASE="${METRICS_RELEASE:-metrics-server}"

PROM_NS="${PROM_NS:-monitoring}"
LOKI_NS="${LOKI_NS:-logging}"
TEMPO_NS="${TEMPO_NS:-tracing}"
METRICS_NS="${METRICS_NS:-kube-system}"

TIMEOUT="${HELM_TIMEOUT:-10m}"

require() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required command '$1' was not found on PATH" >&2
    exit 1
  fi
}

require helm
require kubectl

echo "Adding Helm repositories..."
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts --force-update
helm repo add grafana https://grafana.github.io/helm-charts --force-update
helm repo add metrics-server https://kubernetes-sigs.github.io/metrics-server/ --force-update
helm repo update

echo "Creating observability namespaces..."
kubectl create namespace "${PROM_NS}" --dry-run=client -o yaml | kubectl apply -f -
kubectl create namespace "${LOKI_NS}" --dry-run=client -o yaml | kubectl apply -f -
kubectl create namespace "${TEMPO_NS}" --dry-run=client -o yaml | kubectl apply -f -

echo "Installing ${METRICS_RELEASE} in namespace ${METRICS_NS}..."
helm upgrade --install "${METRICS_RELEASE}" metrics-server/metrics-server \
  --namespace "${METRICS_NS}" \
  --wait \
  --timeout "${TIMEOUT}" \
  --set 'args[0]=--kubelet-insecure-tls' \
  --set 'resources.requests.cpu=50m' \
  --set 'resources.requests.memory=64Mi' \
  --set 'resources.limits.memory=256Mi'

echo "Installing ${PROM_RELEASE} in namespace ${PROM_NS}..."
helm upgrade --install "${PROM_RELEASE}" prometheus-community/kube-prometheus-stack \
  --namespace "${PROM_NS}" \
  --wait \
  --timeout "${TIMEOUT}" \
  --set grafana.enabled=true \
  --set alertmanager.enabled=false \
  --set prometheusOperator.admissionWebhooks.enabled=false \
  --set prometheusOperator.tls.enabled=false \
  --set prometheus.prometheusSpec.retention=2h \
  --set prometheus.prometheusSpec.resources.requests.cpu=100m \
  --set prometheus.prometheusSpec.resources.requests.memory=512Mi \
  --set prometheus.prometheusSpec.resources.limits.memory=1Gi

echo "Installing ${LOKI_RELEASE} in namespace ${LOKI_NS}..."
helm upgrade --install "${LOKI_RELEASE}" grafana/loki \
  --namespace "${LOKI_NS}" \
  --wait \
  --timeout "${TIMEOUT}" \
  --set deploymentMode=SingleBinary \
  --set loki.auth_enabled=false \
  --set loki.commonConfig.path_prefix=/tmp/loki \
  --set loki.commonConfig.replication_factor=1 \
  --set loki.storage.type=filesystem \
  --set loki.storage.filesystem.chunks_directory=/tmp/loki/chunks \
  --set loki.storage.filesystem.rules_directory=/tmp/loki/rules \
  --set loki.containerSecurityContext.readOnlyRootFilesystem=false \
  --set singleBinary.replicas=1 \
  --set singleBinary.persistence.enabled=false \
  --set read.replicas=0 \
  --set write.replicas=0 \
  --set backend.replicas=0 \
  --set chunksCache.enabled=false \
  --set resultsCache.enabled=false \
  --set gateway.enabled=false \
  --set lokiCanary.enabled=false \
  --set test.enabled=false \
  --set monitoring.selfMonitoring.enabled=false \
  --set 'loki.schemaConfig.configs[0].from=2024-01-01' \
  --set 'loki.schemaConfig.configs[0].store=tsdb' \
  --set 'loki.schemaConfig.configs[0].object_store=filesystem' \
  --set 'loki.schemaConfig.configs[0].schema=v13' \
  --set 'loki.schemaConfig.configs[0].index.prefix=loki_index_' \
  --set 'loki.schemaConfig.configs[0].index.period=24h'

echo "Installing ${TEMPO_RELEASE} in namespace ${TEMPO_NS}..."
helm upgrade --install "${TEMPO_RELEASE}" grafana/tempo \
  --namespace "${TEMPO_NS}" \
  --wait \
  --timeout "${TIMEOUT}" \
  --set persistence.enabled=false \
  --set tempo.resources.requests.cpu=50m \
  --set tempo.resources.requests.memory=128Mi \
  --set tempo.resources.limits.memory=512Mi

echo "Observability releases:"
helm list -n "${METRICS_NS}" | grep -E "(NAME|${METRICS_RELEASE})" || true
helm list -n "${PROM_NS}"
helm list -n "${LOKI_NS}"
helm list -n "${TEMPO_NS}"
