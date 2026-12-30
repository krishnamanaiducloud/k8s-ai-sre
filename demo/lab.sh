#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAMESPACE="${DEMO_NAMESPACE:-ai-demo}"

SCENARIOS=(
  crashloop-app
  oomkill-app
  imagepullbackoff-app
  bad-readiness-probe
  bad-liveness-probe
  pending-insufficient-cpu
  pvc-pending
  service-selector-mismatch
  configmap-missing
  secret-missing
  hpa-not-scaling
  argocd-bad-rollout
  fluent-bit-buffering
)

usage() {
  cat <<'USAGE'
Usage:
  demo/lab.sh list
  demo/lab.sh deploy <scenario|all>
  demo/lab.sh cleanup <scenario|all>
  demo/lab.sh status

Examples:
  demo/lab.sh deploy crashloop-app
  demo/lab.sh deploy all
  demo/lab.sh cleanup all
USAGE
}

has_scenario() {
  local wanted="$1"
  local scenario
  for scenario in "${SCENARIOS[@]}"; do
    [[ "${scenario}" == "${wanted}" ]] && return 0
  done
  return 1
}

manifest_files() {
  local scenario="$1"
  find "${ROOT_DIR}/${scenario}" -maxdepth 1 -type f \( -name '*.yaml' -o -name '*.yml' \) ! -name 'namespace.yaml' | sort
}

ensure_namespace() {
  kubectl apply -f "${ROOT_DIR}/namespace.yaml"
}

argocd_available() {
  kubectl get crd applications.argoproj.io >/dev/null 2>&1
}

deploy_one() {
  local scenario="$1"
  if ! has_scenario "${scenario}"; then
    echo "Unknown scenario: ${scenario}" >&2
    usage
    return 2
  fi

  if [[ "${scenario}" == "argocd-bad-rollout" ]] && ! argocd_available; then
    echo "SKIP argocd-bad-rollout: ArgoCD Application CRD not found"
    return 0
  fi

  ensure_namespace
  mapfile -t files < <(manifest_files "${scenario}")
  if [[ "${#files[@]}" -eq 0 ]]; then
    echo "No manifests found for ${scenario}" >&2
    return 1
  fi
  local file
  for file in "${files[@]}"; do
    kubectl apply -f "${file}"
  done
  echo "Deployed demo scenario: ${scenario}"
}

cleanup_one() {
  local scenario="$1"
  if ! has_scenario "${scenario}"; then
    echo "Unknown scenario: ${scenario}" >&2
    usage
    return 2
  fi
  if [[ "${scenario}" == "argocd-bad-rollout" ]] && ! argocd_available; then
    echo "SKIP argocd-bad-rollout cleanup: ArgoCD Application CRD not found"
    return 0
  fi
  mapfile -t files < <(manifest_files "${scenario}")
  if [[ "${#files[@]}" -eq 0 ]]; then
    return 0
  fi
  local file
  for file in "${files[@]}"; do
    kubectl delete -f "${file}" --ignore-not-found=true
  done
  echo "Cleaned demo scenario: ${scenario}"
}

deploy_all() {
  local scenario
  for scenario in "${SCENARIOS[@]}"; do
    deploy_one "${scenario}"
  done
}

cleanup_all() {
  local scenario
  for scenario in "${SCENARIOS[@]}"; do
    cleanup_one "${scenario}"
  done
  kubectl delete namespace "${NAMESPACE}" --ignore-not-found=true
}

status() {
  kubectl -n "${NAMESPACE}" get deploy,pod,svc,pvc,hpa,cm,secret --show-labels || true
  kubectl -n "${NAMESPACE}" get events --sort-by=.lastTimestamp | tail -30 || true
}

cmd="${1:-}"
target="${2:-crashloop-app}"

case "${cmd}" in
  list)
    printf '%s\n' "${SCENARIOS[@]}"
    ;;
  deploy)
    if [[ "${target}" == "all" ]]; then
      deploy_all
    else
      deploy_one "${target}"
    fi
    ;;
  cleanup)
    if [[ "${target}" == "all" ]]; then
      cleanup_all
    else
      cleanup_one "${target}"
    fi
    ;;
  status)
    status
    ;;
  *)
    usage
    exit 2
    ;;
esac
