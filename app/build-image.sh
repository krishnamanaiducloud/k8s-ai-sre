#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
IMAGE=${IMAGE:-k8s-ai-agent:3.1.10}
exec docker build \
  --file "$SCRIPT_DIR/Dockerfile" \
  --tag "$IMAGE" \
  "$@" \
  "$SCRIPT_DIR"
