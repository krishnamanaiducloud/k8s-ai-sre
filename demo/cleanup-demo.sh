#!/usr/bin/env bash
set -euo pipefail

SCENARIO="${1:-crashloop-app}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

exec "${ROOT_DIR}/lab.sh" cleanup "${SCENARIO}"
