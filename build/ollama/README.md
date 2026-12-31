# Rebuild the CPU and NVIDIA images

Use Python 3.14 or newer and a BuildKit builder that supports both targets.
Run from the repository root. The preparation script verifies the published
[Ollama release](https://github.com/ollama/ollama/releases/tag/v0.40.26)
archives and license before extraction into a new directory.

```sh
set -eu
work=$(mktemp -d)
for arch in amd64 arm64
do
  file="ollama-linux-$arch.tar.zst"
  curl -fLsS "https://github.com/ollama/ollama/releases/download/v0.40.26/$file" -o "$work/$file"
done
curl -fLsS https://raw.githubusercontent.com/ollama/ollama/v0.40.26/LICENSE -o "$work/OLLAMA_LICENSE"
python3.14 build/ollama/prepare.py "$work" "$work/context"
for target in cpu gpu
do
  docker buildx build --platform linux/amd64,linux/arm64 --provenance=false --load \
    -f build/ollama/Dockerfile --target "$target" \
    -t "local/ollama:0.40.26-$target" "$work/context"
done
```

Multi-platform load requires the containerd image store. The CPU target
contains the Ollama executable, server and CPU libraries on a pinned
Chainguard glibc runtime. The GPU target adds the CUDA 12 and 13 libraries
from the same archives. Neither includes Vulkan or ROCm. The host supplies
the NVIDIA driver. The Ollama license is installed under
`/usr/share/licenses/ollama`. Third-party CUDA components remain subject
to their NVIDIA license terms. Review those terms before redistribution.
Models are separate downloads with their own licenses.

Run as UID 65532 with a read-only root, writable `/tmp` and a writable
`/home/nonroot/.ollama`. Check a real generation and verify GPU memory use
through `/api/ps` on CUDA hosts. A successful HTTP response alone can also
come from CPU fallback. Scan the exact manifests for both architectures
and verify the index digests before updating the chart.
