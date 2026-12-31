# K8s AI SRE 3.1.11

## Ollama and values validation in 3.1.11

Helm validates merged settings with `values.schema.json`. Use the CPU default for
bundled Ollama or apply `-f values-gpu.yaml` last for NVIDIA CUDA. The GPU profile
requires an available GPU, a compatible host driver and NVIDIA's Kubernetes
device plugin. The agent and hook image require Linux amd64. Both Ollama
images also include arm64 builds. Runtime tests covered amd64 only.

Back up the release values and model volume before upgrading. Replace old
Ollama and hook overrides with the new repository **and** digest. Review
`helm get values` privately and merge site overrides onto the new defaults.
Using `--reuse-values` can keep an old image. The same model volume now mounts
at `/home/nonroot/.ollama`. Make sure its existing files are writable by
group 65532 or the group allocated by the platform. If the CSI driver does
not apply volume permissions, stop the writer and have the storage owner
grant access offline before upgrading. Keep the backup until model loading
is verified. The root filesystem stays read-only. Air-gapped operators must
mirror the agent, both hook references, the chosen Ollama image and models.

The optional remote collector is built separately from source. Set its image
field to your own built and verified registry reference before deployment.
The Helm release does not deploy that collector.

## Security review for 3.1.11

The [3.1.10 report](https://artifacthub.io/api/v1/packages/295d7a88-ff93-43ae-8250-9b592b24543a/3.1.10/security-report)
counted 871 package findings across 303 advisory IDs.

| Previous image | High | Medium | Low | Unknown | Total |
|---|---:|---:|---:|---:|---:|
| Agent | 0 | 0 | 0 | 0 | 0 |
| curl | 0 | 0 | 0 | 0 | 0 |
| Ollama CPU 0.32.5 | 64 | 320 | 41 | 1 | 426 |
| Ollama GPU 0.30.8 | 64 | 338 | 42 | 1 | 445 |

The replacement images are all in `docker.io/mohankrishna999/k8s-ai-agent`.
All four remain listed for scanning. The chart pins both Ollama images
and both occurrences of the curl helper by digest.

| Image | Tag | SHA-256 digest |
|---|---|---|
| Agent | `3.1.11` | `sha256:d8e8c2628e54be21a44147e1a95fa34e50467512c9e845ae6cd85a4b75f20bdd` |
| Helm hooks | `3.1.11-curl` | `sha256:1f6a7f82997b2e21c47e8b692ea617472d3c2419e5b2794a9aaf21bc89b194fd` |
| Ollama CPU | `0.40.26-ollama-cpu.1` | `sha256:5e3cb95011deabb026d93834b4f0c5cde8f55a950859fd28735430a4e7f7745c` |
| Ollama CUDA | `0.40.26-ollama-gpu.1` | `sha256:64cdb13cef1d3b48590a3966ecb088d427baf6a85272347a6d303e09a5a77d6d` |

Trivy found zero vulnerabilities in all four local images. Grype found zero
in curl and both platforms of both Ollama builds. The agent retained five
raw SQLite matches. The [digest-bound review](../security/3.1.11-cg.vex.json)
records the individual advisory evidence. The runtime regression checked the
loaded library against the patched SQLite 3.55.0 build. KSV-0125 remains
visible for a Docker Hub image reference in the embedded remote collector
manifest. It is a registry policy check. No scanner exclusions were added.

The helper uses Wolfi curl 8.24.0-r0. Its binary reports 8.24.0-DEV. The
model download, warm-up and Helm connectivity test ran with that helper.
CPU and CUDA inference used smollm2:135m on Linux amd64. CUDA ran on WSL
with NVIDIA driver access. The Kind test exercised CPU inference. Arm64
evidence covers image inventory and scans only.
