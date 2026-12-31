# K8s AI SRE security reviews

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
raw SQLite matches. The [digest-bound review](security/3.1.11-cg.vex.json)
records the individual advisory evidence. The runtime regression checked the
loaded library against the patched SQLite 3.55.0 build. KSV-0125 remains
visible for a Docker Hub image reference in the embedded remote collector
manifest. It is a registry policy check. No scanner exclusions were added.

In the chart scan, KSV-0014 identified the writable agent filesystem in
the previous defaults. The agent now uses a read-only root and writable
scratch mounts. KSV-0109 and KSV-01010 match configuration names for
model token counts, budgets, rate limits, timeouts and access switches.
The default values contain no credentials. Keep credentials in Secrets.
KSV-0020 and KSV-0021 concern numeric identity policy. This patch keeps
the existing non-root UID and platform-specific group assignment for
compatibility with previously written volumes. KSV-0125 concerns the
publisher's Docker Hub namespace. These checks remain enabled.

The helper uses Wolfi curl 8.24.0-r0. Its binary reports 8.24.0-DEV. The
model download, warm-up and Helm connectivity test ran with that helper.
CPU and CUDA inference used smollm2:135m on Linux amd64. CUDA ran on WSL
with NVIDIA driver access. The Kind test exercised CPU inference. Arm64
evidence covers image inventory and scans only.

## AI SRE 3.1.10 security review (cg)

Image ID `sha256:3ece3eb94b106c7ca3d3492208f76e40b6830b82b0a0756bc40e4031abbdff61` captured 2026-12-30T23:06:26.640319+00:00.

The [assessment](security/3.1.10-cg.vex.json) binds each advisory to this local image ID and the five report hashes. The registry manifest digest is recorded separately at publication.

Trivy 0.77.0 DB 2026-12-29T19:07:49.010187878Z. Grype 0.124.0 DB 2026-12-30T06:20:26Z. Raw findings in direct, SBOM and all-layer order [5, 5, 5]. Raw reports are retained with the release evidence. File hashes are in the adjacent assessment JSON.

Automated release evidence review, December 30, 2026. Recheck by January 28, 2027. This is not a human attestation. A BLOCKED row prevents release. Counts are per package and advisory. {'FIXED': 33, 'NOT AFFECTED': 5, 'MITIGATED': 0, 'BLOCKED': 0}

The Python range and file checks use PSF records and upstream files. The SQLite build verifies patch hashes, a composed source checksum, ABI and compile options. Runtime tests check FTS, integrity, persistence and extension absence. The shared fix for 154740 and 154742 is linked in both CNA records.

| Advisory | Package/version | Severity | Fixed version | Applicable? | Evidence | Action | Status |
|---|---|---|---|---|---|---|---|
| [CVE-2026-152923](https://github.com/sqlite/sqlite/commit/3504ed01978e059f6cdc1610d91e6ce77b59cd2b) | sqlite-libs 3.55.0-r0 | Medium | upstream commit | no | Prevent an fts5 cursor that is already at EOF from being  passed to an auxiliary function.  Upstream patch SHA256 4830e2ce627094be922e9f6ecb76eebd2bfa0cd7b380bb9082512959c3e95cce. Loaded library SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-154739](https://github.com/sqlite/sqlite/commit/2f98790dd224128726c92a5771334d50fbab5f3a) | sqlite-libs 3.55.0-r0 | High | upstream commit | no | Address another heap buffer overflow in fts5.  Upstream patch SHA256 0a0e696633ed80f934a94b218636d4f70d02eb590c64a2601f0621007e4aa126. Loaded library SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-154740](https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e) | sqlite-libs 3.55.0-r0 | High | upstream commit | no | Fix a buffer overflow in fts5 when merging prefix indexes.   Upstream patch SHA256 104d79ae121b5c9736413ecf684a8fbcd7ac81f7969617983434aeb9f69cc1c0. Loaded library SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-154741](https://github.com/sqlite/sqlite/commit/028c36f0c9d947aae67fe00aa37b7464c6596d7a) | sqlite-libs 3.55.0-r0 | Medium | upstream commit | no | Use sqlite3_result_pointer() and sqlite3_value_pointer() to  pass cursor pointers to fts5 auxiliary  Upstream patch SHA256 e3b32a94be1f904b073bf45bd0dbac19dab23658bd010dc464d67e19dced9efb. Loaded library SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-154742](https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e) | sqlite-libs 3.55.0-r0 | Medium | upstream commit | no | Fix a buffer overflow in fts5 when merging prefix indexes.   Upstream patch SHA256 104d79ae121b5c9736413ecf684a8fbcd7ac81f7969617983434aeb9f69cc1c0. Loaded library SHA256 3a68bb02888b8e33a5b09558f7df49247b5c04d8e69b11db83ba760f10fc026b. | Retest library after any base or patch change | NOT AFFECTED |
| [CVE-2026-19552](https://cveawg.mitre.org/api/cve/CVE-2026-19552) | python 3.15.3 | Negligible | 3.15.4 | no | Previously reported package/version absent from current findings in all four reports. Original CPython assessment retained in 3.1.10-alpine.vex.json. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-115791](https://cveawg.mitre.org/api/cve/CVE-2026-115791) | python 3.15.3 | Medium | 3.15.3 | no | Previously reported package/version absent from current findings in all four reports. Original CPython assessment retained in 3.1.10-alpine.vex.json. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-103995](https://cveawg.mitre.org/api/cve/CVE-2026-103995) | python 3.15.3 | Low | 3.15.3 | no | Previously reported package/version absent from current findings in all four reports. Original CPython assessment retained in 3.1.10-alpine.vex.json. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156331](https://cveawg.mitre.org/api/cve/CVE-2026-156331) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156333](https://cveawg.mitre.org/api/cve/CVE-2026-156333) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156330](https://cveawg.mitre.org/api/cve/CVE-2026-156330) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-16052](https://cveawg.mitre.org/api/cve/CVE-2026-16052) | python 3.15.3 | Low | 3.15.3 | no | Previously reported package/version absent from current findings in all four reports. Original CPython assessment retained in 3.1.10-alpine.vex.json. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-116566](https://cveawg.mitre.org/api/cve/CVE-2026-116566) | python 3.15.3 | Medium | 3.15.3 | no | Previously reported package/version absent from current findings in all four reports. Original CPython assessment retained in 3.1.10-alpine.vex.json. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156327](https://cveawg.mitre.org/api/cve/CVE-2026-156327) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156335](https://cveawg.mitre.org/api/cve/CVE-2026-156335) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156334](https://cveawg.mitre.org/api/cve/CVE-2026-156334) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156332](https://cveawg.mitre.org/api/cve/CVE-2026-156332) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156329](https://cveawg.mitre.org/api/cve/CVE-2026-156329) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-156328](https://cveawg.mitre.org/api/cve/CVE-2026-156328) | sqlite-libs 3.54.1-r2 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-115559](https://cveawg.mitre.org/api/cve/CVE-2026-115559) | python 3.15.3 | Medium | 3.15.3 | no | Previously reported package/version absent from current findings in all four reports. Original CPython assessment retained in 3.1.10-alpine.vex.json. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-120664](https://cveawg.mitre.org/api/cve/CVE-2026-120664) | libssl3 3.5.10-r0 | High | 4.0.5 | no | Previously reported package/version absent from current findings in all four reports. Python TLS reports OpenSSL 4.0.5 29 Dec 2026. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-120664](https://cveawg.mitre.org/api/cve/CVE-2026-120664) | libcrypto3 3.5.10-r0 | High | 4.0.5 | no | Previously reported package/version absent from current findings in all four reports. Python TLS reports OpenSSL 4.0.5 29 Dec 2026. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-147483](https://cveawg.mitre.org/api/cve/CVE-2026-147483) | python 3.15.3 | Medium | 3.15.4 | no | Previously reported package/version absent from current findings in all four reports. Original CPython assessment retained in 3.1.10-alpine.vex.json. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-107784](https://cveawg.mitre.org/api/cve/CVE-2026-107784) | python 3.15.3 | Medium | 3.15.3 | no | Previously reported package/version absent from current findings in all four reports. Original CPython assessment retained in 3.1.10-alpine.vex.json. | Removed or replaced affected runtime component | FIXED |
| [GHSA-g3pw-h497-xqr9](https://github.com/advisories/GHSA-g3pw-h497-xqr9) | go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.47.0 | Medium | 1.48.0 | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [GHSA-fjhj-hvgg-j937](https://github.com/advisories/GHSA-fjhj-hvgg-j937) | go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.47.0 | Medium | 1.48.0 | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [GHSA-49pp-h3pg-v763](https://github.com/advisories/GHSA-49pp-h3pg-v763) | go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.47.0 | Medium | 1.48.0 | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [GHSA-49pp-h3pg-v763](https://github.com/advisories/GHSA-49pp-h3pg-v763) | go.opentelemetry.io/otel/exporters/otlp/otlptrace v1.47.0 | Medium | 1.48.0 | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [GHSA-g3pw-h497-xqr9](https://github.com/advisories/GHSA-g3pw-h497-xqr9) | go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc v1.47.0 | Medium | 1.48.0 | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [GHSA-fjhj-hvgg-j937](https://github.com/advisories/GHSA-fjhj-hvgg-j937) | go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc v1.47.0 | Medium | 1.48.0 | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [GHSA-49pp-h3pg-v763](https://github.com/advisories/GHSA-49pp-h3pg-v763) | go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc v1.47.0 | Medium | 1.48.0 | no | Previously reported package/version absent from current findings in all four reports. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-157325](https://cveawg.mitre.org/api/cve/CVE-2026-157325) | ssl_client 1.38.0-r13 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. Shell and applets absent in runtime checks. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-157325](https://cveawg.mitre.org/api/cve/CVE-2026-157325) | busybox-binsh 1.38.0-r13 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. Shell and applets absent in runtime checks. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-157325](https://cveawg.mitre.org/api/cve/CVE-2026-157325) | busybox 1.38.0-r13 | Medium | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. Shell and applets absent in runtime checks. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-157324](https://cveawg.mitre.org/api/cve/CVE-2026-157324) | ssl_client 1.38.0-r13 | High | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. Shell and applets absent in runtime checks. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-157324](https://cveawg.mitre.org/api/cve/CVE-2026-157324) | busybox-binsh 1.38.0-r13 | High | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. Shell and applets absent in runtime checks. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-157324](https://cveawg.mitre.org/api/cve/CVE-2026-157324) | busybox 1.38.0-r13 | High | removed or replaced | no | Previously reported package/version absent from current findings in all four reports. Shell and applets absent in runtime checks. | Removed or replaced affected runtime component | FIXED |
| [CVE-2026-63308](https://cveawg.mitre.org/api/cve/CVE-2026-63308) | helm.sh/helm/v4 v4.2.4 | Medium | 4.3.3 | no | Helm CLI rebuilt from 4.3.3 and no current match. | Rebuilt Helm CLI | FIXED |


## Packaged remote-agent template

The production image contains an optional deployment template. Its pod runs as a non-root user with the runtime default seccomp profile, drops all capabilities and cannot escalate privileges. Health files use a small temporary volume. The root filesystem is read-only. The image supplies the default log level.

Trivy found no secrets and retained one unsuppressed Medium configuration warning, KSV-0125. The optional helper image uses the maintainer’s Docker Hub namespace, outside the scanner’s default trusted registries. The main chart does not deploy that helper. Before installing a remote agent, supply an independently reviewed image from an approved registry and pin it by digest. The core image review does not attest to a remote-agent image.
