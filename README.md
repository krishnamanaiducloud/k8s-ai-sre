# K8s AI SRE Platform

## 3.1.11 release

[Install the chart](chart/k8s-ai-sre/README.md) · [Review the four images](docs/release-3.1.11.md) · [Build the Ollama images](build/ollama/README.md)

This release replaces both bundled Ollama runtimes and the curl helper.
It adds Helm values validation and ensures the non-root agent can read its
application files even when built from a private working directory.
Check existing model volume permissions and remove stale digest overrides
before upgrading. Production sign-off remains a separate review.

## 3.1.10 security release

[Installation](chart/k8s-ai-sre/README.md) · [Security review](SECURITY-SCAN-NOTES.md) · [Release evidence](docs/release-3.1.10.md) · [Contributing](CONTRIBUTING.md)

The production agent includes Helm 4.3.3 to address [CVE-2026-63308](https://nvd.nist.gov/vuln/detail/CVE-2026-63308). The chart, appVersion and hardened image tag are all `3.1.10`. Existing `-hardened` tags for older application releases remain valid. The remote collector retains the `-hardened` suffix.

See [installation instructions](chart/k8s-ai-sre/README.md) for the OCI chart. Production approval remains on hold pending independent security review and deployment evidence.

## Previous security update and local validation, December 22, 2026

**Production approval is on hold.** Chart `3.1.8` and the application, debug, curl and remote collector images share version `3.1.8`. Publication of this security update is separate from production approval. The production gate passed 12 checks and blocked eight. Three images have outstanding Grype matches. The remaining checks require production authentication, target installation, security review, recovery and signing evidence.

The [Artifact Hub report for 3.1.7](https://artifacthub.io/api/v1/packages/295d7a88-ff93-43ae-8250-9b592b24543a/3.1.7/security-report) lists 25 findings across seven advisories. The updated app includes BusyBox `1.38.0-r13` on Alpine 3.25. That version addresses all 15 BusyBox findings on the previous app. The chart uses the digest-pinned `3.1.8-curl` helper for both the model hook and the connection test. Its musl runtime replaces the Wolfi glibc packages associated with the other ten findings. See the [chart installation guide](chart/k8s-ai-sre/README.md) and [production evidence procedure](docs/PRODUCTION_EVIDENCE.md).

Before the additional SQLite backports, the local validation covered the following scenarios. All 473 application tests passed separately on WSL, in the hardened image and in the debug image. Chromium covered 69 routes and 168 tabs across 28 groups. All 40 test groups passed, four on rerun. Firefox and WebKit passed 938 navigation and layout checks after a full replay of one interrupted suite in each engine. Four additional WebKit sessions timed out before sign-in. Two subsequent sessions passed after using **Retry access check**. The initial connection failure remains under investigation. Edge covered five views. The local Kind drill restored five SQLite databases to a different volume and verified credential rotation and pod replacement. Some tests simulate external integrations, failure responses and cluster changes.

- **Remote collector health** tracks both heartbeat and snapshot collection. An unavailable endpoint makes the agent unready while the worker retries. Stalled work fails liveness. Use the matching agent image and keep `/tmp` writable.
- **Helm upgrades** reject read-only data volumes and unsafe rolling updates on single-writer storage. With chart-managed integration credentials, upgrades restart the pod to pick up changes. Restart the deployment explicitly after rotating an externally managed Secret. See the [chart guide](chart/k8s-ai-sre/README.md).
- **Sign-in and recovery** keep the workspace closed until the access check succeeds. Retry a failed check from the sign-in screen. Signing out or changing accounts updates other tabs on the same origin. If the server limits requests, wait for the displayed interval before trying again. The app does not repeat changes automatically. A renewed session expires by the original deadline, including an earlier service-token or identity-provider expiry.
- **Keyboard navigation** keeps focus inside the mobile drawer and restores it after you close the command palette or drawer. Reopening search starts with a clean query. Dashboard tabs follow rapid Back and Forward navigation.
- **Dashboard inventory** opens Pending pods and PersistentVolumeClaims in the resource browser with the phase filter applied before pagination. Clear the filter or change resource type to see other phases. If inventory fails, retry the request. Refresh clears the previous results, details and manifest until the new inventory arrives.
- **Loading and recovery** keep tabs in place while reports arrive. You can open other sections and retry a failed report. If the interface cannot start, a reload option appears after 15 seconds. Only verified, content-addressed scripts use long-lived caching.
- **Topology graph types** are remembered independently in Service Map and Namespace. Reset filters clears the current view’s choice. The other views retain their own defaults.
- **Switching accounts** keeps the most recent sign-in when an older tab receives a delayed response. If the browser refuses to store the session, the sign-in form clears the token and shows how to recover.
- **Mobile navigation** closes the drawer and notifications when the destination changes. Escape closes a nested command palette first. Search keeps its keyboard selection while results scroll under a stationary pointer.
- **Chat retries** share an in-flight request for the same user, operation and retry key within one worker. A failed lookup or a late answer after timeout no longer adds a conversation turn. Separate workers do not share this in-memory coordination.
- **Service traces** show empty results for a service with no samples. Bottlenecks are grouped by service and operation. The local Jaeger and Prometheus check compared four requests, eight spans and one error with the waterfall and topology views.
- **Traces and topology** support the legacy Jaeger query API and fall back to v3 when the legacy route is unavailable. A distributed trace returned by multiple service queries contributes once to root-service statistics. Inspect the waterfall for downstream spans. The topology badge shows the corresponding Kubernetes service and workload when their names match.
- **Probe-backed SLOs** count measured outcomes over the configured time windows. Missing results and unavailable monitoring data no longer appear as healthy checks. A local HTTP probe and a deliberately mismatched expected status verified the 100% and 0% cases.
- **Private chat history** uses `/data/chat_history.db` on the chart data volume. Use persistent storage to retain history across pod replacement. Sign in again after upgrading. Users sharing a credential share a history. Legacy records without an owner remain stored and hidden. Protect the volume and its backups.
- **Mobile navigation** keeps the menu button active during refreshes. The header regression holds a pointer down across a view change and checks that releasing it opens the drawer.

- On the Executive Dashboard, **Incidents** and **CrashLoops** open the corresponding views. A failed refresh clears stale data and offers a retry. An older response can no longer replace a newer report.
- The assistant waits up to 195 seconds for a general response. This allows for the maximum 180-second model budget and delivery time. Select **Stop** to cancel sooner. Deep analysis keeps its existing timeout.
- Right-sizing now checks the active Kubernetes connection with a bounded version request. Verify the metrics source separately with `kubectl top pods -A`.
- With NetworkPolicy enabled, see [Kubernetes API access](chart/k8s-ai-sre/README.md#kubernetes-api-access) before rendering offline or deploying with a restricted Helm identity.
- Trivy reported zero matches across the four candidate images. Direct Grype, Syft SBOM and all-layer scans agree on nine findings per app variant, five for the remote agent and zero for curl. The ten distinct IDs concern Python and SQLite. These version-based matches remain visible. The strict release gate is blocked.
- Both Python image builds apply checksum-pinned [SQLite backports](app/build/sqlite-backport.sh) to Alpine `3.54.1-r1`. The fixes cover CVE-2026-152923, CVE-2026-154739 through CVE-2026-154742, CVE-2026-156328 through CVE-2026-156331 and CVE-2026-156333 through CVE-2026-156335. The optional SHA1 query and QRF extensions are absent. Both builds verify the complete patched source, exported symbols, library name and compile options.
- With the expanded patches, all 473 application tests passed again inside each app variant. Both passed Helm tests in isolated Kind namespaces and Chromium checks for chat history, account separation and all six topology views. Each Python image passed the SQLite backup, restore and integrity checks. These results apply to the local Linux amd64 builds.

- Access Review now opens even when there is no report. Its Attack Paths view uses a separate analysis. Only an authorized user can start a scan. Select an identity from the latest report to simulate its access.
- The cluster registry retains unsaved input on failure and when switching tabs. Reload the registry after an outage before editing a cluster or generating an agent manifest.
- Keyboard navigation keeps the selected section visible when GitOps counters load. Tracing setup instructions appear below the section controls.
- On a live Helm upgrade, generated credentials are retained from the release-owned Secret. Explicit changes roll the pod. Use an existing Secret with a managed rotation process for production. A single-writer PVC cannot back multiple replicas or a scaling profile.
- The Python image build applies the reviewed CPython 3.14 and 3.15 HTTP response length fix for CVE-2026-147483. The build stops on unexpected source bytes. Raw Grype results still include this advisory. Keep the scan reports and patch verification together.

### Validate a candidate

Run the [SQLite regression check](scripts/verify_sqlite_runtime.py) against each locally built runtime. It uses temporary databases and prints the loaded library hash and options. Compare all three results to the build record. Preserve the original scanner output and run the production gate separately.

```bash
set -eu
for image in mohankrishna999/k8s-ai-agent:3.1.10 \
             mohankrishna999/k8s-ai-agent:3.1.10-debug \
             mohankrishna999/k8s-ai-remote-agent:3.1.10-hardened
do
  docker run --rm -i --pull=never --network none --read-only \
    --tmpfs /tmp:rw,nosuid,size=20m --entrypoint python "$image" -IB - \
    < scripts/verify_sqlite_runtime.py
done
```

Run `scripts/browser_access_recovery.py` on an isolated authenticated release with separate test credentials supplied privately through `BROWSER_ADMIN_TOKEN` and `BROWSER_VIEWER_TOKEN`. Run `scripts/browser_accessibility.py` and `scripts/browser_keyboard.py` to check drawer focus, repeat searches, keyboard selection and browser history. Use `scripts/browser_responsive.py` at 320, 390 and 768 pixels. Wait for the catalog and maturity reports to finish loading before checking their content.

Run `scripts/browser_pending_reports.py` to hold a pointer over a tab while loading succeeds or fails. Run `scripts/browser_dashboard_resources.py` for filtered links, inventory failures and history. Run `scripts/browser_palette_routes.py` for deep links and permission labels and `scripts/browser_startup_recovery.py` for missing scripts, retry, cache headers, small screens and theme changes.

Run `scripts/browser_header.py` and `scripts/browser_reports.py` against a disposable authenticated release. The report test waits for the first analysis or a saved result on each of seven pages, checks the cluster audit score and verifies 12 endpoints. Run `scripts/browser_regression.py` with `--route-delay-ms 3300` for paced navigation on a rate-limited profile. A 429 response fails the paced test. Run the separate route smoke test in its own time window. Use a dedicated fixture release for high-volume sweeps.

With a test app forwarded to loopback and `BROWSER_ADMIN_TOKEN` set privately for an authenticated profile, run `python scripts/test_pipeline_api.py --base-url http://127.0.0.1:18867` and `python scripts/test_pipeline_api2.py --base-url http://127.0.0.1:18867`. These checks validate generated files for five providers without executing a pipeline. Importing the scripts during pytest collection no longer sends requests.

Run `python -m pytest -q scripts/test_production_gate.py scripts/test_release_prepare.py scripts/test_python_http_backport.py` and `python scripts/helm_profile_tests.py`. Run the HTTP-specific tests with both supported interpreters and their reviewed standard library files. Check Executive Dashboard links and report recovery with `scripts/browser_additional_flows.py`. The local browser test `scripts/browser_fleet_actions.py` uses a disposable admin session on loopback and simulates cluster changes. Set `--namespace` and `--deployment` in `scripts/browser_insights.py` to match the isolated test inventory. A disconnected session can verify navigation, but cannot establish Kubernetes integration.

On the trusted Docker builder, first run `python scripts/production_gate.py --release-identity --chart-package "$CHART_PACKAGE"` with the exact Helm archive prepared for review. Keep that archive and all four versioned images unchanged. Capture fresh Trivy, Syft and Grype reports with `python scripts/production_gate.py --scans-only --capture-scans --scan-dir "$SCANS"`. Check the [production evidence procedure](docs/PRODUCTION_EVIDENCE.md) for the required records and time windows. Run `python scripts/production_gate.py --strict --chart-package "$CHART_PACKAGE" --evidence-dir "$REPORTS" --scan-dir "$SCANS"` against the same release. The publish helper reuses the reviewed chart. A release ID identifies artifacts and cannot authenticate a reviewer or verify a signature.

### Remote collection and storage health

The remote container records heartbeat and collection progress under `/tmp/ai-agent-health`. Allow the container user to write to `/tmp`, using a writable temporary mount for a read-only root filesystem. No cluster data or tokens are written to the probe records. Kubernetes readiness requires acknowledged heartbeat and signal deliveries. When the upstream service is unavailable, the collector keeps trying and remains unready. Liveness checks whether both loops are progressing. A stopped heartbeat becomes stale after its interval plus 90 seconds. Collection allows the configured interval plus 240 seconds for sequential Kubernetes calls. Docker reports the readiness result. Custom remote images must include `/app/remote_health.py` and set `REMOTE_HEALTH_DIR` when used with the new generated manifest.

For a single-writer PVC, keep the default `Recreate` strategy. The chart rejects rolling updates on these volumes, read-only claims and unknown storage types. A Helm upgrade with chart-managed integration credentials restarts the pod, including on a no-op upgrade. For external integration Secrets, restart the deployment after rotation and verify connectivity. See [the chart guide](chart/k8s-ai-sre/README.md) for rollback and offline deployment guidance.

<!-- image-review-2026-12-18 -->
## Earlier December 19, 2026 local release candidate

The local Linux amd64 candidate pairs chart `3.1.8` with app `3.1.7` and remote agent `3.1.4-hardened`. The validation suite has 400 Python tests. Chromium covers 43 sidebar destinations, 26 nested routes, 168 section tabs, five node tabs and 44 Insights tools. Responsive checks cover 320 × 720, 390 × 844 and 768 × 844.

### Using the updated views

**Cluster health and notifications** distinguish missing data from a healthy cluster. Use the bell to retry failed health and incident requests. The working feed remains visible during a partial outage. Use Tab and Enter to open an alert, or Escape to return to the bell. The dashboard has a separate refresh control for cluster statistics.

**Synthetic Monitoring** uses the saved probe ID even before the first result arrives. An entry without an ID cannot be changed. Clear an assertion or request body and save to remove it.

**Traces** keeps the tab row above filters that appear when you switch views. Duration filters accept zero. Traces with no duration stay out of numeric ranges.

**Helm, Drift, GitOps and Maintenance** show failed reads and actions. Changing a chart or revision invalidates the earlier preview and returns Helm to dry-run mode. GitOps can still show history when a companion service fails. An unavailable maintenance check shows an unknown state.

**Maturity & Readiness and Backstage** display the page title and refresh controls while loading. If a report fails, refresh to retry. A failed request cannot establish that there are no blockers or no catalog entries. The Backstage catalog can load independently of the integration status checks.

**Chat** keeps unsent drafts separate while you switch conversations. You can start a second conversation while the first answer is arriving. Use **Stop** to cancel the current answer. On a phone, Escape closes history. Chat history is stored in the browser under the signed-in identity. Earlier history with no owner remains in local storage and is no longer displayed automatically. Anyone using the same identity and browser profile can see its history. Use separate browser profiles on shared computers.

**Dashboards** reads live service objectives from the local SLO endpoint. Search before exporting to include only the visible rows. Zero samples appear as no data. The example SLA and recovery metrics are labeled and excluded from the export. Executive reports use the signed-in session. In **Incidents**, runbooks match the namespace, pod and incident pattern.

**Security** clears a result when its image or scan mode changes. A missing report or an inconsistent zero total produces a warning. The SBOM filter matches exact component names and licenses. Check the preview limits before interpreting counts. **Supply Chain** and **Network Policy** identify incomplete coverage and distinguish unscanned resources from checked resources.

**Blueprint** ties validation and cost results to the draft that produced them. Run the analysis again after editing. In **Visualization Studio**, loading a dashboard reopens the builder with its saved selection and settings. Use the dashboard export for reimport and CSV for tabular data.

In **Resource Browser**, select a resource kind and a namespace to narrow results. Cluster-wide kinds disable the namespace control. In **OpenShift**, switching namespaces clears the previous image filesystem view. Refresh the current tab to retry a failed request.

In **Insights** on a phone, use the tool selector for a single analysis, **Tools** for groups and **Summary** for shortcuts. An unavailable tool shows an error. Retry it before exporting. **Predictive Forecast** uses saved executive assessments, capacity projections and workload forecasts. It leaves unsupported probabilities and alert estimates unavailable. Run the relevant analysis to collect evidence.

In **Terraform**, **Pipeline** and **Dockerfile**, edits remain in focus. Check the preview before downloading. Changing the provider or generation inputs invalidates outdated output. The command palette searches all actions and supports keyboard selection.

### What works without external services

The container serves 13 integrity-checked browser scripts locally. In the core image, open **RAG Knowledge** to search the bundled guides by keyword. Semantic indexing and Confluence sync still need the full dependency set and configuration. On a cluster that restricts Helm storage, **Helm** shows the readiness of visible Helm-managed workloads with no additional Secret access.

Open `#dashboard/executive/risk` or `#capacity/forecast/scaling/recommendations` directly. Use Left, Right, Home and End inside a section tab bar. The browser Back and Forward controls restore linked sections. Node details depend on the selected node.

**Supply Chain** and **Network Policy** open with a local inventory or the most recent full report. Choose **Analyze** to run registry checks. Verify coverage before interpreting totals. Missing results are unknown. The scanner requires explicit configuration for insecure transport and never retries automatically with TLS verification disabled. The automated test includes a report with 15 findings and a two-item preview.

MCP discovery and tool calls use the installed SDK and the same admin checks on HTTP tool execution and SSE. The optional advanced workflows remain disabled by default. When enabled, the cost estimate uses a constant hourly rate, RCA reports unsupported conclusions as insufficient evidence, and the remediation planner routes proposed work to review without applying it.


The earlier December 19 checks covered a different build with the same candidate tags. Use the December 22 results above and compare immutable digests before deploying.

For remote enrollment, set `REMOTE_AGENT_TOKEN` on the central service and the same `AGENT_TOKEN` on the remote deployment using Kubernetes Secrets. A missing token is rejected outside an explicitly insecure demo. Use TLS between clusters. Treat generated manifests as secrets. For direct API imports, configure an administrator-controlled `MULTI_CLUSTER_KUBECONFIG_DIR` and a comma-separated `MULTI_CLUSTER_ALLOWED_SERVERS` list of exact HTTPS API URLs. Only static tokens and inline CA data are accepted. Use preconfigured kubectl contexts for other authentication methods.

### Explore topology and check the data

Open `/ui#topology/service-map` and choose a namespace. **Service Map** shows services and dependencies. **Namespace** groups applications within each namespace. **Workload** shows controllers and pods. **Network** follows routes and endpoints. **Storage** connects workloads to persistent volume claims, including claims referenced by scaled-down deployments. **Traces** requires tracing data.

Use **Sources** to check which data is available. Inferred links do not establish measured traffic. When several workloads share a service, its traffic stays on a shared node. Select a claim to compare the requested storage with its actual capacity. An unknown claim state means the cluster has not supplied enough information to assess it.

Use **Fit** to bring the graph into view, **Reset filters** to clear a selection, and **PNG** to download the graph. Visualization Studio uses live inventory for its topology diagrams. Rebuild a diagram after changing its inputs before exporting. GitOps deployment history and configuration remain available while reconciliation runs.

An empty filtered graph retains the selected scope. Reset the filters to expand it. Refresh updates the selected node or link, and trace lookups respect namespace-qualified service names. Missing measurements are displayed separately from measured zero values.

### Local browser checks

Use a disposable authenticated Helm release named `suite` in namespace `ai-suite`, with Advanced and Labs enabled. Set `BROWSER_ADMIN_TOKEN` in the test process. Install Playwright and Chromium in the test environment. Forward its service to loopback port 18867. Run the first pass before generating any reports.

```sh
python scripts/browser_feature_matrix.py --output first-visit.json
python scripts/browser_responsive.py --output mobile-checks
python scripts/browser_responsive.py --width 320 --output small-phone
python scripts/browser_responsive.py --width 768 --output tablet
python scripts/browser_keyboard.py --output keyboard-results.json
python scripts/browser_header.py
python scripts/browser_inventory.py
python scripts/browser_node_details.py
python scripts/browser_topology.py
python scripts/browser_topology_actions.py
python scripts/browser_linked_views.py
python scripts/browser_workspace.py
python scripts/browser_insights.py
python scripts/browser_generators.py
python scripts/browser_observability.py
python scripts/browser_observability_actions.py
python scripts/browser_delivery_actions.py
python scripts/browser_operations.py
python scripts/browser_analytics.py
python scripts/browser_console_actions.py
python scripts/browser_studio_actions.py
python scripts/browser_incident_actions.py
python scripts/browser_security_views.py
python scripts/browser_chat_sessions.py
python scripts/browser_reports.py
python scripts/browser_feature_matrix.py --output after-analysis.json
python scripts/mcp_smoke.py
```

The chat-session test also needs `BROWSER_VIEWER_TOKEN` for switching accounts. Run these checks sequentially on resource-constrained machines. Check both route reports for empty `errors` and `responses` lists and the keyboard report for 28 tab groups. The tests combine live Kubernetes reads and generated reports with controlled examples for shared services, missing telemetry, trace spans, external integrations, operational writes and failed requests. A simulated action verifies the form, request and result handling. A real deployment still needs its own integration checks. Keep screenshots and reports private.
<!-- end image-review-2026-12-18 -->


> On-premises Kubernetes SRE assistant with local model support.<br>
> Deterministic RCA · Correlation Engine · Multi-Cluster · Synthetic Monitoring<br>
> ML Anomaly Detection · FinOps · GitOps · Tracing · CVE Scanning<br>
> Use Ollama locally or opt in to an external model.

---

## Table of Contents

- [Architecture](#architecture)
- [Key Features](#key-features)
- [Installation — WSL + Kind](#installation--wsl--kind) (recommended for local dev)
- [Installation — OpenShift](#installation--openshift)
- [Installation — Any Kubernetes Cluster](#installation--any-kubernetes-cluster)
- [Accessing the UIs](#accessing-the-uis)
- [Port-Forwarding Reference](#port-forwarding-reference)
- [Correlation Engine](#correlation-engine)
- [Multi-Cluster Federation](#multi-cluster-federation)
- [Remote Agent (Client-Server Architecture)](#remote-agent-client-server-architecture)
- [All Features — Usage Guide](#all-features--usage-guide)
- [Example Test Scenario YAMLs](#example-test-scenario-yamls)
- [Module Reference](#module-reference)
- [API Reference](#api-reference)
- [CLI Reference](#cli-reference)
- [Environment Variables](#environment-variables)
- [Alertmanager Integration](#alertmanager-integration)
- [Confluence SOP / RAG Setup](#confluence-sop--rag-setup)
- [Multi-LLM and RAG Profiles](docs/multi-llm-rag.md)
- [Built-In Right-Sizing](#built-in-right-sizing)

> **Note:** Some features are still being hardened for multi-tenant production use.
> The core RCA engine and correlation pipeline are stable.

---

## Pilot Quickstart - Helm Is Primary

K8s AI SRE reduces Kubernetes incident investigation time with evidence-based
RCA, local/on-prem AI, and safe dry-run remediation recommendations.

For pilots, **Helm is the primary supported install path**. Raw Kubernetes YAML
manifests are kept for development and debugging only.

Repo/static validation, no cluster required:

```bash
ruff check app/
python -m py_compile app/api.py
python scripts/route_smoke.py --static-only
helm lint chart/k8s-ai-sre
python scripts/helm_profile_tests.py
python scripts/validate_pilot.py --static-only
python scripts/demo_lab_validate.py
python scripts/demo_rca_smoke.py --static-only
python scripts/support_bundle.py --check
```

Live kind rehearsal, run later when you intentionally want to create/use a
clean local cluster:

```bash
kind create cluster --name aiops-demo --config kind-cluster.yaml
IMAGE=k8s-ai-agent:3.1.11 sh ./app/build-image.sh --build-arg INSTALL_TRIVY=1
kind load docker-image k8s-ai-agent:3.1.11 --name aiops-demo

helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-kind.yaml

kubectl -n ai rollout status deploy/sre-k8s-ai-sre --timeout=180s
python scripts/route_smoke.py --base-url http://localhost:8800
python scripts/support_bundle.py --live
```

Open the local UI at `http://localhost:8800/ui`.

Clean up:

```bash
helm uninstall sre -n ai
kind delete cluster --name aiops-demo
```

Pilot docs:

- [Documentation index](docs/README.md)
- [Pilot quickstart](docs/pilot-quickstart.md)
- [Installation](docs/installation.md)
- [Demo broken-app lab](docs/demo-broken-app-lab.md)
- [Release packaging](docs/release-packaging.md)
- [Kind demo](docs/kind-demo.md)
- [Production values](docs/production-values.md)
- [Security](docs/security.md)
- [RCA workflow](docs/rca-workflow.md)
- [Known limitations](docs/known-limitations.md)
- [Troubleshooting](docs/troubleshooting.md)

---

## Public Helm Install

### Release prerequisites and deployment process

Release work requires Docker Buildx, Helm 3, kubectl, Trivy, Grype, Syft,
Cosign, Node.js/npm, and Playwright with Chromium for browser regression.
Deploy validation uses an isolated local Kind cluster in a dedicated
namespace. The Artifact Hub repository uses Docker Hub OCI endpoints;
publishing requires write access to the `mohankrishna999/k8s-ai-agent` and
`mohankrishna999/k8s-ai-sre` repositories. Keep registry credentials and the
Cosign private key in a credential store or protected local files, never in a
command or checked-in file.

Build the patch release's hardened and debug images. Run the unit and browser
regressions, chart renders, local deployment checks, and both image scanners
before publishing. Fix all findings with available upstream updates. For
findings with no released fix, retain the raw scanner output and document the
vendor status and applicability decision with the release evidence. The
optional full ML/RAG image is not part of this release.

```bash
APP_VERSION=3.1.11
CHART_VERSION=3.1.11
IMAGE=docker.io/mohankrishna999/k8s-ai-agent
docker buildx build --pull --no-cache --build-arg APP_VERSION="$APP_VERSION" \
  --target runtime --load -t ${IMAGE}:${APP_VERSION} ./app
docker buildx build --pull --no-cache --build-arg APP_VERSION="$APP_VERSION" \
  --target debug --load -t ${IMAGE}:${APP_VERSION}-debug ./app

for image in \
  ${IMAGE}:${APP_VERSION} ${IMAGE}:${APP_VERSION}-debug; do
  trivy image --scanners vuln --severity UNKNOWN,CRITICAL,HIGH,MEDIUM,LOW --exit-code 1 "$image"
  grype "$image" -o json > ".deploy/evidence/${APP_VERSION}-final/grype-$(basename "$image").json"
  syft "$image" -o cyclonedx-json=".deploy/evidence/$(basename "$image").cdx.json"
done

python -m pytest app/tests -q
python scripts/validate_all.py --only typecheck
python scripts/validate_all.py --only tests
npm run jsx:check
python scripts/helm_profile_tests.py

helm upgrade --install k8s-ai-sre-validation ./chart/k8s-ai-sre \
  -n k8s-ai-sre-validation --create-namespace \
  -f chart/k8s-ai-sre/values-kind.yaml \
  --set image.repository=docker.io/mohankrishna999/k8s-ai-agent \
  --set image.tag=${APP_VERSION} --set image.pullPolicy=IfNotPresent
kubectl -n k8s-ai-sre-validation rollout status deploy/k8s-ai-sre-validation --timeout=180s
helm test k8s-ai-sre-validation -n k8s-ai-sre-validation
```

Start this port-forward in one terminal:

```bash
kubectl -n k8s-ai-sre-validation port-forward svc/k8s-ai-sre-validation 18880:8000
```

Then run the API route smoke in another terminal:

```bash
python scripts/route_smoke.py --base-url http://127.0.0.1:18880
```

Run the [browser and API regressions](#validate-a-candidate) with separate test credentials.
Keep the raw scan evidence and deployment records with the release.
The release gate retains the four raw reports per variant. A match blocks release unless the exact image, report hashes and advisory have a current, evidence-backed assessment. Reviews expire within 30 days. See [security notes](SECURITY-SCAN-NOTES.md). Keep production approval on hold while the strict gate is blocked. Version 3.1.8 carries reviewed backports with outstanding scanner matches. Preserve the raw reports and require independent production evidence.

Keep the chart version, appVersion and numeric portion of each release image tag identical. Package the chart once, test that archive, then publish the identical `k8s-ai-sre-<chart-version>.tgz` to `oci://registry-1.docker.io/mohankrishna999`. Verify it with a pull and byte comparison. Sign the resolved immutable digests with the configured release key. Never copy a previous release's digest into a new signing command.

**3.1.6 scan disposition:** Trivy reports zero findings for both rebuilt image
variants. Grype reports 11 rows per image: seven Python advisories whose listed
fix is Python 3.16.0 (not a stable release), three duplicate package matches
for Alpine BusyBox `CVE-2025-60876` (Alpine lists no fixed package), and the
low-severity `GO-2025-3547` match for the kubectl source module. The latter
advisory applies to kube-apiserver; this image contains the kubectl client, not
the server. Raw Trivy and Grype reports are archived under
`.deploy/evidence/3.1.6-final/`. The Python and BusyBox findings have no
released vendor fix in the selected runtime, and the kubectl match is not
applicable to the shipped client. [Python 3.15.3](https://www.python.org/downloads/release/python-3153/)
is the selected runtime line; [Alpine's CVE status](https://security.alpinelinux.org/vuln/CVE-2025-60876)
lists no fixed BusyBox package; the [Go advisory](https://pkg.go.dev/vuln/GO-2025-3547)
describes the kube-apiserver impact. The images and chart were published and
signed with these residual scanner matches disclosed. The [earlier public key](docs/release-cosign.pub) is retained for historical verification. Use the local release signing procedure below for new signatures.

### 3.1.7 chart security refresh (2026-12-11)

Artifact Hub's 3.1.6 report showed the validated `k8s-ai-agent:3.1.6-hardened`
image with zero Trivy findings, but reported 26 findings against the pinned
Chainguard curl image used by the model-pull hook and Helm connection test.
Chart 3.1.7 updates both hooks and the Artifact Hub image annotation to the
multi-architecture digest
`cgr.dev/chainguard/curl@sha256:8cf2417743cf94542db4d6668442e0eac088d195ef1d217449664c079ddf06db`.
The new curl image passed Trivy and Grype with zero findings and has a Syft
CycloneDX SBOM in `.deploy/evidence/3.1.7-remediation/`. This is a chart-only
security patch: `appVersion` and the agent image remain `3.1.6`, while the
chart version advances from `3.1.6` to `3.1.7`. No agent image tag is created
or published for this change.
The chart was published as OCI artifact
`oci://registry-1.docker.io/mohankrishna999/k8s-ai-sre:3.1.7` with digest
`sha256:29ddaa23b5e2ff490924912f932901ddc9e87b3726b9a2c1646e58923f8fd12c`;
pulling it back from Docker Hub returned the same digest. Artifact Hub's scan
for 3.1.7 has not appeared yet; its refresh is asynchronous. The OCI chart
signature is still pending: automatic approval review rejected access to the
local DPAPI-protected signing passphrase during this publication.

### Installing the 3.1.11 security release

The chart and agent use `3.1.11`. The model server and curl helper have separate immutable digests. The agent runs on Linux amd64.

```text
Artifact Hub:
https://artifacthub.io/packages/helm/k8s-ai-sre/k8s-ai-sre

Helm chart:
oci://registry-1.docker.io/mohankrishna999/k8s-ai-sre

Application image:
docker.io/mohankrishna999/k8s-ai-agent:3.1.11
```

`k8s-ai-agent:3.1.11` is the runtime referenced by the 3.1.11 chart.
The image includes the app, Kubernetes diagnostics, auth/RBAC, integrations,
`kubectl`, Helm, and Trivy. Optional local ML/RAG packages remain in the opt-in
full image, which you can build with
`docker build --target full -t <registry>/k8s-ai-agent:full ./app`.

Fast local standalone install, no repo clone required:

```bash
helm upgrade --install sre oci://registry-1.docker.io/mohankrishna999/k8s-ai-sre \
  --version 3.1.11 \
  -n ai --create-namespace \
  --set profile=local-standalone \
  --set platform.target=kind \
  --set image.repository=docker.io/mohankrishna999/k8s-ai-agent \
  --set image.tag=3.1.11 \
  --set config.auth.enabled=false \
  --set service.uiNodePort.enabled=true \
  --set service.uiNodePort.port=30800 \
  --set persistence.type=emptyDir \
  --set ollama.enabled=true \
  --set ollama.persistence.enabled=true \
  --set ollama.persistence.size=20Gi \
  --set ollama.modelPull.enabled=true \
  --set config.ollamaModel=qwen3:8b \
  --set metrics.podMonitor.enabled=false \
  --set metrics.prometheusRule.enabled=false \
  --set networkPolicy.enabled=false \
  --set podDisruptionBudget.enabled=false
```

Complete platform commands for Kind, minikube, EKS, AKS, GKE, OpenShift, RKE,
RKE2, K3s, Rancher, bare metal, custom Kubernetes, HA, GPU, airgapped, storage,
RBAC, and OIDC are in [docs/HELM_PUBLIC_INSTALL.md](docs/HELM_PUBLIC_INSTALL.md).

For OpenShift clusters that already have Prometheus/Thanos, Grafana,
Elasticsearch, Splunk, Jaeger/Tempo/OTel, Service Mesh, AMQ Streams, OpenShift
GitOps, and PVC storage, use the `values-openshift-integrated.yaml` profile
documented in the same guide.

### Local Artifact Hub Bundle

Generate the same Helm package and Artifact Hub metadata bundle used by the
release workflow:

```bash
python3 scripts/package_artifacthub.py
```

The bundle is written to `.deploy/artifacthub/` and includes the chart package,
`index.yaml`, `artifacthub-repo.yml`, `bundle-manifest.json`, and `PUBLISH.md`.
Use `PUBLISH.md` for the credential-gated `helm push` and `oras push` commands
that publish the chart and Artifact Hub repository metadata to Docker Hub OCI.

---

## Architecture

```
  ┌──────────────────────────────────────────────────────────────────────┐
  │                       K8s AI SRE Platform                            │
  │                                                                      │
  │  React SPA (:30800/ui)  Open WebUI (:30083)  CLI  Alertmanager       │
  │          └──────────────────┴──────────────────┴──────────┘         │
  │                             │                                        │
  │              FastAPI  api.py  (:8000)                                │
  │   /ui /api/chat /api/topology /api/remediation /api/finops           │
  │   /api/anomalies /api/gitops /api/synthetic /api/loki                │
  │   /api/traces /api/maintenance /api/incidents /api/auth              │
  │   /api/correlation /api/multi-cluster /api/remote-agent              │
  │                             │                                        │
  │                         agent.py                                     │
  │         Intent Detection → Route → Collect → Prompt → LLM           │
  │    │cluster_scan │pod_scan │synthetic_monitor │loki_client           │
  │    │trace_client │trivy    │remediation       │finops                │
  │    │anomaly_det. │argocd   │maintenance       │rag_store             │
  │    │correlation_engine     │multi_cluster      │remote_agent          │
  │                                                                      │
  │  SQLite: incidents · synthetic · maintenance · anomaly               │
  │          remediation · gitops                                        │
  │  SQLite: RAG (Confluence SOPs / runbooks)                            │
  │                                                                      │
  │  External (passive — all optional):                                  │
  │  Prometheus · Loki · Jaeger/Tempo · ArgoCD · Slack/PagerDuty        │
  │                                                                      │
  │  Remote Agents (push-based — optional):                              │
  │  remote_agent.py on each cluster → pushes signals to this agent      │
  └──────────────────────────────────────────────────────────────────────┘
```

Data flows in via `kubectl`, Prometheus HTTP API, passive integrations, and optional push-based remote agents.

---

## Key Features

| Category | Features |
|---|---|
| **AI-Powered RCA** | Natural language questions, LLM root cause analysis, anti-hallucination prompt engineering, evidence-backed 9-section response |
| **Correlation Engine** | Deterministic signal correlation, entity dependency graph, causal timeline, priority-based RCA (node → deployment → pod → network → cert) |
| **Multi-Cluster** | Federation analysis, tenant isolation scoring, cluster registration, risk scoring, push-based remote agent architecture |
| **Observability** | Prometheus metrics, Loki log analytics, Jaeger/Tempo tracing, K8s events, synthetic monitoring (HTTP/TCP/DNS) |
| **Security** | Trivy CVE scanning, SBOM generation, supply chain analysis, compliance checks, RBAC analysis, network policy audit |
| **FinOps** | Cost per namespace, CPU/memory efficiency, waste detection, capacity forecasting, built-in workload right-sizing |
| **GitOps** | ArgoCD integration, deployment tracking, drift detection, shadow deployment detection, config reconciliation |
| **Automation** | Auto-remediation (dry-run safe), alertmanager webhook auto-RCA, maintenance windows, predictive scaling |
| **Platform** | React SPA (13 pages), Open WebUI, OpenAI-compatible API, token auth, streaming responses, incident history |

---

## Legacy Installation - WSL + Kind Raw Manifests

This section is retained for development/debugging. For pilots and customer
installs, use the Helm quickstart above or [docs/kind-demo.md](docs/kind-demo.md).

Easiest way to get started. Kind spins up a multi-node cluster inside Docker in WSL2 — no cloud account needed.

### Prerequisites

```bash
# Install WSL2 (Windows) + Ubuntu, then inside WSL:
sudo apt update && sudo apt install -y docker.io curl

# Install kind
curl -Lo /usr/local/bin/kind \
  https://kind.sigs.k8s.io/dl/v0.23.0/kind-linux-amd64
chmod +x /usr/local/bin/kind

# Install kubectl
curl -LO "https://dl.k8s.io/release/$(curl -s \
  https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
chmod +x kubectl && sudo mv kubectl /usr/local/bin/

# Install Trivy (optional — enables CVE scanning)
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
  | sh -s -- -b /usr/local/bin

# Install Ollama locally (on Windows host or WSL)
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen3:8b              # production/default Helm model
# Lighter alternative:
# ollama pull qwen3:1.7b          # kind/laptop generic assistant model

# Verify
docker --version        # >= 24.0
kind --version          # >= 0.23
kubectl version --client
ollama list
```

### Step 1 — Clone the repo

```bash
git clone <repo-url> && cd k8s-ai-sre
```

### Step 2 — Create the kind cluster

```bash
kind create cluster --config kind-cluster.yaml --name aiops-demo
```

`kind-cluster.yaml` maps:
- **:8800** → NodePort 30800 (Custom SRE React UI)
- **:8083** → NodePort 30083 (Open WebUI)

Verify:
```bash
kubectl cluster-info --context kind-aiops-demo
kubectl get nodes
```

### Step 3 — Build and load the agent image

```bash
# Build the Docker image
sh ./app/build-image.sh

# PowerShell equivalent:
# .\app\build-image.ps1

# Load it into kind (no registry needed)
kind load docker-image k8s-ai-agent:3.1.11 --name aiops-demo
```

The image includes `kubectl` and Helm. For internal HTTPS endpoints, mount
the company's PEM CA certificate at runtime. The
[Helm chart](chart/k8s-ai-sre/README.md#internal-ca) mounts it from an existing Secret.

### Step 4 — Create namespace and RBAC

```bash
kubectl create namespace ai
kubectl apply -f app/rbac.yaml
```

### Step 5 — Deploy Ollama inside the cluster (optional)

Only needed if Ollama runs inside the cluster rather than on the Windows host.

```bash
kubectl apply -f ollama.yaml         # Deploys ollama in ai namespace

# Pull the model inside the pod (one-time setup)
kubectl exec -n ai deploy/ollama -- ollama pull qwen3:8b
```

If Ollama runs on the **Windows host**, set in `app/api-deployment.yaml`:
```yaml
- name: OLLAMA_URL
  value: "http://host.docker.internal:114.4/api/generate"
```

### Step 6 — Deploy the AI agent with legacy raw manifests

For pilots, prefer `helm upgrade --install ... -f chart/k8s-ai-sre/values-kind.yaml`.
The raw manifests below are a development/debug path.

```bash
kubectl apply -f app/api-deployment.yaml
kubectl apply -f openwebui.yaml
kubectl apply -f ui.yaml
```

Wait for pods:
```bash
kubectl get pods -n ai -w
# NAME                          READY   STATUS    RESTARTS
# k8s-ai-agent-xxx              1/1     Running   0
# ollama-xxx                    1/1     Running   0
# open-webui-xxx                1/1     Running   0
```

### Step 7 — Access the UIs

| Interface | URL | Notes |
|---|---|---|
| **Custom SRE UI** | http://localhost:8800/ui | React SPA — 1. pages |
| **Open WebUI** | http://localhost:808. | Chat with history, model switching |
| **API Docs (Swagger)** | http://localhost:8800/docs | All REST endpoints |
| **API Direct** | http://localhost:8800/api/... | Port-forward to pod port 8000 |

> **WSL note:** If `localhost:8800` doesn't work from Windows browser, use the WSL IP:
> ```bash
> ip addr show eth0 | grep 'inet ' | awk '{print $2}' | cut -d/ -f1
> # Then browse to http://<wsl-ip>:8800/ui
> ```

### Step 8 — Run CLI locally

```bash
cd app
pip install -r requirements.txt
export OLLAMA_URL=http://localhost:114.4/api/generate
python cli3py
```

### Quick demo script

```bash
# Builds + loads + deploys + opens browser
./demo.sh

# Individual steps:
./demo.sh build    # docker build + kind load
./demo.sh apply    # kubectl apply all manifests
./demo.sh clean    # delete ai namespace
```

---

## Installation — OpenShift

OpenShift requires adjustments for Security Context Constraints (SCC), Routes instead of NodePort, and the `oc` CLI.

### Prerequisites

```bash
oc version          # >= 4.12
# Cluster-admin access required for RBAC setup
oc whoami
```

### Step 1 — Create project (namespace)

```bash
oc new-project ai
```

### Step 2 — Helm install with restricted-v2 posture

OpenShift pilots should use Helm and the OpenShift values profile. The default
guidance is **not** to grant `anyuid`; use restricted-v2 compatibility and an
external Ollama service unless your platform team explicitly approves a
different SCC.

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-prod.yaml \
  -f chart/k8s-ai-sre/values-openshift.yaml \
  --set config.ollamaUrl=http://<external-ollama-host>:114.4/api/generate \
  --set config.corsAllowOrigins=https://<route-host>

oc -n ai rollout status deploy/sre-k8s-ai-sre --timeout=180s
oc -n ai get route
```

### Step . — Build and push image

**Option A — OpenShift internal registry:**
```bash
# Log in to the internal registry
oc registry login
IMAGE=image-registry.openshift-image-registry.svc:5000/ai/k8s-ai-agent:3.1.11

docker build -t $IMAGE ./app
docker push $IMAGE

# Update api-deployment.yaml image reference:
sed -i "s|k8s-ai-agent:3.1.11|$IMAGE|g" app/api-deployment.yaml
```

**Option B — External registry (Quay.io / Docker Hub):**
```bash
docker build -t quay.io/<org>/k8s-ai-agent:3.1.11 ./app
docker push quay.io/<org>/k8s-ai-agent:3.1.11
# Update image in api-deployment.yaml accordingly
```

### Step 4 — Deploy Ollama

```bash
oc apply -f ollama.yaml

# Pull model
oc exec -n ai deploy/ollama -- ollama pull qwen3:8b
```

### Step 5 — Deploy the agent

```bash
oc apply -f app/api-deployment.yaml
```

### Step 6 — Create Routes (instead of NodePort)

```bash
# Expose the AI agent service as an OpenShift Route
oc expose svc/k8s-ai-agent -n ai --name=k8s-ai-agent

# Get the route URL
oc get route k8s-ai-agent -n ai
# NAME             HOST/PORT
# k8s-ai-agent     k8s-ai-agent-ai.apps.cluster.example.com

# TLS route (recommended for production)
oc create route edge k8s-ai-agent-tls \
  --service=k8s-ai-agent \
  --port=8000 \
  --insecure-policy=Redirect \
  -n ai
```

```bash
# Expose Open WebUI separately
oc expose svc/open-webui -n ai --name=open-webui
oc get route open-webui -n ai
```

### Step 7 — Access

```bash
AGENT_URL=$(oc get route k8s-ai-agent -n ai -o jsonpath='{.spec.host}')
echo "SRE UI: https://$AGENT_URL/ui"
echo "API:    https://$AGENT_URL/docs"
```

### OpenShift — Alertmanager integration

OpenShift ships with its own Prometheus stack in `openshift-monitoring`. Add the webhook receiver:

```bash
# Get current alertmanager config
oc get secret alertmanager-main -n openshift-monitoring \
  -o jsonpath='{.data.alertmanager\.yaml}' | base64 -d > /tmp/am.yaml

# Edit /tmp/am.yaml — add receiver:
# receivers:
# - name: k8s-ai-sre
#   webhook_configs:
#   - url: http://k8s-ai-agent.ai.svc.cluster.local:8000/api/alertmanager/webhook

# Apply back
oc create secret generic alertmanager-main \
  --from-file=alertmanager.yaml=/tmp/am.yaml \
  -n openshift-monitoring --dry-run=client -o yaml | oc apply -f -
```

---

## Installation — Any Kubernetes Cluster

Works on EKS (AWS), GKE (GCP), AKS (Azure), bare-metal, k.s, Rancher, Talos, etc.

For pilots and production-like installs, use Helm:

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f chart/k8s-ai-sre/values-prod.yaml \
  --set image.repository=<registry>/k8s-ai-agent \
  --set image.tag=VALIDATED_TAG \
  --set config.corsAllowOrigins=https://<your-ui-host>
```

The raw manifest commands below are retained as a development/debug path.

### Prerequisites

```bash
kubectl version --client   # >= 1.28
# kubectl context pointed at your cluster
kubectl get nodes
```

### Step 1 — Namespace and RBAC

```bash
kubectl create namespace ai
kubectl apply -f app/rbac.yaml

# Verify the service account has cluster-reader access
kubectl auth can-i get pods \
  --as=system:serviceaccount:ai:ai-agent-sa -A
# yes
```

### Step 2 — Ollama (choose one option)

**Option A — Inside the cluster:**
```bash
kubectl apply -f ollama.yaml
kubectl exec -n ai deploy/ollama -- ollama pull qwen3:8b

# Set in api-deployment.yaml:
# OLLAMA_URL: http://ollama.ai.svc.cluster.local:114.4/api/generate
```

**Option B — External Ollama server:**
```bash
# Set in api-deployment.yaml:
# OLLAMA_URL: http://<your-ollama-host>:114.4/api/generate
```

**Option C — External OpenAI-compatible / Anthropic LLM:**
```bash
# Disabled by default. Use only after approving the prompt data boundary.
# Set EXTERNAL_LLM_ENABLED=true plus EXTERNAL_LLM_PROVIDER,
# EXTERNAL_LLM_BASE_URL, EXTERNAL_LLM_MODEL, and EXTERNAL_LLM_API_KEY.
# See docs/external-llm.md.
```

### Step . — Deploy the agent

```bash
# Edit image reference in api-deployment.yaml to your registry
kubectl apply -f app/api-deployment.yaml
```

### Step 4 — Expose the service

**LoadBalancer (cloud clusters):**
```bash
# Change Service type in api-deployment.yaml:
# type: LoadBalancer
kubectl apply -f app/api-deployment.yaml
kubectl get svc k8s-ai-agent -n ai
# EXTERNAL-IP will appear in ~.0s
```

**Ingress (any cluster with NGINX/Traefik):**
```yaml
# ingress.yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: k8s-ai-agent
  namespace: ai
  annotations:
    nginx.ingress.kubernetes.io/proxy-read-timeout: ".00"
    nginx.ingress.kubernetes.io/proxy-send-timeout: "300"
spec:
  rules:
  - host: sre.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: k8s-ai-agent
            port:
              number: 8000
```
```bash
kubectl apply -f ingress.yaml
```

**NodePort (bare-metal / Kubernetes):**
```bash
# Already set as ClusterIP — change type to NodePort:
kubectl patch svc k8s-ai-agent -n ai \
  -p '{"spec":{"type":"NodePort","ports":[{"port":8000,"nodePort":30800}]}}'
# Access: http://<node-ip>:30800/ui
```

### Step 5 — Optional integrations

Configure via environment variables in `app/api-deployment.yaml`:

```bash
# Prometheus (cluster-internal)
kubectl set env deployment/k8s-ai-agent -n ai \
  PROMETHEUS_URL=http://prometheus-operated.monitoring.svc.cluster.local:9090

# Loki
kubectl set env deployment/k8s-ai-agent -n ai \
  LOKI_URL=http://loki.monitoring.svc.cluster.local:.100

# Jaeger
kubectl set env deployment/k8s-ai-agent -n ai \
  JAEGER_URL=http://jaeger-query.tracing.svc.cluster.local:16686

# Slack alerts
kubectl set env deployment/k8s-ai-agent -n ai \
  SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T.../B.../...
  AUTO_RCA_ENABLED=true

# ArgoCD
kubectl set env deployment/k8s-ai-agent -n ai \
  ARGOCD_URL=https://argocd.example.com \
  ARGOCD_TOKEN=<argocd-api-token>

# Enable remediation (start with dry-run!)
kubectl set env deployment/k8s-ai-agent -n ai \
  REMEDIATION_ENABLED=true \
  REMEDIATION_DRY_RUN=true \
  REMEDIATION_NS_WHITELIST=production,staging
```

---

## Accessing the UIs

| Environment | UI | URL |
|---|---|---|
| Kind (WSL) | Custom SRE UI | http://localhost:8800/ui |
| Kind (WSL) | Open WebUI | http://localhost:808. |
| Kind (WSL) | API Swagger | http://localhost:8800/docs |
| OpenShift | Custom SRE UI | https://\<route-host\>/ui |
| OpenShift | API Swagger | https://\<route-host\>/docs |
| Cloud (LoadBalancer) | Custom SRE UI | http://\<external-ip\>:8000/ui |
| Any cluster | Port-forward | see below |

### UI Pages (1. total)

| Page | What It Shows |
|---|---|
| **AI Chat** | Streaming LLM RCA — type any question |
| **Problems** | Open incidents, blast radius, recent alerts |
| **Topology** | D3.js force-directed service graph — drag/zoom/click |
| **Synthetic** | Uptime probes, SLO %, error budget burn rate |
| **Anomalies** | ML-detected metric anomalies — resolve button |
| **Logs** | Loki log search with severity coloring |
| **Traces** | Distributed trace analysis, bottleneck detection |
| **Security** | Trivy CVE scan + SBOM generation |
| **FinOps** | Cost per namespace, efficiency bars, waste alerts |
| **GitOps** | ArgoCD app status, deployment timeline, webhook history |
| **Remediation** | Config, action log, manual trigger form |
| **Maintenance** | Deployment freeze, alert suppression countdown |
| **Status** | All integrations health check |

---

## Port-Forwarding Reference

Use port-forwarding for local access to any cluster (no NodePort or LoadBalancer required).

### AI Agent (main — gives access to all UIs and APIs)

```bash
kubectl port-forward -n ai svc/k8s-ai-agent 8000:8000
# → http://localhost:8000/ui       Custom SRE UI
# → http://localhost:8000/docs     Swagger API docs
# → http://localhost:8000/api/...  All REST endpoints
```

### Open WebUI

```bash
kubectl port-forward -n ai svc/open-webui 808.:8080
# → http://localhost:8083
```

### Ollama (direct model access)

```bash
kubectl port-forward -n ai svc/ollama 114.4:114.4
# → http://localhost:11434
# Test: curl http://localhost:11434/api/tags
```

### Prometheus

```bash
kubectl port-forward -n monitoring svc/prometheus-operated 9090:9090
# → http://localhost:9090
# Then set: PROMETHEUS_URL=http://localhost:9090 for local CLI
```

### Loki

```bash
kubectl port-forward -n monitoring svc/loki .100:.100
# → http://localhost:3100
# Then set: LOKI_URL=http://localhost:3100
```

### Jaeger

```bash
kubectl port-forward -n tracing svc/jaeger-query 16686:16686
# → http://localhost:16686
# Then set: JAEGER_URL=http://localhost:16686
```

### Run everything in background (WSL/Linux)

```bash
#!/bin/bash
# port-forward-all.sh
kubectl port-forward -n ai svc/k8s-ai-agent 8000:8000 &
kubectl port-forward -n ai svc/open-webui 808.:8080 &
kubectl port-forward -n ai svc/ollama 11434:114.4 &
kubectl port-forward -n monitoring svc/prometheus-operated 9090:9090 &
kubectl port-forward -n monitoring svc/loki .100:.100 2>/dev/null &
echo "All port-forwards started3"
echo "SRE UI:     http://localhost:8000/ui"
echo "Open WebUI: http://localhost:808."
echo "Ollama:     http://localhost:11434"
echo "Prometheus: http://localhost:9090"
wait
```
```bash
chmod +x port-forward-all.sh && ./port-forward-all.sh
```

---

## Module Reference

### Core

| File | Purpose |
|---|---|
| `api.py` | FastAPI app — all REST endpoints, streaming, static UI |
| `agent.py` | Intent classifier, route dispatcher, LLM orchestration |
| `intent_router.py` | Multi-line input preprocessing, intent detection, route classification |
| `sre_prompt.py` | Anti-hallucination prompt builder, 9-section RCA template |
| `auth.py` | Token-based API auth middleware |
| `cli.py` | Interactive CLI with readline |
| `static/index.html` | React dashboard. Image builds verify and bundle the pinned scripts. Source-only development uses the configured CDNs. |

### Correlation & RCA

| File | Purpose |
|---|---|
| `correlation_engine.py` | Deterministic signal correlation, entity graph, timeline, priority-based RCA |
| `rca_engine.py` | RCA engine core logic |
| `rca_core.py` | RCA primitives and data structures |
| `rca_correlator.py` | Signal-to-entity correlation algorithms |
| `rca_session.py` | RCA session state management |
| `rca_api.py` | RCA-specific API endpoints |
| `causal_graph.py` | Causal graph construction for root cause chains |
| `dependency_graph.py` | Blast radius mapping, alert grouping, timeline correlation |
| `severity_engine.py` | Severity classification and scoring |

### Kubernetes Data Collection

| File | Purpose |
|---|---|
| `cluster_scan.py` | Full kubectl cluster diagnostics (nodes, pods, Istio, storage, HPA) |
| `pod_scan.py` | Deep per-pod diagnostics |
| `kubectl_tool.py` | kubectl command abstraction |
| `event_stream.py` | Real-time Kubernetes event streaming |

### Multi-Cluster & Remote Agent

| File | Purpose |
|---|---|
| `multi_cluster.py` | Multi-cluster federation, tenant isolation, risk scoring, remote agent receiver |
| `remote_agent.py` | Lightweight collector deployed on remote clusters (push-based) |
| `k8s-remote-agent.yaml` | Kubernetes manifests for deploying the remote agent |
| `Dockerfile.remote-agent` | Docker image for the remote agent |

### Observability Integrations

| File | Purpose |
|---|---|
| `prometheus_query.py` | Prometheus HTTP API — metrics, alerts, targets (was `prometheus_client.py`; renamed to avoid PyPI package shadowing) |
| `loki_client.py` | Loki LogQL — pod/namespace/cluster log queries |
| `elastic_client.py` | Elasticsearch / OpenSearch log integration |
| `splunk_client.py` | Splunk log integration |
| `trace_client.py` | Jaeger + Grafana Tempo — traces, bottleneck detection |
| `synthetic_monitor.py` | HTTP/TCP/DNS probes, SLO tracking, error budget, TLS cert expiry |
| `anomaly_detector.py` | ML anomaly detection: IsolationForest on Prometheus metrics |

### Security & Compliance

| File | Purpose |
|---|---|
| `trivy_scanner.py` | Trivy CVE scanner + CycloneDX/SPDX SBOM generator |
| `supply_chain.py` | Supply chain security analysis |
| `compliance.py` | Compliance checks and policy enforcement |
| `policy_engine.py` | Policy evaluation engine |
| `network_policy.py` | Network policy analysis and audit |
| `rbac_analyzer.py` | RBAC permission analysis |
| `rbac_attack_path.py` | RBAC privilege escalation path detection |
| `scanner_integrations.py` | External scanner integration hub |

### Automation & Remediation

| File | Purpose |
|---|---|
| `remediation.py` | Auto-remediation (restart/scale/kill/cordon) with dry-run, cooldown, circuit breaker |
| `remediation_playbook.py` | Remediation playbook definitions and execution |
| `runbook_executor.py` | Automated runbook execution engine |
| `alertmanager_webhook.py` | Alertmanager POST receiver → auto-RCA → Slack/Teams/PagerDuty |
| `maintenance.py` | Deployment freeze, alert suppression, countdown timer |
| `chaos_engineering.py` | Chaos experiment definitions and execution |

### GitOps & Change Management

| File | Purpose |
|---|---|
| `argocd_client.py` | ArgoCD REST client + deployment webhook + incident correlation |
| `gitops_reconcile.py` | GitOps reconciliation, shadow deployment detection |
| `drift_detector.py` | Configuration drift detection |
| `delta_tracker.py` | Infrastructure delta tracking between scans |
| `cluster_diff.py` | Cluster state comparison |

### FinOps & Capacity

| File | Purpose |
|---|---|
| `finops.py` | Cost per namespace, CPU/memory efficiency, waste detection |
| `capacity_forecast.py` | Capacity forecasting and trend analysis |
| `predictive_scaling.py` | Predictive autoscaling recommendations |
| `resource_estimation.py` | Resource request/limit estimation |
| `executive_dashboard.py` | Executive-level dashboard data aggregation |

### Knowledge & Context

| File | Purpose |
|---|---|
| `rag_store.py` | SQLite knowledge store with local sentence-transformers embeddings |
| `confluence_loader.py` | Confluence REST API — SOP/runbook indexer + chunker |
| `incident_store.py` | SQLite incident persistence, search, history |
| `incident_runbook.py` | Incident-to-runbook matching |
| `chat_history.py` | Per-session conversation context window |
| `integrations_hub.py` | External integrations registry and status |
| `service_mesh.py` | Istio/Linkerd service mesh analysis |
| `mcp_server.py` | Model Context Protocol server |

---

## API Reference

### Core

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/chat` | Chat with streaming NDJSON (OpenAI-compatible) |
| `POST` | `/api/generate` | Ollama-compatible generate endpoint |
| `POST` | `/v1/chat/completions` | OpenAI Chat Completions compatible |
| `GET` | `/ui` | Custom React SPA |
| `GET` | `/api/observability/status` | All integrations health |

### Synthetic Monitoring

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/synthetic/probes` | List all probes |
| `POST` | `/api/synthetic/probes` | Add probe |
| `DELETE` | `/api/synthetic/probes/{id}` | Remove probe |
| `GET` | `/api/synthetic/probes/{id}/status` | Latest probe result |
| `GET` | `/api/synthetic/probes/{id}/slo?window_hours=24` | SLO + error budget |
| `GET` | `/api/synthetic/probes/{id}/history` | Historical results |
| `POST` | `/api/synthetic/probes/{id}/run` | Run probe immediately |
| `GET` | `/api/synthetic/status` | All probes current status |

### Log Analytics (Loki)

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/loki/status` | Loki connectivity |
| `GET` | `/api/loki/search?q=&namespace=&hours=` | Free-text log search |
| `GET` | `/api/loki/pods/{namespace}/{pod}` | Pod log stream |
| `GET` | `/api/loki/errors/{namespace}` | Error logs for namespace |

### Distributed Tracing

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/traces/status` | Jaeger/Tempo connectivity |
| `GET` | `/api/traces/services` | List traced services |
| `GET` | `/api/traces/{service}/slow` | Slowest traces |
| `GET` | `/api/traces/{service}/errors` | Error traces |
| `GET` | `/api/traces/{service}/bottleneck` | Bottleneck span analysis |

### Maintenance

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/maintenance` | Current window state |
| `POST` | `/api/maintenance/enable` | Start maintenance window |
| `POST` | `/api/maintenance/disable` | End maintenance window |
| `GET` | `/api/maintenance/suppressed` | Suppressed alerts list |
| `GET` | `/api/maintenance/history` | Past windows |

### Alertmanager

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/alertmanager/webhook` | Alertmanager webhook receiver → auto-RCA |

### Topology

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/topology` | Service graph (nodes + edges for D3.js) |

### Remediation

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/remediation/config` | Current config (enabled, dry_run, limits) |
| `GET` | `/api/remediation/log?limit=N` | Action audit log |
| `POST` | `/api/remediation/execute` | Trigger action manually (requires write token if auth enabled) |
| `POST` | `/api/remediation/alert-action` | Alertmanager-style alert → auto-remediation |

### FinOps

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/finops/summary` | Full cost summary (total, per-namespace, efficiency) |
| `GET` | `/api/finops/namespaces` | Per-namespace cost table |
| `GET` | `/api/finops/nodes` | Node pricing breakdown |
| `GET` | `/api/finops/pods` | Per-pod cost estimates |

### Anomaly Detection

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/anomalies?active_only=true` | List anomalies |
| `GET` | `/api/anomalies/summary` | Counts: active, critical, warning, scheduler status |
| `POST` | `/api/anomalies/{id}/resolve` | Resolve anomaly |
| `POST` | `/api/anomalies/scan` | Trigger immediate scan |

### GitOps / ArgoCD

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/gitops/webhook` | ArgoCD / Flux deployment event receiver |
| `GET` | `/api/gitops/status` | ArgoCD connection status + 24h stats |
| `GET` | `/api/gitops/applications` | Live ArgoCD app list (health + sync) |
| `GET` | `/api/gitops/deployments?limit=N` | Deployment history from webhook |
| `GET` | `/api/gitops/incidents/{id}/deployments` | Deployments correlated to incident |

### Correlation Engine

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/correlation/run` | Run signal correlation and deterministic RCA |
| `GET` | `/api/correlation/rca` | Get last RCA result |
| `GET` | `/api/correlation/entity-graph` | Entity dependency graph |
| `GET` | `/api/correlation/timeline` | Signal timeline |
| `GET` | `/api/correlation/signals` | Raw collected signals |
| `GET` | `/api/correlation/problems` | Active problems list |

### Multi-Cluster Federation

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/multi-cluster/register` | Register cluster with tenant metadata |
| `PUT` | `/api/multi-cluster/update` | Update cluster tenant/env/region/tags |
| `DELETE` | `/api/multi-cluster/remove` | Remove cluster from federation |
| `GET` | `/api/multi-cluster/registered` | List all registered clusters |
| `GET` | `/api/multi-cluster/contexts` | List all kubectl contexts |
| `GET` | `/api/multi-cluster/tenants` | List all tenants with clusters |
| `GET` | `/api/multi-cluster/by-tenant?tenant=X` | Clusters for a specific tenant |
| `POST` | `/api/multi-cluster/analyze` | Run cross-cluster federation analysis |
| `GET` | `/api/multi-cluster/report` | Last federation analysis report |
| `POST` | `/api/multi-cluster/tenant-analyze` | Run tenant isolation analysis |
| `GET` | `/api/multi-cluster/tenant-summary` | Tenant isolation summary |
| `POST` | `/api/multi-cluster/validate-onboarding` | Validate cluster readiness |
| `GET` | `/api/multi-cluster/onboarding-guide` | Step-by-step onboarding procedure |

### Remote Agent

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/remote-agent/register` | Agent self-registers |
| `POST` | `/api/remote-agent/heartbeat` | Agent liveness heartbeat |
| `POST` | `/api/remote-agent/push-signals` | Push collected signals |
| `GET` | `/api/remote-agent/agents` | List all agents + status |
| `GET` | `/api/remote-agent/signals?agent_id=X` | Signals from one agent |
| `GET` | `/api/remote-agent/all-signals` | Aggregated signals from all agents |
| `GET` | `/api/remote-agent/cluster-health` | Health from all remote clusters |
| `DELETE` | `/api/remote-agent/remove` | Remove a remote agent |
| `POST` | `/api/remote-agent/generate-token` | Generate shared auth token |

### Auth

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/auth/status` | Auth config: enabled, readonly_open, token names |
| `GET` | `/api/auth/me` | Current identity, roles, permissions, and auth mode |
| `POST` | `/api/auth/login` | Exchange admin/viewer/service/OIDC token for a short-lived app session |
| `POST` | `/api/auth/logout` | Client-side logout acknowledgement |
| `GET` | `/api/auth/policy` | Role, permission, and route-policy catalog |

---

## CLI Reference

```
cluster health          Full cluster RCA
analyze <pod-name>      Deep pod RCA
node status             Node-level analysis

synthetic list          All probes + live SLO status
synthetic add <n> <u>   Add HTTP probe
synthetic run <id>      Run probe now
synthetic slo <id>      SLO + error budget (24h)
synthetic del <id>      Remove probe

loki status             Loki connectivity
loki errors <ns>        Error logs in namespace (last 1h)
loki pod <ns> <pod>     Pod error logs
loki search <text>      Free-text log search

trace status            Jaeger/Tempo connectivity
trace services          List traced services
trace slow <svc>        Slowest 10 traces
trace errors <svc>      Error traces
trace bottleneck <svc>  Bottleneck operation

trivy <image:tag>       CVE vulnerability scan
sbom <image:tag>        Generate SBOM
trivy-status            Check Trivy binary

observability           All integrations health
prometheus              Prometheus connectivity
incidents               Recent 20 incidents
incident <id>           Full incident detail
chat-history <N>        Last N chat turns

maintenance enable      Start maintenance window (interactive)
maintenance disable     End active window

cost                    FinOps: cost per namespace + efficiency report
cost namespace <ns>     Cost for a specific namespace
anomalies               Current ML anomaly detections
anomalies scan          Trigger immediate IsolationForest scan
deployments             GitOps: recent deployment history (last 24h)
remediation config      Auto-remediation status and settings
remediation log         Recent action audit log
topology                Cluster service topology summary
auth status             API authentication config
```

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `OLLAMA_URL` | `http://localhost:114.4/api/generate` | Ollama API endpoint |
| `OLLAMA_MODEL` | `qwen3:8b` | Production/default LLM model name |
| `GENERIC_OLLAMA_MODEL` | same as `OLLAMA_MODEL` | Optional faster model for general assistant questions |
| `EXTERNAL_LLM_ENABLED` | `false` | Opt-in external LLM backend for narrative polish |
| `EXTERNAL_LLM_PROVIDER` | `openai-compatible` | `openai-compatible` or `anthropic` |
| `EXTERNAL_LLM_BASE_URL` | *(unset)* | External provider base URL |
| `EXTERNAL_LLM_MODEL` | *(unset)* | External provider model/deployment |
| `EXTERNAL_LLM_API_KEY` | *(unset)* | Secret-injected external provider token |
| `PROMETHEUS_URL` | `http://localhost:9090` | Prometheus server URL |
| `LOKI_URL` | *(unset)* | Loki server URL — enables log analytics |
| `JAEGER_URL` | *(unset)* | Jaeger Query URL — enables tracing |
| `TEMPO_URL` | *(unset)* | Grafana Tempo URL — alternative to Jaeger |
| `SLACK_WEBHOOK_URL` | *(unset)* | Slack incoming webhook for auto-RCA alerts |
| `TEAMS_WEBHOOK_URL` | *(unset)* | Microsoft Teams webhook |
| `PAGERDUTY_ROUTING_KEY` | *(unset)* | PagerDuty Events API v2 key |
| `AUTO_RCA_ENABLED` | `true` | Enable automatic RCA on Alertmanager alerts |
| `SYNTHETIC_DB` | `/data/synthetic.db` | SQLite path for probe data |
| `MAINTENANCE_DB` | `/data/maintenance.db` | SQLite path for maintenance windows |
| `CONFLUENCE_URL` | *(unset)* | Confluence base URL — enables SOP RAG |
| `CONFLUENCE_USER` | *(unset)* | Confluence username/email |
| `CONFLUENCE_TOKEN` | *(unset)* | Confluence API token |
| `RAG_STORE_PATH` | `~/.k8s_sre_rag` | Local knowledge store directory |
| `ANOMALY_ENABLED` | `true` | Enable ML anomaly detector |
| `ANOMALY_DB` | `/data/anomaly.db` | SQLite path for anomaly records |
| `ANOMALY_CONTAMINATION` | `0.05` | IsolationForest contamination rate (0.01–0.1) |
| `ANOMALY_INTERVAL_SEC` | `.00` | Background scan interval in seconds |
| `REMEDIATION_ENABLED` | `false` | Enable auto-remediation (**start false!**) |
| `REMEDIATION_DRY_RUN` | `true` | Log actions but do not execute |
| `REMEDIATION_COOLDOWN_MIN` | `10` | Min minutes between same action on same target |
| `REMEDIATION_MAX_PER_HOUR` | `10` | Circuit breaker — max actions per hour |
| `REMEDIATION_NS_WHITELIST` | *(all)* | Comma-separated namespace whitelist |
| `REMEDIATION_DB` | `/data/remediation.db` | SQLite path for action audit log |
| `ARGOCD_URL` | *(unset)* | ArgoCD server URL — enables live app status |
| `ARGOCD_TOKEN` | *(unset)* | ArgoCD API token (`argocd account generate-token`) |
| `GITOPS_DB` | `/data/gitops.db` | SQLite path for deployment events |
| `NODE_COST_USD_PER_HOUR` | `0.096` | Default node cost in USD/hour |
| `NODE_COST_MAP` | `{}` | JSON map: `{"node-name": 0.15}` for per-node pricing |
| `AUTH_ENABLED` | `false` | Enable API authentication and app RBAC |
| `ADMIN_TOKEN` | *(unset)* | Bootstrap admin token; can exchange for a short-lived app session |
| `VIEWER_TOKEN` | *(unset)* | Bootstrap viewer token |
| `READONLY_OPEN` | `true` | Allow GET endpoints without a token; set `false` in production |
| `APP_SESSION_SECRET` | *(generated if missing)* | HMAC secret for short-lived app session tokens; set a durable secret in production |
| `AUTH_SESSION_TTL_SECONDS` | `28800` | Maximum login lifetime, capped by the original session and credential deadlines |
| `RBAC_SERVICE_TOKENS_JSON` | `[]` | JSON service-token definitions with `token_sha256`, `subject`, and `roles` |
| `AUTH_DEFAULT_ROLE` | `viewer` | Default role for OIDC/proxy users when no role claim maps |
| `AUTH_GROUP_ROLE_MAP_JSON` | `{}` | JSON map from IdP/proxy groups to app roles |
| `AUTH_ROLE_PERMISSIONS_JSON` | `{}` | Optional JSON override/addition for role permission sets |
| `AUTH_ROUTE_POLICIES_JSON` | `[]` | Optional JSON route permission overrides |
| `AUTH_TRUSTED_PROXY_HEADERS` | `false` | Trust `X-Forwarded-User/Groups/Roles` from an auth proxy; enable only behind a trusted ingress |
| `K8S_AI_SRE_EXECUTOR_WORKERS` | auto | Optional worker count for blocking kubectl/LLM tasks; clamped to 2-64 |
| `OIDC_ISSUER_URL` | *(unset)* | OIDC issuer URL for JWT validation |
| `OIDC_JWKS_URL` | *(discovered)* | OIDC JWKS URL; optional when issuer discovery works |
| `OIDC_AUDIENCE` | *(unset)* | Expected JWT audience |
| `MULTI_CLUSTER_ENABLED` | `true` | Enable multi-cluster federation |
| `MULTI_CLUSTER_DATA` | `/data/multi_clusters.json` | Persistent cluster registry file |
| `REMOTE_AGENT_TOKEN` | *(unset)* | Shared secret for remote agent auth |
| `REMOTE_AGENT_STALE_SEC` | `180` | Seconds before agent is marked stale |
| `REMOTE_AGENTS_DATA` | `/data/remote_agents.json` | Persistent remote agent registry file |

All integrations are **passive** — unset variables disable the feature gracefully without crashing.

---

## Deployment Manifests

```
app/rbac.yaml                 ClusterRole + ServiceAccount (kubectl read access)
app/api-deployment.yaml       Deployment + ClusterIP Service + all env vars
app/k8s-remote-agent.yaml    Remote agent Deployment + RBAC + ConfigMap (deploy on each remote cluster)
app/Dockerfile.remote-agent   Docker image for remote agent
ollama.yaml                   Ollama LLM server Deployment + NodePort :.0082
openwebui.yaml                Open WebUI 0.8-slim Deployment + NodePort :3008.
ui.yaml                       Custom SRE UI NodePort :30800 (points to AI agent)
kind-cluster.yaml             kind cluster config (maps :8800 and :808.)
```

---

## Correlation Engine

The deterministic correlation engine collects signals from 15+ parallel collectors, builds an entity dependency graph, constructs a causal timeline, and performs priority-based root cause analysis — all without LLM involvement.

### Signal Collectors

| Collector | Signals |
|---|---|
| K8s Events | Warning events, pod lifecycle |
| Pod Anomalies | CrashLoopBackOff, OOMKilled, ImagePull failures, Pending pods |
| Deployment Health | Unavailable replicas, rollout stuck, replica mismatch |
| Service Endpoints | Zero-endpoint services, traffic black holes |
| HPA Status | HPAs at max, unable to scale |
| PVC Issues | Pending/Lost PVCs, storage class problems |
| Network Errors | DNS failures, connection timeouts, service mesh errors |
| Node Resource Pressure | CPU/memory/disk saturation from kubectl top |
| Ingress Errors | Missing backends, TLS misconfig, class mismatch |
| Job Failures | Failed CronJobs, Job backoff limits |
| Resource Quota Violations | Quota exceeded / near-limit warnings |
| Certificate Expiry | TLS certs expiring within .0 days |
| Pod Resource Anomalies | Containers with no limits, requests > node capacity |
| SLO Breaches | SLO targets from synthetic monitor |
| Remote Agent Signals | Signals pushed from remote cluster agents |

### RCA Priority Rules

| Priority | Root Cause Category |
|---|---|
| 1.0 | Node failure (NotReady) |
| 2.0 | Deployment rollout failure |
| 2.5 | Storage / PVC issues |
| 2.8 | Network failure (DNS, endpoints) |
| 2.85 | Resource quota exceeded |
| 2.88 | Node resource saturation (CPU/mem > 90%) |
| 2.9 | Certificate expiry |
| 3.0 | Pod crash / OOM |
| 4.0 | HPA scaling limit |
| 5.0 | Service misconfiguration |

### Usage

```bash
# Run correlation
curl -X POST http://localhost:8000/api/correlation/run

# Get RCA result
curl http://localhost:8000/api/correlation/rca

# Get entity graph, timeline, signals
curl http://localhost:8000/api/correlation/entity-graph
curl http://localhost:8000/api/correlation/timeline
curl http://localhost:8000/api/correlation/signals
```

---

## Multi-Cluster Federation

Federated health analysis across all Kubernetes clusters in your infrastructure.

Supports two modes:
- **Hub mode (pull-based)** — Central agent uses `kubectl --context` to query each cluster
- **Agent mode (push-based)** — Remote agents on each cluster push signals to central agent

### Cluster Registration

```bash
# Register a cluster
curl -X POST http://localhost:8000/api/multi-cluster/register \
  -H "Content-Type: application/json" \
  -d '{"name":"prod-us-east","context":"prod-east","tenant":"platform-team","environment":"production","region":"us-east-1"}'

# List registered clusters
curl http://localhost:8000/api/multi-cluster/registered

# Run cross-cluster analysis
curl -X POST http://localhost:8000/api/multi-cluster/analyze
curl http://localhost:8000/api/multi-cluster/report

# Tenant isolation analysis
curl -X POST http://localhost:8000/api/multi-cluster/tenant-analyze
curl http://localhost:8000/api/multi-cluster/tenant-summary

# Validate cluster readiness for onboarding
curl -X POST http://localhost:8000/api/multi-cluster/validate-onboarding \
  -d '{"context":"prod-east"}'
```

---

## Remote Agent (Client-Server Architecture)

Deploy a lightweight collector on each remote cluster. It pushes signals to the central agent over HTTPS — no kubectl context or direct API server access needed from the central node.

```
  [Remote Cluster A]                     [Central Agent]
  ┌────────────────┐                     ┌────────────────────┐
  │ remote_agent.py│── POST /signals ──→ │ api.py (receiver)  │
  │  (in-cluster)  │── POST /heartbeat → │ multi_cluster.py   │
  └────────────────┘                     │ correlation_engine  │
                                         └────────────────────┘
```

### Step 1 — Generate Auth Token (Central Agent)

```bash
curl -X POST http://localhost:8000/api/remote-agent/generate-token
# Returns: {"token": "abc12...."}

# Set on central agent:
export REMOTE_AGENT_TOKEN=abc12....
```

### Step 2 — Deploy Remote Agent

**Option A — Run directly:**
```bash
export CENTRAL_AGENT_URL=http://central-agent.example.com:8000
export AGENT_TOKEN=abc12....
export CLUSTER_NAME=prod-us-east-1
export CLUSTER_TENANT=platform-team
export CLUSTER_ENVIRONMENT=production
export CLUSTER_REGION=us-east-1
python remote_agent.py
```

**Option B — Deploy to Kubernetes:**
```bash
# Build the Docker image
docker build -f Dockerfile.remote-agent -t ai-sre-remote-agent:latest .

# Edit ConfigMap values in k8s-remote-agent.yaml, then:
kubectl apply -f k8s-remote-agent.yaml
```

### Step . — Verify

```bash
# List connected agents
curl http://localhost:8000/api/remote-agent/agents

# View health from all remote clusters
curl http://localhost:8000/api/remote-agent/cluster-health

# Aggregated signals from all agents
curl http://localhost:8000/api/remote-agent/all-signals
```

Remote agent signals are automatically ingested by the correlation engine when you run `POST /api/correlation/run`.

### Remote Agent Environment Variables

| Variable | Default | Description |
|---|---|---|
| `CENTRAL_AGENT_URL` | `http://localhost:8000` | Central agent URL |
| `AGENT_TOKEN` | *(empty)* | Auth token (must match `REMOTE_AGENT_TOKEN` on central) |
| `CLUSTER_NAME` | *(required)* | Human-readable cluster name |
| `CLUSTER_CONTEXT` | *(empty)* | kubectl context (empty = in-cluster) |
| `CLUSTER_TENANT` | *(empty)* | Tenant/team label |
| `CLUSTER_ENVIRONMENT` | *(empty)* | Environment (prod/staging/dev) |
| `CLUSTER_REGION` | *(empty)* | Cloud region / datacenter |
| `COLLECT_INTERVAL` | `60` | Seconds between signal collection |
| `HEARTBEAT_INTERVAL` | `.0` | Seconds between heartbeats |
| `LOG_LEVEL` | `INFO` | Logging level |

### Remote Agent API Endpoints (Central)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/remote-agent/register` | Agent self-registers |
| `POST` | `/api/remote-agent/heartbeat` | Agent liveness heartbeat |
| `POST` | `/api/remote-agent/push-signals` | Push collected signals |
| `GET` | `/api/remote-agent/agents` | List all agents + status |
| `GET` | `/api/remote-agent/signals?agent_id=X` | Signals from one agent |
| `GET` | `/api/remote-agent/all-signals` | Aggregated signals from all agents |
| `GET` | `/api/remote-agent/cluster-health` | Health summary from all remote clusters |
| `DELETE` | `/api/remote-agent/remove` | Remove a remote agent |
| `POST` | `/api/remote-agent/generate-token` | Generate shared auth token |

---

## All Features — Usage Guide

### AI Chat (Natural Language RCA)

```
# In the UI chat box or CLI:
cluster health
why is nginx crashing in production?
analyze pod payment-api-7d8f9-xk2lm
node status
what caused the outage at 2pm?
```

The agent detects intent automatically and routes to the right data source.

### Service Topology

```bash
# UI: Topology page — D3.js force graph, drag/zoom, click to inspect
# API:
curl http://localhost:8000/api/topology | jq '.node_count, .edge_count'
# Chat:
service topology
```

### Synthetic Monitoring

```bash
# Add HTTP probe
curl -X POST http://localhost:8000/api/synthetic/probes \
  -H 'Content-Type: application/json' \
  -d '{"name":"payments-api","url":"https://payments.example.com/health",
       "type":"http","interval_sec":60,"expected_status":200}'

# Add TCP probe (port check)
curl -X POST http://localhost:8000/api/synthetic/probes \
  -d '{"name":"postgres","url":"tcp://postgres.db:54.2","type":"tcp"}'

# Add DNS probe
curl -X POST http://localhost:8000/api/synthetic/probes \
  -d '{"name":"dns-check","url":"dns://payments.example.com","type":"dns"}'

# Check SLO (24h window)
curl http://localhost:8000/api/synthetic/probes/1/slo?window_hours=24
# {"availability_pct": 99.72, "error_budget_remaining_pct": 72.0,
#  "p50_ms": 45, "p95_ms": .12, "p99_ms": 891}

# CLI equivalent
synthetic add payments-api https://payments.example.com/health
synthetic slo 1
```

### ML Anomaly Detection

```bash
# Trigger immediate scan (requires PROMETHEUS_URL)
curl -X POST http://localhost:8000/api/anomalies/scan

# List active anomalies
curl http://localhost:8000/api/anomalies?active_only=true | jq '.anomalies[]'

# Resolve an anomaly
curl -X POST http://localhost:8000/api/anomalies/42/resolve

# Summary
curl http://localhost:8000/api/anomalies/summary
# {"active_total": ., "critical": 1, "warning": 2, "scheduler_running": true}

# Chat
show anomalies
are there any ML-detected metric issues?
```

### Log Analytics (Loki)

```bash
# Must set: LOKI_URL=http://loki.monitoring:.100

# Error logs for a namespace
curl 'http://localhost:8000/api/loki/errors/production?hours=1'

# Pod logs
curl http://localhost:8000/api/loki/pods/production/payment-api-xxx

# Free text search
curl 'http://localhost:8000/api/loki/search?q=OOMKilled&hours=6'

# CLI
loki errors production
loki pod production payment-api-xxx
loki search "connection refused"

# Chat
show errors in production namespace last 6 hours
what logs does payment-api have?
```

### Distributed Tracing

```bash
# Must set: JAEGER_URL or TEMPO_URL

# List traced services
curl http://localhost:8000/api/traces/services

# Slow traces
curl http://localhost:8000/api/traces/payment-service/slow

# Bottleneck detection
curl http://localhost:8000/api/traces/payment-service/bottleneck

# Chat
trace payment-service
what is the slowest operation in checkout-service?
```

### CVE Scanning

```bash
# Must have trivy binary: trivy --version

# Scan image
curl -X POST http://localhost:8000/api/security/scan \
  -d '{"image": "nginx:1.24"}'

# SBOM generation
curl -X POST http://localhost:8000/api/security/sbom \
  -d '{"image": "python:3.12-slim"}'

# CLI
trivy nginx:1.24
sbom python:3.12-slim

# Chat
scan nginx:1.24 for vulnerabilities
generate sbom for redis:7
```

### FinOps / Cost Analysis

> **Tip - Built-in workload right-sizing:**
> The app computes CPU/memory recommendations in-process from Prometheus usage history, with metrics-server as a fallback. No external right-sizing controller, VPA install, namespace labels, or dashboard port-forward is required. Open `#rightsizing` in the UI or call `/api/right-sizing/summary`.

```bash
# Full cost summary
curl http://localhost:8000/api/finops/summary | jq .
# {"total_nodes": 2, "total_cost_per_month": "1.8.24",
#  "avg_efficiency_pct": .4, "wasted_namespaces": ["kube-system","monitoring"]}

# Per-namespace costs
curl http://localhost:8000/api/finops/namespaces

# Customise pricing
kubectl set env deployment/k8s-ai-agent -n ai \
  NODE_COST_USD_PER_HOUR=0.15 \
  NODE_COST_MAP='{"node-1":0.15,"node-2":0.096}'

# Chat
cost analysis
show namespace costs
which namespaces are wasting the most resources?
```

### GitOps / ArgoCD Integration

```bash
# Connect ArgoCD
kubectl set env deployment/k8s-ai-agent -n ai \
  ARGOCD_URL=https://argocd.example.com \
  ARGOCD_TOKEN=$(argocd account generate-token --account k8s-ai-sre)

# Configure ArgoCD webhook notification (in ArgoCD → Settings → Notifications)
# Trigger: app.deployed, app.sync.failed
# Endpoint: POST http://k8s-ai-agent.ai.svc.cluster.local:8000/api/gitops/webhook

# List applications
curl http://localhost:8000/api/gitops/applications

# Deployment history
curl 'http://localhost:8000/api/gitops/deployments?limit=20' | jq '.deployments[]'

# Correlate deployments with an incident
curl http://localhost:8000/api/gitops/incidents/42/deployments

# Chat
deployment history last 24 hours
what was deployed before the outage?
argocd application status
```

### Auto-Remediation

```bash
# Start with dry-run ALWAYS
kubectl set env deployment/k8s-ai-agent -n ai \
  REMEDIATION_ENABLED=true \
  REMEDIATION_DRY_RUN=true \
  REMEDIATION_NS_WHITELIST=staging

# Manually trigger an action (dry-run)
curl -X POST http://localhost:8000/api/remediation/execute \
  -H 'Content-Type: application/json' \
  -d '{"action":"restart_deployment","namespace":"staging",
       "target":"payment-api","triggered_by":"manual"}'

# Check audit log
curl 'http://localhost:8000/api/remediation/log?limit=10'

# Enable live mode (after testing dry-run)
kubectl set env deployment/k8s-ai-agent -n ai REMEDIATION_DRY_RUN=false

# Chat
auto-remediation log
remediation config
```

### Alertmanager Auto-RCA

Every alert that fires → automatic root cause analysis → Slack/Teams/PagerDuty.

```bash
# Check current maintenance status (suppresses notifications)
curl http://localhost:8000/api/maintenance

# Simulate an alert for testing
curl -X POST http://localhost:8000/api/alertmanager/webhook \
  -H 'Content-Type: application/json' \
  -d '{
    "alerts": [{
      "status": "firing",
      "labels": {"alertname":"KubePodCrashLooping","pod":"payment-api-xyz",
                 "namespace":"production","severity":"critical"},
      "annotations": {"description": "Pod is crash looping"}
    }]
  }'
```

---

## Alertmanager Integration

Point Alertmanager at the webhook receiver. Every firing alert triggers automatic LLM-based RCA.

### Standard Prometheus Alertmanager

```yaml
# alertmanager.yaml
route:
  receiver: default
  routes:
  - match:
      severity: critical
    receiver: k8s-ai-sre
  - match:
      severity: warning
    receiver: k8s-ai-sre

receivers:
- name: default
  # ... your existing receiver
- name: k8s-ai-sre
  webhook_configs:
  - url: http://k8s-ai-agent.ai.svc.cluster.local:8000/api/alertmanager/webhook
    send_resolved: true
    max_alerts: 10
```

### Alertmanager → Auto-Remediation

Remediation actions are triggered automatically for known alert patterns:

| Alert Name | Action |
|---|---|
| `KubePodCrashLooping` | `restart_deployment` |
| `KubePodNotReady` | `kill_pod` (restarts via ReplicaSet) |
| `KubeNodeNotReady` | `cordon_node` |
| `ContainerOOMKilled` | `restart_deployment` |
| `KubeDeploymentReplicasMismatch` | `restart_deployment` |

Requires: `REMEDIATION_ENABLED=true` and the alert's `namespace` must be in `REMEDIATION_NS_WHITELIST`.

---

## Confluence SOP / RAG Setup

Index your team's runbooks from Confluence so the AI cites your own procedures during RCA.

```bash
# Build/deploy the full image target so local RAG dependencies are present:
# docker build --target full -t k8s-ai-agent:rag-full ./app

# Set credentials and page scope
export CONFLUENCE_URL=https://yourcompany.atlassian.net/wiki
export CONFLUENCE_USER=your.email@company.com
export CONFLUENCE_TOKEN=your-api-token   # Atlassian API token
export CONFLUENCE_SPACES=SRE             # comma-separated space keys
# Optional alternatives:
# export CONFLUENCE_PAGE_IDS=12.456,789012
# export CONFLUENCE_LABELS=runbook,sop
# export CONFLUENCE_CQL='type=page AND space="SRE" AND label="runbook"'
export RAG_STORE_PATH=/data/rag
export RAG_AUTO_SEED=false              # set true only if startup should seed built-in docs

# Index pages from the UI with RAG Knowledge -> Sync Pages, or use the API:
# POST /api/rag/confluence/test
# POST /api/rag/confluence/sync

# CLI alternative: index pages manually (run once, then re-run on updates)
python -c "
import os, sys
sys.path.insert(0, 'app')
from confluence_loader import ConfluenceLoader
from rag_store import index_documents
docs = ConfluenceLoader().load_all()
indexed = index_documents(docs)
print(f'Indexed {indexed} chunks from {len(docs)} loaded chunks into the local knowledge store')
"

# Or inside the running pod
kubectl exec -n ai deploy/k8s-ai-agent -- python -c "
from confluence_loader import ConfluenceLoader
from rag_store import index_documents
docs = ConfluenceLoader().load_all()
print(index_documents(docs))
"
```

After indexing, RAG context is **automatically injected** into every LLM prompt when relevant runbook chunks are found.

---

## Example Test Scenario YAMLs

Apply these to your cluster to generate real incidents the AI can diagnose.

### Scenario 1 — CrashLoopBackOff

A container that crashes 5 seconds after start, triggering `CrashLoopBackOff`.

```yaml
# crashloop-demo.yaml  (already in repo root)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: crashloop-demo
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: crashloop-demo
  template:
    metadata:
      labels:
        app: crashloop-demo
    spec:
      containers:
      - name: crash
        image: busybox:1.35
        command: ["/bin/sh", "-c"]
        args: ["echo Starting && sleep 5 && echo Crashing && exit 1"]
        resources:
          requests: {memory: 64Mi, cpu: 100m}
          limits:  {memory: 128Mi, cpu: 200m}
        livenessProbe:
          exec:
            command: ["false"]
          initialDelaySeconds: 5
          periodSeconds: 10
```

```bash
kubectl apply -f crashloop-demo.yaml
# Wait ~.0s then ask:
# "why is crashloop-demo crashing?"
# "analyze pod crashloop-demo-xxx"
kubectl delete -f crashloop-demo.yaml   # cleanup
```

---

### Scenario 2 — OOMKilled

A Python process that allocates memory unboundedly, triggering OOMKill.

```yaml
# oom-test.yaml  (already in repo root)
apiVersion: v1
kind: Pod
metadata:
  name: memory-leak-demo
  namespace: ai
spec:
  containers:
  - name: leak
    image: python:3.12-slim
    command: [python, -c]
    args:
    - |
      data = []
      while True:
          data.append("A" * 10**6)
    resources:
      requests: {memory: 64Mi, cpu: 50m}
      limits:   {memory: 128Mi, cpu: 100m}
```

```bash
kubectl apply -f oom-test.yaml
# Wait ~60s for OOMKill then ask:
# "why did memory-leak-demo get killed?"
# "cluster health"
kubectl delete -f oom-test.yaml
```

---

### Scenario . — ImagePullBackOff

```yaml
# broken-app.yaml  (already in repo root)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: broken-app
  namespace: ai
spec:
  replicas: 1
  selector:
    matchLabels:
      app: broken-app
  template:
    metadata:
      labels:
        app: broken-app
    spec:
      containers:
      - name: broken
        image: nginx:not-a-real-tag-99999
        imagePullPolicy: Always
```

```bash
kubectl apply -f broken-app.yaml
# Immediately ask:
# "why is broken-app in ImagePullBackOff?"
kubectl delete -f broken-app.yaml
```

---

### Scenario 4 — Pending Pod (Insufficient Resources)

```yaml
# pending-demo.yaml
apiVersion: v1
kind: Pod
metadata:
  name: pending-demo
  namespace: default
spec:
  containers:
  - name: hungry
    image: nginx:1.25
    resources:
      requests:
        memory: "999Gi"   # will never fit
        cpu: "999"
      limits:
        memory: "999Gi"
        cpu: "999"
```

```bash
kubectl apply -f pending-demo.yaml
# Ask: "why is pending-demo stuck in Pending?"
# "analyze pod pending-demo"
kubectl delete -f pending-demo.yaml
```

---

### Scenario 5 — Liveness Probe Failure (Restart Loop)

```yaml
# probe-fail.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: probe-fail
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: probe-fail
  template:
    metadata:
      labels:
        app: probe-fail
    spec:
      containers:
      - name: app
        image: nginx:1.25
        ports:
        - containerPort: 80
        livenessProbe:
          httpGet:
            path: /does-not-exist
            port: 80
          initialDelaySeconds: 5
          periodSeconds: 10
          failureThreshold: 2
        resources:
          requests: {memory: 64Mi, cpu: 50m}
          limits:   {memory: 128Mi, cpu: 100m}
```

```bash
kubectl apply -f probe-fail.yaml
# Wait ~.0s then ask:
# "why does probe-fail keep restarting?"
# "cluster health"
kubectl delete -f probe-fail.yaml
```

---

### Scenario 6 — Service with No Matching Pods (Traffic Black-hole)

```yaml
# broken-svc.yaml
apiVersion: v1
kind: Service
metadata:
  name: broken-service
  namespace: default
spec:
  selector:
    app: does-not-exist    # no pods match this
  ports:
  - port: 80
    targetPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: broken-service
  namespace: default
spec:
  replicas: 2
  selector:
    matchLabels:
      app: real-app        # different label — selector mismatch
  template:
    metadata:
      labels:
        app: real-app
    spec:
      containers:
      - name: app
        image: nginx:1.25
        resources:
          requests: {memory: 64Mi, cpu: 50m}
```

```bash
kubectl apply -f broken-svc.yaml
# Ask: "why is broken-service getting no traffic?"
# "cluster health"
kubectl delete -f broken-svc.yaml
```

---

### Scenario 7 — Deployment Stuck (Unavailable Replicas)

```yaml
# stuck-deploy.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: stuck-deploy
  namespace: default
spec:
  replicas: .
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
  selector:
    matchLabels:
      app: stuck-deploy
  template:
    metadata:
      labels:
        app: stuck-deploy
    spec:
      containers:
      - name: app
        image: nginx:99.99.99  # bad image — new pods fail
        resources:
          requests: {memory: 64Mi, cpu: 50m}
```

```bash
# First deploy a working version
kubectl create deployment stuck-deploy --image=nginx:1.25 -n default
# Then apply the bad update
kubectl apply -f stuck-deploy.yaml
# Ask: "why is stuck-deploy rollout stuck?"
kubectl delete deployment stuck-deploy -n default
```

---

### Scenario 8 — Resource Quota Exceeded

```yaml
# quota-test.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: quota-test
---
apiVersion: v1
kind: ResourceQuota
metadata:
  name: tight-quota
  namespace: quota-test
spec:
  hard:
    requests.cpu: "100m"
    requests.memory: "128Mi"
    pods: "2"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: quota-breaker
  namespace: quota-test
spec:
  replicas: 5           # quota allows only 2 pods
  selector:
    matchLabels:
      app: quota-breaker
  template:
    metadata:
      labels:
        app: quota-breaker
    spec:
      containers:
      - name: app
        image: nginx:1.25
        resources:
          requests: {memory: 64Mi, cpu: 50m}
          limits:   {memory: 128Mi, cpu: 100m}
```

```bash
kubectl apply -f quota-test.yaml
# Ask: "why are pods in quota-test namespace pending?"
kubectl delete namespace quota-test
```

---

### Scenario 9 — PersistentVolumeClaim Stuck (Unbound PVC)

```yaml
# unbound-pvc.yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: unbound-pvc
  namespace: default
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: does-not-exist   # no StorageClass
  resources:
    requests:
      storage: 10Gi
---
apiVersion: v1
kind: Pod
metadata:
  name: pvc-demo
  namespace: default
spec:
  containers:
  - name: app
    image: nginx:1.25
    volumeMounts:
    - name: data
      mountPath: /data
    resources:
      requests: {memory: 64Mi, cpu: 50m}
  volumes:
  - name: data
    persistentVolumeClaim:
      claimName: unbound-pvc
```

```bash
kubectl apply -f unbound-pvc.yaml
# Ask: "why is pvc-demo stuck in Pending?"
# "why is unbound-pvc not bound?"
kubectl delete -f unbound-pvc.yaml
```

---

### Scenario 10 — High Restart Count (Testing Anomaly Detector)

```yaml
# flapping-app.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: flapping-app
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: flapping-app
  template:
    metadata:
      labels:
        app: flapping-app
    spec:
      containers:
      - name: app
        image: busybox:1.35
        command: ["/bin/sh", "-c"]
        args: ["sleep 10 && exit 1"]  # restarts every ~10s
        resources:
          requests: {memory: .2Mi, cpu: 50m}
          limits:   {memory: 64Mi,  cpu: 100m}
```

```bash
kubectl apply -f flapping-app.yaml
# Wait 5 minutes for restart count to build up
# The anomaly detector will flag this if PROMETHEUS_URL is set
# Or manually trigger a scan:
curl -X POST http://localhost:8000/api/anomalies/scan
curl http://localhost:8000/api/anomalies?active_only=true
# Ask: "are there any anomalies in the cluster?"
kubectl delete -f flapping-app.yaml
```

---

### Running All Scenarios at Once

```bash
# Apply all test scenarios
for f in crashloop-demo.yaml oom-test.yaml broken-app.yaml; do
    kubectl apply -f $f
done

# Wait 2 minutes for issues to materialise
sleep 120

# Ask the AI
curl -X POST http://localhost:8000/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"cluster health"}]}' \
  | grep -v '^data:' | jq -r '.content // .response // .'

# Cleanup
for f in crashloop-demo.yaml oom-test.yaml broken-app.yaml; do
    kubectl delete -f $f --ignore-not-found
done
```

---

## Built-In Right-Sizing

The app includes a passive workload recommender. It discovers Deployments, StatefulSets, and DaemonSets, reads current resource requests/limits, and computes VPA-shaped recommendations directly from Prometheus usage history. If Prometheus is not configured, it falls back to a live metrics-server sample.

No external right-sizing controller, VPA CRDs, namespace labels, mutating webhook, or separate dashboard is required.

### API

```bash
# Cluster-wide summary grouped by namespace
curl "http://localhost:8000/api/right-sizing/summary?window=2d&step=10m" | jq .

# Single namespace
curl "http://localhost:8000/api/right-sizing/summary?namespace=production" | jq .

# Data source and config diagnostics
curl http://localhost:8000/api/right-sizing/diagnostics | jq .
```

Each recommendation includes:

| Field | Meaning |
|---|---|
| `lower_bound` / `target` / `upper_bound` | VPA-style recommendation bands |
| `guaranteed` | Requests and limits set to the target |
| `burstable` | Requests set to lower bound and limits set to upper bound |
| `kubectl` | Copy-ready `kubectl set resources` command |
| `cpu_save_m` / `mem_save_mi` | Estimated reclaimable requested resources |

### Helm

```bash
# Any Kubernetes cluster
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace

# Local clusters: kind, minikube, k.d
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-local.yaml

# OpenShift route support
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai --create-namespace \
  -f ./chart/k8s-ai-sre/values-openshift.yaml
```

Right-sizing settings are exposed under `config.rightSizing`:

```yaml
config:
  rightSizing:
    window: "2d"
    step: "10m"
    includeNamespaces: ""
    excludeNamespaces: ""
    excludeContainers: "istio-proxy,linkerd-proxy"
```

### Applying a Recommendation

```bash
kubectl set resources deployment/payment-api -n production \
  --containers=app \
  --requests=cpu=120m,memory=256Mi \
  --limits=cpu=500m,memory=512Mi
```

## Local release signing

Use [the release public key](https://raw.githubusercontent.com/krishnamanaiducloud/k8s-ai-sre/main/cosign.pub) to verify signatures from this signing identity.
The fingerprint is the uppercase SHA-256 of the DER SubjectPublicKeyInfo.
It is `58B25BCD190E2D6905DCCA4B012EAB6F4B8903FFEE044FB5266FBDC5296379D1`. A chart annotation alone cannot establish a signature.

After the product tests, scans and local installation checks, review both
OCI manifest digests against the build evidence. Use Python 3.10+, PyYAML,
OpenSSL, ORAS and Cosign 3 in a trusted local terminal. Set `COSIGN_KEY`
to the path of the encrypted private key outside Git. Use the same version
for the chart, appVersion and production image. Preserve existing tags.
The following step is mandatory for a release to succeed.

```sh
python3 scripts/sign_release.py "$VERSION" "$IMAGE_DIGEST" "$CHART_DIGEST" || exit 1
python3 scripts/sign_release.py --verify-only "$VERSION" "$IMAGE_DIGEST" "$CHART_DIGEST" || exit 1
```

Before uploading, use `--preflight` with the same arguments to check the version, key and signing inputs. Publish only unused tags. Confirm the anonymous installation after signing.

The first command prompts locally and publishes legacy Cosign signatures by
digest. Both commands check the tag bindings, public key, Helm layer and
verified signatures. Stop on any failure. Never overwrite a release to retry
signing. For older releases with independent version numbers, verify the
exact manifest references from the release record directly.

```sh
cosign verify --new-bundle-format=false --key cosign.pub "docker.io/mohankrishna999/k8s-ai-agent@$IMAGE_DIGEST"
cosign verify --new-bundle-format=false --key cosign.pub "registry-1.docker.io/mohankrishna999/k8s-ai-sre@$CHART_DIGEST"
```
