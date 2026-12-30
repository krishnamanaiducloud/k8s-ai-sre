"""Generator and studio endpoints — Dockerfile, Platform Blueprint, Visualization Studio, Right Sizing.

Covers: /api/dockerfile/*, /api/platform-blueprint/*, /api/viz/templates,
/api/viz/query, /api/viz/build, /api/viz/ai, /api/viz/export, /api/viz/saved,
/api/right-sizing/*.
"""

import asyncio
from fastapi import APIRouter
from pydantic import BaseModel

from executor import executor as _executor

import dockerfile_generator
import platform_blueprint_studio
import visualization_studio
import right_sizing

router = APIRouter(tags=["generators"])


# ═══════════════════════════════════════════════════════════════════════
# Pydantic models
# ═══════════════════════════════════════════════════════════════════════


class DockerfileSpec(BaseModel):
    architecture: str = "single"
    deployment_profile: str = "production"
    base_variant: str = "auto"
    language: str = "python"
    framework: str | None = None
    package_manager: str | None = None
    version: str | None = None
    app_name: str = "app"
    port: int | None = None
    hardening: str = "hardened"
    uid: int | None = None
    gid: int | None = None
    health_path: str = "/healthz"
    app_dir: str | None = None
    start_command: str | None = None
    backend_path: str | None = None
    frontend_path: str | None = None
    frontend_dist: str | None = None
    frontend_build_command: str | None = None
    backend_entry: str | None = None
    binary_name: str | None = None
    alpine_version: str | None = None
    frontend_node_version: str | None = None
    rust_version: str | None = None
    include_tini: bool = True
    openshift: bool = False
    include_debug_tools: bool = False
    remove_package_managers: bool = True
    install_runtime_packages: bool = True
    build_args: dict | list[str] | str | None = None
    env_vars: dict | list[str] | str | None = None
    labels: dict | list[str] | str | None = None
    additional_expose_ports: list[int] | str | None = None
    runtime_run_commands: list[str] | str | None = None
    entrypoint_override: str | None = None
    cmd_override: str | None = None
    stop_signal: str | None = "SIGTERM"
    healthcheck_interval: str = "30s"
    healthcheck_timeout: str = "5s"
    healthcheck_start_period: str = "10s"
    healthcheck_retries: int = 3
    healthcheck_command: str | None = None
    use_custom_images: bool = False
    custom_deps_image: str | None = None
    custom_build_image: str | None = None
    custom_backend_image: str | None = None
    custom_frontend_image: str | None = None
    custom_runtime_image: str | None = None
    target_platform: str = "generic"
    stage_mode: str = "three-stage"
    runtime_family: str = "auto"
    preset_id: str | None = None
    app_description: str | None = None
    auto_apply_ai: bool = True
    buildkit_enabled: bool = True
    buildkit_cache_mounts: bool = True
    buildkit_secret_ids: list[str] | str | None = None
    buildkit_ssh_mount: bool = False
    buildkit_bind_mounts: list[str] | str | None = None
    buildkit_npmrc_secret: bool = False
    builder_image: str | None = None
    runtime_image: str | None = None
    dependency_manifest_files: list[str] | str | None = None
    dependency_install_command: str | None = None
    source_copy_paths: list[str] | str | None = None
    build_command: str | None = None
    test_command: str | None = None
    lint_command: str | None = None
    security_scan_command: str | None = None
    artifact_paths: list[str] | str | None = None
    runtime_copy_paths: list[str] | str | None = None
    volumes: list[str] | str | None = None
    working_directory: str | None = None
    non_root_strategy: str | None = None
    random_uid_compatible: bool = False
    non_root_user: bool = True
    read_only_rootfs: bool = True
    tmp_writable_dirs: str | None = "/tmp"
    drop_capabilities: bool = True
    no_new_privileges: bool = True
    remove_shell: bool = False
    minimal_ca_certificates: bool = True
    pinned_package_versions: bool = False
    checksum_verification: bool = False
    include_supply_chain: bool = True
    include_cosign: bool = True
    include_route: bool = False
    dockerignore_extra: list[str] | str | None = None
    allow_local_build_output: bool = False
    runtime_packages: list[str] | None = None
    include_healthcheck: bool = True
    include_sbom: bool = True
    extra_labels: dict | None = None


class PlatformBlueprintGenerateSpec(BaseModel):
    prompt: str = ""
    cloud_provider: str = ""
    platform: str = ""
    diagram_type: str = "full"
    components: list[str] | str | None = None
    use_ai: bool = True
    assumptions: dict | None = None


class PlatformBlueprintReverseSpec(BaseModel):
    source_text: str = ""
    source_type: str = "auto"
    cloud_provider: str = ""
    assumptions: dict | None = None


class PlatformBlueprintGraphSpec(BaseModel):
    architecture_json: dict | str | None = None
    graph: dict | str | None = None
    cloud_provider: str = ""
    assumptions: dict | None = None


class PlatformBlueprintDiffSpec(BaseModel):
    current_architecture: dict | str | None = None
    target_architecture: dict | str | None = None


class VisualizationStudioSpec(BaseModel):
    id: str | None = None
    title: str | None = None
    description: str | None = None
    data_source: str | None = None
    metric: str | None = None
    chart_type: str | None = None
    filters: dict | None = None
    aggregation: str | None = None
    group_by: str | None = None
    time_range: str | None = None
    compare_range: str | None = None
    formula: str | None = None
    topology_type: str | None = None
    template: str | None = None
    mode: str | None = None
    metric_x: str | None = None
    metric_y: str | None = None
    refresh_rate: str | None = None
    owner: str | None = None
    tags: list[str] | str | None = None
    config: dict | None = None
    refresh: bool = False
    include_raw: bool = False


class VisualizationAiSpec(BaseModel):
    prompt: str = ""
    use_ai: bool = True


class VisualizationExportSpec(BaseModel):
    format: str = "json"
    result: dict | None = None
    dashboard: dict | None = None
    data_source: str | None = None
    metric: str | None = None
    chart_type: str | None = None
    filters: dict | None = None
    aggregation: str | None = None
    group_by: str | None = None
    time_range: str | None = None
    formula: str | None = None


class VisualizationDashboardSpec(BaseModel):
    dashboard: dict | None = None
    id: str | None = None
    title: str | None = None
    owner: str | None = None
    widgets: list[dict] | None = None
    tags: list[str] | str | None = None
    pinned: bool = False


# ═══════════════════════════════════════════════════════════════════════
# Dockerfile Generator
# ═══════════════════════════════════════════════════════════════════════


@router.get("/api/dockerfile/catalog")
async def api_dockerfile_catalog():
    """Selection catalog (languages, frameworks, package managers, hardening
    profiles) used to render the Dockerfile generator UI form."""
    return dockerfile_generator.list_catalog()


@router.post("/api/dockerfile/generate")
async def api_dockerfile_generate(spec: DockerfileSpec):
    """Generate a hardened, multi-stage Dockerfile + .dockerignore, k8s
    securityContext, build/scan commands, and a CIS security checklist."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: dockerfile_generator.generate(spec.dict()))


# ═══════════════════════════════════════════════════════════════════════
# Platform Blueprint Studio
# ═══════════════════════════════════════════════════════════════════════


@router.get("/api/platform-blueprint/catalog")
async def api_platform_blueprint_catalog():
    """Catalog used by Platform Blueprint Studio selectors and presets."""
    return platform_blueprint_studio.get_catalog()


@router.get("/api/platform-blueprint/tool-info")
async def api_platform_blueprint_tool_info():
    """Agent tool metadata for Platform Blueprint Studio."""
    return platform_blueprint_studio.tool_info()


@router.post("/api/platform-blueprint/generate")
async def api_platform_blueprint_generate(spec: PlatformBlueprintGenerateSpec):
    """Generate deterministic architecture JSON and render it to all diagram formats."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: platform_blueprint_studio.generate_blueprint(spec.dict()))


@router.post("/api/platform-blueprint/reverse")
async def api_platform_blueprint_reverse(spec: PlatformBlueprintReverseSpec):
    """Reverse engineer Kubernetes YAML, Helm, Terraform, Compose, Dockerfiles, or OpenShift templates."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: platform_blueprint_studio.reverse_engineer(spec.dict()))


@router.post("/api/platform-blueprint/render")
async def api_platform_blueprint_render(spec: PlatformBlueprintGraphSpec):
    """Re-render an edited canonical architecture graph."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: platform_blueprint_studio.render_architecture(spec.dict()))


@router.post("/api/platform-blueprint/validate")
async def api_platform_blueprint_validate(spec: PlatformBlueprintGraphSpec):
    """Validate architecture JSON and return findings plus remediation guidance."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: platform_blueprint_studio.validate_architecture(spec.dict()))


@router.post("/api/platform-blueprint/cost")
async def api_platform_blueprint_cost(spec: PlatformBlueprintGraphSpec):
    """Estimate monthly cost for a canonical architecture graph."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: platform_blueprint_studio.estimate_cost(spec.dict()))


@router.post("/api/platform-blueprint/diff")
async def api_platform_blueprint_diff(spec: PlatformBlueprintDiffSpec):
    """Compare current and target architecture JSON and produce migration/risk guidance."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: platform_blueprint_studio.compare_architectures(spec.dict()))


# ═══════════════════════════════════════════════════════════════════════
# Visualization Studio
# ═══════════════════════════════════════════════════════════════════════


@router.get("/api/viz/templates")
async def api_viz_studio_templates():
    """Visualization Studio catalog: data sources, metrics, formulas, chart types, and templates."""
    return visualization_studio.catalog()


@router.post("/api/viz/query")
async def api_viz_studio_query(spec: VisualizationStudioSpec):
    """Run a generic Visualization Studio query through source, transform, and renderer metadata layers."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: visualization_studio.query(spec.dict()))


@router.post("/api/viz/build")
async def api_viz_studio_build(spec: VisualizationStudioSpec):
    """Build a visualization, correlation view, topology, or forecast from a declarative definition."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: visualization_studio.build(spec.dict()))


@router.post("/api/viz/ai")
async def api_viz_studio_ai(spec: VisualizationAiSpec):
    """Create a visualization definition and rendered data from natural language."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: visualization_studio.ai(spec.dict()))


@router.post("/api/viz/export")
async def api_viz_studio_export(spec: VisualizationExportSpec):
    """Export Visualization Studio output as JSON, CSV/Excel-compatible CSV, SVG, PNG, PDF, or dashboard JSON."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: visualization_studio.export(spec.dict()))


@router.get("/api/viz/saved")
async def api_viz_studio_saved():
    """List saved Visualization Studio dashboards."""
    return visualization_studio.list_saved()


@router.post("/api/viz/saved")
async def api_viz_studio_save_dashboard(spec: VisualizationDashboardSpec):
    """Create or update a saved Visualization Studio dashboard."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: visualization_studio.save_dashboard(spec.dict()))


@router.delete("/api/viz/saved/{dashboard_id}")
async def api_viz_studio_delete_dashboard(dashboard_id: str):
    """Delete a saved Visualization Studio dashboard."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, lambda: visualization_studio.delete_dashboard(dashboard_id))


# ═══════════════════════════════════════════════════════════════════════
# Right Sizing
# ═══════════════════════════════════════════════════════════════════════


@router.get("/api/right-sizing/summary")
async def api_right_sizing_summary(
    namespace: str = "",
    only_labeled: bool = False,
    include_system: bool = True,
    window: str = right_sizing.WINDOW,
    step: str = right_sizing.STEP,
):
    """VPA-style request/limit recommendations per workload, computed from
    Prometheus usage history (kubectl-top fallback). Grouped by namespace with
    Guaranteed/Burstable QoS presets and reclaimable CPU/memory estimates."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: right_sizing.summary(
            namespace=namespace,
            only_labeled=only_labeled,
            include_system=include_system,
            window=window,
            step=step,
        ),
    )


@router.get("/api/right-sizing/workload")
async def api_right_sizing_workload(
    namespace: str,
    name: str,
    kind: str = "Deployment",
    window: str = right_sizing.WINDOW,
    step: str = right_sizing.STEP,
):
    """Right-sizing detail for a single workload (all containers)."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _executor,
        lambda: right_sizing.workload_detail(namespace, kind, name, window=window, step=step),
    )


@router.get("/api/right-sizing/diagnostics")
async def api_right_sizing_diagnostics():
    """Data-source availability and effective right-sizing configuration."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, right_sizing.diagnostics)
