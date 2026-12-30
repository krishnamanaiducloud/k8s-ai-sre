"""Core models for Pipeline Factory."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class PipelineRunStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELED = "canceled"
    SKIPPED = "skipped"
    TIMED_OUT = "timed_out"
    UNKNOWN = "unknown"


class ProviderCapabilities(BaseModel):
    """Machine-readable capability matrix for a pipeline provider."""

    provider: str

    supports_repository_inspection: bool = False
    supports_change_requests: bool = False
    supports_native_lint: bool = False
    supports_preview_or_expansion: bool = False
    supports_manual_approval: bool = False
    supports_reusable_templates: bool = False
    supports_child_pipelines: bool = False
    supports_cross_project_triggers: bool = False
    supports_schedules: bool = False
    supports_matrix_execution: bool = False
    supports_oidc: bool = False
    supports_protected_environments: bool = False
    supports_pipeline_trigger_api: bool = False
    supports_job_logs: bool = False
    supports_pipeline_cancellation: bool = False
    supports_dynamic_pipelines: bool = False
    supports_deployment_environments: bool = False
    supports_artifact_promotion: bool = False
    supports_secret_manager: bool = False
    supports_native_runner_management: bool = False

    # Thin entrypoint and reuse capabilities
    supports_thin_entrypoint: bool = False
    supports_version_pinning: bool = False
    supports_shared_steps: bool = False
    supports_shared_jobs: bool = False
    supports_shared_stages: bool = False
    supports_shared_variables: bool = False
    supports_component_or_module_import: bool = False
    supports_composite_actions: bool = False
    supports_orb_reuse: bool = False
    supports_pipe_reuse: bool = False
    supports_template_inheritance: bool = False
    supports_library_import: bool = False

    unsupported_capabilities: list[str] = Field(default_factory=list)
    implementation_notes: list[str] = Field(default_factory=list)
    capability_warnings: list[str] = Field(default_factory=list)


class PipelineContext(BaseModel):
    """Context for pipeline generation."""

    source_provider: str = Field(description="Git provider: github, gitlab, bitbucket, azure_repos")
    pipeline_provider: str = Field(description="Pipeline provider identifier")

    # Application repository
    repository: str = Field(description="Repository URL or identifier")
    source_branch: str | None = Field(
        default="main", description="Application source branch that triggers/runs the pipeline"
    )

    # Shared pipeline library/template repository (separate from application repo)
    shared_template_repository: str | None = Field(
        default=None, description="Repository containing reusable organization pipelines"
    )
    shared_template_ref: str | None = Field(
        default=None, description="Tag, commit, or branch containing the reusable pipeline implementation"
    )
    shared_template_path: str | None = Field(
        default=None,
        description="Workflow, template, component, task, module, library, or pipeline file path within shared repo",
    )
    shared_template_type: Literal["tag", "commit", "branch"] | None = Field(
        default=None, description="Reference type for shared template"
    )
    custom_prompt: str | None = Field(
        default=None, description="User-authored generation prompt or pipeline customization instructions"
    )

    # Legacy field (keep for backward compat)
    branch: str | None = Field(default="main", description="Deprecated: use source_branch")

    pipeline_location: str | None = Field(default=None, description="Path to pipeline file")
    namespace: str | None = Field(default=None, description="Kubernetes namespace if applicable")
    cluster: str | None = Field(default=None, description="Cluster name if applicable")
    environment: str | None = Field(default=None, description="Target environment")
    application_type: Literal["java", "nodejs", "python", "go", "dotnet", "terraform", "generic"] = "generic"
    build_tool: str | None = Field(
        default=None,
        description="Build tool: maven, gradle, npm, yarn, pip, poetry, go-mod, cargo, dotnet-cli, terraform",
    )
    runtime_version: str | None = Field(default=None, description="Runtime version string")
    dockerfile_path: str | None = Field(default=None)
    chart_path: str | None = Field(default=None)
    use_oidc: bool = Field(default=False)
    use_manual_approval: bool = Field(default=True)
    use_canary: bool = Field(default=False)
    use_blue_green: bool = Field(default=False)
    enable_security_scan: bool = Field(default=True)
    enable_sast: bool = Field(default=True)
    enable_dast: bool = Field(default=False)
    generate_shared_library: bool = Field(
        default=False, description="Generate reusable implementation files as part of output"
    )
    use_thin_entrypoint: bool = Field(
        default=True, description="Generate minimal entry pipeline that delegates to shared library"
    )
    extra_config: dict[str, Any] = Field(default_factory=dict)


class PipelineSpecification(BaseModel):
    """Provider-neutral pipeline specification."""

    name: str
    description: str | None = None
    stages: list[PipelineStage] = Field(default_factory=list)
    triggers: list[PipelineTrigger] = Field(default_factory=list)
    variables: dict[str, str] = Field(default_factory=dict)
    secrets: list[str] = Field(default_factory=list)
    environment_variables: dict[str, str] = Field(default_factory=dict)
    artifacts: list[ArtifactSpec] = Field(default_factory=list)
    caches: list[str] = Field(default_factory=list)
    reusable_components: list[ReusableComponentSpec] = Field(default_factory=list)
    dependencies: list[DependencySpec] = Field(default_factory=list)
    notifications: list[NotificationSpec] = Field(default_factory=list)
    policies: list[PolicySpec] = Field(default_factory=list)
    deploy_targets: list[DeployTarget] = Field(default_factory=list)
    rollback_strategy: RollbackSpec | None = None
    timeout_minutes: int | None = Field(default=None)
    concurrency_control: ConcurrencySpec | None = None


class PipelineStage(BaseModel):
    id: str
    name: str
    type: Literal[
        "build", "test", "scan", "deploy", "approval", "notification", "rollback", "verify", "package", "publish"
    ]
    jobs: list[PipelineJob] = Field(default_factory=list)
    needs: list[str] = Field(default_factory=list)
    condition: str | None = None
    environment: str | None = None
    timeout_minutes: int | None = None
    allow_failure: bool = False


class PipelineJob(BaseModel):
    id: str
    name: str
    steps: list[PipelineStep] = Field(default_factory=list)
    image: str | None = None
    runner: str | None = None
    timeout_minutes: int | None = None
    parallel: int = 1
    environment: dict[str, str] = Field(default_factory=dict)
    artifacts: list[str] = Field(default_factory=list)
    caches: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    allow_failure: bool = False
    when: Literal["on_success", "on_failure", "always", "manual", "delayed"] = "on_success"


class PipelineStep(BaseModel):
    name: str
    command: str | list[str] | None = None
    script: str | None = None
    uses: str | None = None
    with_: dict[str, Any] = Field(default_factory=dict, alias="with")
    env: dict[str, str] = Field(default_factory=dict)
    working_directory: str | None = None
    condition: str | None = None
    timeout_minutes: int | None = None
    allow_failure: bool = False

    class Config:
        populate_by_name = True


class PipelineTrigger(BaseModel):
    type: Literal["push", "pull_request", "schedule", "webhook", "api", "manual", "tag", "merge_request"]
    branches: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    schedule: str | None = None
    webhook_secret: str | None = None


class ArtifactSpec(BaseModel):
    name: str
    path: str
    type: Literal["docker_image", "helm_chart", "archive", "sbom", "report", "generic"] = "generic"
    retention_days: int | None = None


class ReusableComponentSpec(BaseModel):
    name: str
    type: Literal["template", "orb", "pipe", "task", "command", "meta_runner", "plugin"]
    source: str | None = None
    version: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)


class DependencySpec(BaseModel):
    upstream: str
    downstream: str
    type: Literal["needs", "trigger", "artifact"] = "needs"


class NotificationSpec(BaseModel):
    type: Literal["slack", "email", "teams", "pagerduty", "sns", "webhook"]
    target: str
    events: list[Literal["success", "failure", "always", "fixed"]] = Field(default_factory=list)
    condition: str | None = None


class PolicySpec(BaseModel):
    name: str
    type: Literal["opa", "gate", "approval", "security", "compliance"]
    config: dict[str, Any] = Field(default_factory=dict)


class DeployTarget(BaseModel):
    name: str
    type: Literal["kubernetes", "helm", "argocd", "cloud_run", "ecs", "lambda", "static", "vm"]
    namespace: str | None = None
    cluster: str | None = None
    environment: str | None = None
    region: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)


class RollbackSpec(BaseModel):
    strategy: Literal["automatic", "manual", "canary_rollback", "blue_green_rollback"] = "manual"
    steps: list[str] = Field(default_factory=list)
    conditions: list[str] = Field(default_factory=list)


class ConcurrencySpec(BaseModel):
    group: str
    cancel_in_progress: bool = False
    max_parallel: int | None = None


class PlaceholderValue(BaseModel):
    key: str
    description: str
    default: str | None = None
    required: bool = True
    type: Literal[
        "string", "secret", "boolean", "number", "enum", "repository", "ref", "path", "credential", "environment"
    ] = "string"
    allowed_values: list[str] | None = None
    sensitive: bool = False
    suggested_source: str | None = None
    validation_rule: str | None = None
    referenced_files: list[str] = Field(default_factory=list)
    resolved: bool = False


class GeneratedFile(BaseModel):
    path: str
    category: Literal[
        "entrypoint",
        "shared_template",
        "shared_stage",
        "shared_job",
        "shared_step",
        "script",
        "config",
        "documentation",
        "specification",
        "validation",
        "placeholder",
        "infrastructure",
        "task",
        "pipeline",
        "trigger",
        "input_set",
        "variable_template",
    ] = "entrypoint"
    content: str = ""
    description: str | None = None


class ValidationCheck(BaseModel):
    name: str
    status: Literal["passed", "failed", "warning", "not_run", "skipped"] = "not_run"
    message: str | None = None


class ValidationResult(BaseModel):
    valid: bool
    level: Literal["offline", "provider_api", "test_execution"] = "offline"
    provider_reachable: bool = False
    provider_validation_performed: bool = False
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    placeholder_issues: list[str] = Field(default_factory=list)
    capability_warnings: list[str] = Field(default_factory=list)
    checks: list[ValidationCheck] = Field(default_factory=list)


class ChangeRequestResult(BaseModel):
    success: bool
    pr_url: str | None = None
    pr_number: int | None = None
    branch: str | None = None
    message: str | None = None
    source_provider: str | None = None
    error: str | None = None


class TriggerResult(BaseModel):
    success: bool
    run_id: str | None = None
    run_url: str | None = None
    status: PipelineRunStatus = PipelineRunStatus.UNKNOWN
    message: str | None = None
    error: str | None = None


class MonitorResult(BaseModel):
    run_id: str
    status: PipelineRunStatus
    stages: list[StageStatus] = Field(default_factory=list)
    duration_seconds: float | None = None
    url: str | None = None
    logs: dict[str, str] = Field(default_factory=dict)
    failure_analysis: FailureAnalysis | None = None
    provider_metadata: dict[str, Any] = Field(default_factory=dict)


class StageStatus(BaseModel):
    id: str
    name: str
    status: PipelineRunStatus
    started_at: str | None = None
    finished_at: str | None = None
    jobs: list[JobStatus] = Field(default_factory=list)


class JobStatus(BaseModel):
    id: str
    name: str
    status: PipelineRunStatus
    started_at: str | None = None
    finished_at: str | None = None
    logs_url: str | None = None


class FailureAnalysis(BaseModel):
    stage: str | None = None
    job: str | None = None
    step: str | None = None
    error_summary: str | None = None
    suggested_fix: str | None = None
    repair_proposals: list[str] = Field(default_factory=list)
    bounded_attempts: int = 3
    audit_metadata: dict[str, Any] = Field(default_factory=dict)
