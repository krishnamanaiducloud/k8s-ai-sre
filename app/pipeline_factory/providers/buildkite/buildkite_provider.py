"""Buildkite Pipeline Factory adapter."""

from __future__ import annotations

import json
import os
import re
from typing import Any

from ...base import BasePipelineProvider
from ...models import (
    ChangeRequestResult,
    MonitorResult,
    PipelineContext,
    PipelineRunStatus,
    PipelineSpecification,
    PlaceholderValue,
    ProviderCapabilities,
    TriggerResult,
    ValidationResult,
)


class BuildkitePipelineProvider(BasePipelineProvider):
    PROVIDER_ID = "buildkite"
    DISPLAY_NAME = "Buildkite"

    @classmethod
    def capabilities(cls) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider=cls.PROVIDER_ID,
            supports_repository_inspection=True,
            supports_change_requests=False,
            supports_native_lint=False,
            supports_preview_or_expansion=False,
            supports_manual_approval=True,
            supports_reusable_templates=True,
            supports_child_pipelines=True,
            supports_cross_project_triggers=True,
            supports_schedules=True,
            supports_matrix_execution=True,
            supports_oidc=False,
            supports_protected_environments=False,
            supports_pipeline_trigger_api=True,
            supports_job_logs=True,
            supports_pipeline_cancellation=True,
            supports_dynamic_pipelines=True,
            supports_deployment_environments=False,
            supports_artifact_promotion=False,
            supports_secret_manager=False,
            supports_native_runner_management=True,
            supports_thin_entrypoint=True,
            supports_version_pinning=True,
            supports_shared_steps=True,
            supports_shared_jobs=True,
            supports_shared_stages=True,
            supports_shared_variables=True,
            supports_component_or_module_import=True,
            supports_template_inheritance=True,
            supports_library_import=False,
            unsupported_capabilities=[
                "supports_oidc",
                "supports_protected_environments",
                "supports_deployment_environments",
                "supports_artifact_promotion",
                "supports_secret_manager",
                "supports_change_requests",
                "supports_native_lint",
            ],
            implementation_notes=[
                "Uses .buildkite/pipeline.yml for pipeline definitions",
                "Supports dynamic pipeline upload",
                "Supports plugins for reusable components",
                "Supports agent queues and tags",
                "Supports block steps for approvals",
            ],
            capability_warnings=[
                "Buildkite does not create source control PRs; delegate to source provider",
                "OIDC is not natively supported; use agent hooks or plugins",
                "Secret management is through agent environment or external vaults",
            ],
        )

    def inspect_repository(self, repo_url: str) -> dict[str, Any]:
        return {"provider": self.PROVIDER_ID, "repo_url": repo_url, "pipeline_files": [".buildkite/pipeline.yml"]}

    def detect_existing_pipelines(self, repo_url: str) -> list[dict[str, Any]]:
        return [{"path": ".buildkite/pipeline.yml", "format": "buildkite"}]

    def render(self, spec: PipelineSpecification) -> dict[str, str]:
        pipeline = self._render_buildkite_pipeline(spec)
        return {".buildkite/pipeline.yml": pipeline}

    def _render_buildkite_pipeline(self, spec: PipelineSpecification) -> str:
        steps: list[dict[str, Any]] = []

        for stage in spec.stages:
            for job in stage.jobs:
                step: dict[str, Any] = {
                    "label": job.name,
                }
                if job.when == "manual":
                    step["block"] = job.name
                else:
                    cmd = (
                        job.steps[0].command
                        if job.steps and isinstance(job.steps[0].command, str)
                        else "echo 'no command'"
                    )
                    if job.steps and job.steps[0].script:
                        cmd = job.steps[0].script
                    step["command"] = cmd
                if job.runner:
                    step["agents"] = {"queue": job.runner}
                if job.timeout_minutes:
                    step["timeout_in_minutes"] = job.timeout_minutes
                if job.parallel > 1:
                    step["parallelism"] = job.parallel
                if stage.needs:
                    step["depends_on"] = stage.needs
                if job.environment:
                    step["env"] = job.environment
                if job.caches:
                    step["plugins"] = [{"artifacts#v1.9.0": {"upload": job.caches}}]
                if job.artifacts:
                    step.setdefault("plugins", []).append({"artifacts#v1.9.0": {"upload": job.artifacts}})
                if job.allow_failure:
                    step["soft_fail"] = True
                steps.append(step)
            # Add wait step between stages
            if stage != spec.stages[-1]:
                steps.append({"wait": None})

        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(steps, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def render_thin(self, spec: PipelineSpecification) -> dict[str, str]:
        """Thin entrypoint: minimal file delegating to reusable implementation."""
        files: dict[str, str] = {}
        ctx = self.context
        shared_repo = ctx.shared_template_repository or "<SHARED_REPO>"
        shared_ref = ctx.shared_template_ref or "<REF>"
        source_branch = ctx.source_branch or ctx.branch or "main"
        # By default, fall back to render and wrap it
        rendered = self.render(spec)
        for path, content in rendered.items():
            # Add thin-entrypoint header
            lines = content.splitlines()
            header = f"# Thin entrypoint - delegates to {shared_repo}@{shared_ref}\n# Source branch: {source_branch}\n"
            files[path] = header + "\n" + content
        if ctx.generate_shared_library:
            files.update(self._render_supporting_templates(spec))
            files.update(self._render_supporting_scripts(spec))
        return files

    def _render_supporting_templates(self, spec: PipelineSpecification) -> dict[str, str]:
        return {}

    def _render_supporting_scripts(self, spec: PipelineSpecification) -> dict[str, str]:
        files: dict[str, str] = {}
        for script_name in ["build", "test", "scan", "deploy"]:
            files[f"ci/scripts/{script_name}.sh"] = f"""#!/usr/bin/env bash
set -euo pipefail
echo "=== {script_name.capitalize()} ==="
"""
        return files

    def extract_placeholders(self, rendered: dict[str, str]) -> list[PlaceholderValue]:
        placeholders = []
        for content in rendered.values():
            for match in re.finditer(r"\$\{([A-Z_][A-Z0-9_]*)\}", content):
                placeholders.append(
                    PlaceholderValue(
                        key=match.group(1),
                        description=f"Buildkite env variable: {match.group(1)}",
                        required=True,
                    )
                )
        return placeholders

    def validate(self, rendered: dict[str, str]) -> ValidationResult:
        return self.validate_offline(rendered)

    def validate_offline(self, rendered: dict[str, str]) -> ValidationResult:
        errors, warnings, notes = [], [], []
        for path, content in rendered.items():
            if not content.strip():
                errors.append(f"{path}: empty file")
            if "label:" not in content:
                warnings.append(f"{path}: no step labels found")
            if re.search(r'(password|secret|token|key)\s*[:=]\s*["\']?[^\s${}]+["\']?', content, re.IGNORECASE):
                warnings.append(f"{path}: possible hardcoded secret")
        return ValidationResult(
            valid=len(errors) == 0,
            level="offline",
            provider_reachable=False,
            provider_validation_performed=False,
            errors=errors,
            warnings=warnings,
            notes=notes,
        )

    def generate_change_request(
        self,
        rendered: dict[str, str],
        source_provider: str,
        repo_url: str,
        branch: str = "main",
        title: str = "Add generated Buildkite pipeline",
        description: str = "",
    ) -> ChangeRequestResult:
        return ChangeRequestResult(
            success=False,
            message="Buildkite cannot create source control change requests",
            source_provider=source_provider,
            error=f"Use {source_provider} adapter to create pull requests. Buildkite is a CI engine only.",
        )

    def trigger(self, pipeline_ref: str, variables: dict[str, str] | None = None) -> TriggerResult:
        token = os.environ.get("BUILDKITE_READ_TOKEN")
        if not token:
            return TriggerResult(
                success=False,
                error="BUILDKITE_READ_TOKEN not configured",
                status=PipelineRunStatus.UNKNOWN,
            )
        return TriggerResult(
            success=True,
            message="Build trigger API call simulated. Set BUILDKITE_READ_TOKEN for real triggers.",
            status=PipelineRunStatus.QUEUED,
        )

    def monitor(self, run_id: str) -> MonitorResult:
        return MonitorResult(
            run_id=run_id,
            status=PipelineRunStatus.UNKNOWN,
            provider_metadata={"provider": self.PROVIDER_ID, "note": "Monitoring requires BUILDKITE_READ_TOKEN"},
        )

    def cancel(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Cancel requires BUILDKITE_WRITE_TOKEN", "run_id": run_id}

    def get_logs(self, run_id: str, job_id: str | None = None) -> str:
        return f"Logs for build {run_id} require BUILDKITE_READ_TOKEN"

    def analyze_failure(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Failure analysis requires build data from Buildkite API", "run_id": run_id}

    def get_reusable_components(self) -> list[dict[str, Any]]:
        return [
            {"name": "docker-compose", "type": "plugin", "source": "docker-compose#v5.2.0"},
            {"name": "artifacts", "type": "plugin", "source": "artifacts#v1.9.0"},
            {"name": "ecr", "type": "plugin", "source": "ecr#v2.9.0"},
        ]

    def map_concept(self, concept: str) -> dict[str, Any]:
        mapping = {
            "stage": {"native": "step group / wait step", "description": "Logical grouping separated by wait steps"},
            "job": {"native": "command step", "description": "Buildkite command step"},
            "step": {"native": "command / plugin", "description": "Individual command or plugin"},
            "trigger": {"native": "webhook / schedule / API", "description": "Build trigger"},
            "approval": {"native": "block step", "description": "Block step for manual approval"},
            "environment": {"native": "env / agent env", "description": "Step environment variables"},
            "artifact": {"native": "artifacts plugin", "description": "Artifact upload/download plugin"},
            "cache": {"native": "artifacts plugin / agent cache", "description": "Cache via artifacts plugin or agent"},
            "secret": {"native": "agent environment / vault plugin", "description": "Secret via agent or vault plugin"},
            "service_connection": {
                "native": "env / plugin config",
                "description": "Connection via environment or plugin",
            },
            "reusable_component": {"native": "plugin", "description": "Buildkite plugin"},
            "child_workflow": {"native": "trigger step", "description": "Trigger downstream pipeline"},
            "downstream_workflow": {"native": "trigger step", "description": "Cross-pipeline trigger step"},
            "policy_gate": {"native": "block step + condition", "description": "Block step with conditions"},
            "deployment": {"native": "deploy command step", "description": "Deployment step"},
            "rollback": {"native": "rollback command step", "description": "Rollback step"},
            "verification": {"native": "post-deploy check command", "description": "Post-deployment verification"},
        }
        return mapping.get(concept, {"native": concept, "description": "No specific mapping available"})
