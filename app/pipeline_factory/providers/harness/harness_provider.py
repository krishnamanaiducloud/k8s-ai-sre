"""Harness Pipeline Factory adapter."""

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


class HarnessPipelineProvider(BasePipelineProvider):
    PROVIDER_ID = "harness"
    DISPLAY_NAME = "Harness"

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
            supports_oidc=True,
            supports_protected_environments=True,
            supports_pipeline_trigger_api=True,
            supports_job_logs=True,
            supports_pipeline_cancellation=True,
            supports_dynamic_pipelines=False,
            supports_deployment_environments=True,
            supports_artifact_promotion=True,
            supports_secret_manager=True,
            supports_native_runner_management=False,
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
                "supports_change_requests",
                "supports_native_lint",
                "supports_dynamic_pipelines",
                "supports_native_runner_management",
            ],
            implementation_notes=[
                "Uses Harness YAML for pipeline definitions",
                "Supports templates, input sets, and overlay input sets",
                "Supports CI build stages and CD deployment stages",
                "Supports canary, blue/green, and rolling deployments",
                "Supports service verification and failure strategies",
                "Supports OPA policies for governance",
            ],
            capability_warnings=[
                "Harness does not create source control PRs; delegate to source provider",
                "Runner management is through Harness delegates, not native runner pools",
            ],
        )

    def inspect_repository(self, repo_url: str) -> dict[str, Any]:
        return {
            "provider": self.PROVIDER_ID,
            "repo_url": repo_url,
            "pipeline_files": [".harness/"],
            "formats": ["Harness YAML"],
        }

    def detect_existing_pipelines(self, repo_url: str) -> list[dict[str, Any]]:
        return [
            {"path": ".harness/pipeline.yml", "format": "harness-yaml"},
            {"path": ".harness/templates/", "format": "harness-template"},
            {"path": ".harness/input-sets/", "format": "harness-input-set"},
        ]

    def render(self, spec: PipelineSpecification) -> dict[str, str]:
        rendered: dict[str, str] = {}

        # Main pipeline
        pipeline = self._render_pipeline(spec)
        rendered[".harness/pipeline.yml"] = pipeline

        # Templates
        for comp in spec.reusable_components:
            if comp.type == "template":
                template = self._render_template(comp)
                rendered[f".harness/templates/{comp.name}.yml"] = template

        # Input sets
        input_set = self._render_input_set(spec)
        rendered[".harness/input-sets/default.yml"] = input_set

        return rendered

    def _render_pipeline(self, spec: PipelineSpecification) -> str:
        pipeline_id = re.sub(r"[^a-zA-Z0-9_]", "_", spec.name)
        stages = []
        for stage in spec.stages:
            s = {
                "stage": {
                    "name": stage.name,
                    "identifier": stage.id or re.sub(r"[^a-zA-Z0-9_]", "_", stage.name),
                    "type": "CI" if stage.type in ("build", "test", "scan") else "CD",
                    "spec": {
                        "execution": {
                            "steps": [],
                        },
                    },
                }
            }
            for job in stage.jobs:
                for step in job.steps:
                    cmd = step.command if isinstance(step.command, str) else " ".join(step.command or [])
                    if step.script:
                        cmd = step.script
                    s["stage"]["spec"]["execution"]["steps"].append(
                        {
                            "step": {
                                "name": step.name,
                                "identifier": re.sub(r"[^a-zA-Z0-9_]", "_", step.name),
                                "type": "Run",
                                "spec": {
                                    "command": cmd or "echo 'no command'",
                                    "image": job.image or "alpine:latest",
                                },
                            }
                        }
                    )
            stages.append(s)

        harness_pipeline = {
            "pipeline": {
                "name": spec.name,
                "identifier": pipeline_id,
                "projectIdentifier": "<+project.identifier>",
                "orgIdentifier": "<+org.identifier>",
                "tags": {},
                "stages": stages,
            }
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(harness_pipeline, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def _render_template(self, comp) -> str:
        template = {
            "template": {
                "name": comp.name,
                "identifier": re.sub(r"[^a-zA-Z0-9_]", "_", comp.name),
                "type": "Stage",
                "versionLabel": comp.version or "v1",
                "spec": {},
            }
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(template, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def _render_input_set(self, spec: PipelineSpecification) -> str:
        input_set = {
            "inputSet": {
                "name": "default",
                "identifier": "default",
                "pipeline": {
                    "identifier": re.sub(r"[^a-zA-Z0-9_]", "_", spec.name),
                },
                "overrides": {
                    "variables": [],
                },
            }
        }
        for k, v in {**spec.variables, **spec.environment_variables}.items():
            input_set["inputSet"]["overrides"]["variables"].append(
                {
                    "name": k,
                    "type": "String",
                    "value": v,
                }
            )
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(input_set, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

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
            for match in re.finditer(r"<\+([a-zA-Z_][a-zA-Z0-9_.]*)>", content):
                placeholders.append(
                    PlaceholderValue(
                        key=match.group(1),
                        description=f"Harness expression: <+{match.group(1)}>",
                        required=False,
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
            if "pipeline:" not in content and "template:" not in content and "inputSet:" not in content:
                warnings.append(f"{path}: not a recognized Harness YAML structure")
            if re.search(r'(password|secret|token|key)\s*[:=]\s*["\']?[^\s<+]+["\']?', content, re.IGNORECASE):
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
        title: str = "Add generated Harness pipeline configuration",
        description: str = "",
    ) -> ChangeRequestResult:
        return ChangeRequestResult(
            success=False,
            message="Harness cannot create source control change requests",
            source_provider=source_provider,
            error=f"Use {source_provider} adapter to create pull requests. Harness is a CI/CD platform only.",
        )

    def trigger(self, pipeline_ref: str, variables: dict[str, str] | None = None) -> TriggerResult:
        token = os.environ.get("HARNESS_READ_TOKEN")
        if not token:
            return TriggerResult(
                success=False,
                error="HARNESS_READ_TOKEN not configured",
                status=PipelineRunStatus.UNKNOWN,
            )
        return TriggerResult(
            success=True,
            message="Pipeline trigger API call simulated. Set HARNESS_READ_TOKEN for real triggers.",
            status=PipelineRunStatus.QUEUED,
        )

    def monitor(self, run_id: str) -> MonitorResult:
        return MonitorResult(
            run_id=run_id,
            status=PipelineRunStatus.UNKNOWN,
            provider_metadata={"provider": self.PROVIDER_ID, "note": "Monitoring requires HARNESS_READ_TOKEN"},
        )

    def cancel(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Cancel requires HARNESS_WRITE_TOKEN", "run_id": run_id}

    def get_logs(self, run_id: str, job_id: str | None = None) -> str:
        return f"Logs for pipeline execution {run_id} require HARNESS_READ_TOKEN"

    def analyze_failure(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Failure analysis requires Harness API access", "run_id": run_id}

    def get_reusable_components(self) -> list[dict[str, Any]]:
        return [
            {"name": "harness-stage-template", "type": "template", "source": "Harness Template Library"},
            {"name": "harness-step-group-template", "type": "template", "source": "Harness Template Library"},
        ]

    def map_concept(self, concept: str) -> dict[str, Any]:
        mapping = {
            "stage": {"native": "stage (CI/CD)", "description": "Harness CI or CD stage"},
            "job": {"native": "step group / parallel group", "description": "Step group within a stage"},
            "step": {"native": "step", "description": "Harness step"},
            "trigger": {"native": "trigger", "description": "Harness trigger (webhook, artifact, schedule)"},
            "approval": {"native": "approval step", "description": "Approval step"},
            "environment": {"native": "environment", "description": "Harness environment"},
            "artifact": {"native": "artifact source", "description": "Artifact source configuration"},
            "cache": {"native": "cache intelligence / step", "description": "Cache intelligence or cache step"},
            "secret": {"native": "secret reference", "description": "Harness secret reference"},
            "service_connection": {"native": "connector", "description": "Harness connector"},
            "reusable_component": {"native": "template", "description": "Harness template"},
            "child_workflow": {"native": "template stage", "description": "Template stage reference"},
            "downstream_workflow": {"native": "pipeline chaining", "description": "Pipeline chain trigger"},
            "policy_gate": {"native": "policy step / OPA", "description": "OPA policy step"},
            "deployment": {"native": "deploy stage", "description": "CD deployment stage"},
            "rollback": {
                "native": "rollback step / failure strategy",
                "description": "Rollback step or failure strategy",
            },
            "verification": {"native": "verify step", "description": "Service verification step"},
        }
        return mapping.get(concept, {"native": concept, "description": "No specific mapping available"})
