"""GitHub Actions Pipeline Factory adapter."""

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


class GitHubActionsProvider(BasePipelineProvider):
    PROVIDER_ID = "github"
    DISPLAY_NAME = "GitHub Actions"

    @classmethod
    def capabilities(cls) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider=cls.PROVIDER_ID,
            supports_repository_inspection=True,
            supports_change_requests=True,
            supports_native_lint=True,
            supports_preview_or_expansion=True,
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
            supports_composite_actions=True,
            supports_template_inheritance=True,
            supports_library_import=False,
            unsupported_capabilities=[
                "supports_dynamic_pipelines",
                "supports_artifact_promotion",
                "supports_secret_manager",
                "supports_library_import",
            ],
            implementation_notes=[
                "Uses .github/workflows/*.yml for workflow definitions",
                "Supports reusable workflows via workflow_call",
                "Supports GitHub-hosted and self-hosted runners",
                "Supports OIDC for cloud provider authentication",
                "Supports environments with protection rules",
            ],
            capability_warnings=[
                "GitHub Actions does not support dynamic pipeline uploads like Buildkite",
                "Artifact promotion is handled through external storage, not native",
                "Secret management is through GitHub Secrets, not a separate secret manager",
            ],
        )

    def inspect_repository(self, repo_url: str) -> dict[str, Any]:
        return {"provider": self.PROVIDER_ID, "repo_url": repo_url, "pipeline_files": [".github/workflows/*.yml"]}

    def detect_existing_pipelines(self, repo_url: str) -> list[dict[str, Any]]:
        return [{"path": ".github/workflows/", "format": "github-actions"}]

    def render(self, spec: PipelineSpecification) -> dict[str, str]:
        workflow = self._render_workflow(spec)
        # Sanitize filename
        filename = re.sub(r"[^a-zA-Z0-9_-]", "_", spec.name).lower() + ".yml"
        return {f".github/workflows/{filename}": workflow}

    def _render_workflow(self, spec: PipelineSpecification) -> str:
        wf: dict[str, Any] = {
            "name": spec.name,
            "on": {},
            "jobs": {},
        }

        # Triggers
        push_branches = []
        pr_branches = []
        schedule_cron = None
        for trigger in spec.triggers:
            if trigger.type == "push":
                push_branches = trigger.branches or ["main"]
            elif trigger.type in ("pull_request", "merge_request"):
                pr_branches = trigger.branches or ["main"]
            elif trigger.type == "schedule":
                schedule_cron = trigger.schedule

        if push_branches:
            wf["on"]["push"] = {"branches": push_branches}
        if pr_branches:
            wf["on"]["pull_request"] = {"branches": pr_branches}
        if schedule_cron:
            wf["on"]["schedule"] = [{"cron": schedule_cron}]
        if not wf["on"]:
            wf["on"]["push"] = {"branches": ["main"]}

        # Concurrency
        if spec.concurrency_control:
            wf["concurrency"] = {
                "group": spec.concurrency_control.group,
                "cancel-in-progress": spec.concurrency_control.cancel_in_progress,
            }

        # Environment variables
        if spec.environment_variables:
            wf["env"] = spec.environment_variables

        # Jobs
        for stage in spec.stages:
            for job in stage.jobs:
                job_key = job.id or re.sub(r"[^a-zA-Z0-9_-]", "_", job.name).lower()
                gh_job: dict[str, Any] = {"name": job.name}
                if job.image:
                    gh_job["container"] = job.image
                if job.runner:
                    gh_job["runs-on"] = job.runner
                else:
                    gh_job["runs-on"] = "ubuntu-latest"
                if stage.needs:
                    gh_job["needs"] = stage.needs

                # Steps
                steps: list[dict[str, Any]] = []
                for step in job.steps:
                    if step.uses:
                        s = {"uses": step.uses}
                        if step.with_:
                            s["with"] = step.with_
                    else:
                        cmd = step.command if isinstance(step.command, str) else "\n".join(step.command or [])
                        if step.script:
                            cmd = step.script
                        s = {"name": step.name, "run": cmd or "echo 'no command'"}
                    if step.env:
                        s["env"] = step.env
                    if step.working_directory:
                        s["working-directory"] = step.working_directory
                    steps.append(s)

                gh_job["steps"] = steps

                # Environment
                if stage.environment or job.environment.get("name"):
                    gh_job["environment"] = stage.environment or job.environment.get("name")

                # Timeout
                if job.timeout_minutes:
                    gh_job["timeout-minutes"] = job.timeout_minutes

                # Continue on error
                if job.allow_failure:
                    gh_job["continue-on-error"] = True

                # Matrix
                if job.parallel > 1:
                    gh_job["strategy"] = {"matrix": {"index": list(range(job.parallel))}}

                wf["jobs"][job_key] = gh_job

        # Reusable workflows
        for comp in spec.reusable_components:
            if comp.type == "template":
                wf.setdefault("jobs", {})[f"reusable_{comp.name}"] = {
                    "uses": comp.source or ".github/workflows/reusable.yml",
                }

        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(wf, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def render_thin(self, spec: PipelineSpecification) -> dict[str, str]:
        """Generate thin entrypoint + reusable workflow + composite action files."""
        files: dict[str, str] = {}
        ctx = self.context
        app_type = ctx.application_type or "generic"
        lang = app_type
        build_tool = self._infer_build_tool(app_type)
        runtime = self._infer_runtime_version(app_type)
        source_branch = ctx.source_branch or ctx.branch or "main"

        shared_repo = ctx.shared_template_repository or "<ORG>/<REPO>"
        shared_ref = ctx.shared_template_ref or "<REF>"

        # Thin entrypoint: just triggers + calls reusable workflow
        entrypoint = f"""# {spec.name}
# Thin entrypoint - delegates to reusable, versioned pipeline implementation
# DO NOT add build, test, scan, or deploy logic here.

name: Application Pipeline

on:
  push:
    branches: ["{source_branch}"]
  pull_request:
    branches: ["{source_branch}"]
  workflow_dispatch:

concurrency:
  group: ${{{{ github.workflow }}}}-${{{{ github.ref }}}}
  cancel-in-progress: true

jobs:
  pipeline:
    uses: {shared_repo}/.github/workflows/reusable-pipeline.yml@{shared_ref}
    with:
      language: {lang}
      build-tool: {build_tool}
      runtime-version: "{runtime}"
    secrets: inherit
"""
        files[".github/workflows/ci.yml"] = entrypoint

        if ctx.generate_shared_library:
            files.update(self._render_reusable_workflow(spec, lang, build_tool, runtime))
            files.update(self._render_composite_actions(spec, lang, build_tool, runtime))
            files.update(self._render_supporting_scripts(spec, lang, build_tool, runtime))

        return files

    def _render_reusable_workflow(self, spec, lang, build_tool, runtime) -> dict[str, str]:
        wf = {
            "name": "Reusable Application Pipeline",
            "on": {
                "workflow_call": {
                    "inputs": {
                        "language": {"required": True, "type": "string"},
                        "build-tool": {"required": True, "type": "string"},
                        "runtime-version": {"required": True, "type": "string"},
                    },
                }
            },
            "jobs": {
                "build": {
                    "uses": "./.github/actions/build",
                    "with": {
                        "language": "${{ inputs.language }}",
                        "build-tool": "${{ inputs.build-tool }}",
                        "runtime-version": "${{ inputs.runtime-version }}",
                    },
                },
                "test": {
                    "needs": "build",
                    "uses": "./.github/actions/test",
                    "with": {
                        "language": "${{ inputs.language }}",
                        "build-tool": "${{ inputs.build-tool }}",
                        "runtime-version": "${{ inputs.runtime-version }}",
                    },
                },
                "scan": {
                    "needs": "build",
                    "uses": "./.github/actions/scan",
                    "with": {
                        "language": "${{ inputs.language }}",
                        "build-tool": "${{ inputs.build-tool }}",
                        "runtime-version": "${{ inputs.runtime-version }}",
                    },
                },
                "deploy": {
                    "needs": ["test", "scan"],
                    "uses": "./.github/actions/deploy",
                    "with": {
                        "language": "${{ inputs.language }}",
                        "build-tool": "${{ inputs.build-tool }}",
                        "runtime-version": "${{ inputs.runtime-version }}",
                    },
                    "if": "${{ github.ref == 'refs/heads/main' }}",
                },
            },
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return {
            ".github/workflows/reusable-pipeline.yml": yaml.dump(
                wf, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True
            ),
        }

    def _render_composite_actions(self, spec, lang, build_tool, runtime) -> dict[str, str]:
        files: dict[str, str] = {}
        for action_name, stage_type, desc in [
            ("build", "build", "Build the application"),
            ("test", "test", "Run tests"),
            ("scan", "scan", "Security scanning"),
            ("deploy", "deploy", "Deploy to environment"),
        ]:
            action = {
                "name": f"Application {action_name.capitalize()}",
                "description": desc,
                "inputs": {
                    "language": {"required": True, "type": "string"},
                    "build-tool": {"required": True, "type": "string"},
                    "runtime-version": {"required": True, "type": "string"},
                },
                "runs": {
                    "using": "composite",
                    "steps": [
                        {"name": "Checkout", "uses": "actions/checkout@v4"},
                        {"name": f"Run {action_name}", "run": f"bash ci/scripts/{action_name}.sh", "shell": "bash"},
                    ],
                },
            }
            import yaml

            try:
                from yaml import CDumper as Dumper
            except ImportError:
                from yaml import Dumper
            files[f".github/actions/{action_name}/action.yml"] = yaml.dump(
                action, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True
            )
        return files

    def _render_supporting_scripts(self, spec, lang, build_tool, runtime) -> dict[str, str]:
        files: dict[str, str] = {}
        for script_name in ["build", "test", "scan", "deploy"]:
            files[f"ci/scripts/{script_name}.sh"] = f"""#!/usr/bin/env bash
set -euo pipefail
# {script_name.capitalize()} script for {lang}
echo "=== {script_name.capitalize()} ==="
"""
        return files

    def _infer_build_tool(self, app_type: str) -> str:
        mapping = {
            "java": "maven",
            "nodejs": "npm",
            "python": "pip",
            "go": "go-mod",
            "dotnet": "dotnet-cli",
            "terraform": "terraform",
        }
        return mapping.get(app_type, "unknown")

    def _infer_runtime_version(self, app_type: str) -> str:
        mapping = {"java": "21", "nodejs": "20", "python": "3.12", "go": "1.22", "dotnet": "8.0", "terraform": "1.7"}
        return mapping.get(app_type, "latest")

    def extract_placeholders(self, rendered: dict[str, str]) -> list[PlaceholderValue]:
        placeholders = []
        for content in rendered.values():
            for match in re.finditer(r"\$\{\{\s*secrets\.([A-Z_][A-Z0-9_]*)\s*\}\}", content):
                placeholders.append(
                    PlaceholderValue(
                        key=match.group(1),
                        description=f"GitHub secret: {match.group(1)}",
                        required=True,
                        type="secret",
                    )
                )
            for match in re.finditer(r"\$\{\{\s*vars\.([A-Z_][A-Z0-9_]*)\s*\}\}", content):
                placeholders.append(
                    PlaceholderValue(
                        key=match.group(1),
                        description=f"GitHub variable: {match.group(1)}",
                        required=True,
                    )
                )
            for match in re.finditer(r"\$\{\{\s*env\.([A-Z_][A-Z0-9_]*)\s*\}\}", content):
                placeholders.append(
                    PlaceholderValue(
                        key=match.group(1),
                        description=f"GitHub env variable: {match.group(1)}",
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
            # Check workflow structure
            if "jobs:" not in content:
                warnings.append(f"{path}: no jobs defined")
            # Check for hardcoded secrets
            if re.search(r'(password|secret|token|key)\s*[:=]\s*["\']?[^\s${}]+["\']?', content, re.IGNORECASE):
                warnings.append(f"{path}: possible hardcoded secret")
            # Check for missing secrets reference
            spec_secrets = getattr(self, "_last_spec", None)
            if "secrets." not in content and isinstance(spec_secrets, PipelineSpecification) and spec_secrets.secrets:
                warnings.append(f"{path}: secrets defined in spec but not referenced via ${{ secrets.XXX }}")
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
        title: str = "Add generated GitHub Actions workflow",
        description: str = "",
    ) -> ChangeRequestResult:
        return ChangeRequestResult(
            success=False,
            message="Change request creation delegated to source provider",
            source_provider=source_provider,
            error=f"Please use {source_provider} adapter to create pull requests. This pipeline provider does not manage source control.",
        )

    def trigger(self, pipeline_ref: str, variables: dict[str, str] | None = None) -> TriggerResult:
        token = os.environ.get("GITHUB_TOKEN")
        if not token:
            return TriggerResult(
                success=False,
                error="GITHUB_TOKEN not configured",
                status=PipelineRunStatus.UNKNOWN,
            )
        return TriggerResult(
            success=True,
            message="Workflow dispatch API call simulated. Set GITHUB_TOKEN for real triggers.",
            status=PipelineRunStatus.QUEUED,
        )

    def monitor(self, run_id: str) -> MonitorResult:
        return MonitorResult(
            run_id=run_id,
            status=PipelineRunStatus.UNKNOWN,
            provider_metadata={"provider": self.PROVIDER_ID, "note": "Monitoring requires GITHUB_TOKEN"},
        )

    def cancel(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Cancel requires GITHUB_TOKEN", "run_id": run_id}

    def get_logs(self, run_id: str, job_id: str | None = None) -> str:
        return f"Logs for run {run_id} job {job_id or 'all'} require GITHUB_TOKEN"

    def analyze_failure(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Failure analysis requires run data from GitHub API", "run_id": run_id}

    def get_reusable_components(self) -> list[dict[str, Any]]:
        return [
            {"name": "actions/checkout", "type": "action", "source": "actions/checkout@v4"},
            {"name": "actions/setup-node", "type": "action", "source": "actions/setup-node@v4"},
            {"name": "actions/setup-java", "type": "action", "source": "actions/setup-java@v4"},
            {"name": "actions/upload-artifact", "type": "action", "source": "actions/upload-artifact@v4"},
            {"name": "actions/download-artifact", "type": "action", "source": "actions/download-artifact@v4"},
            {"name": "reusable-workflows", "type": "template", "source": ".github/workflows/reusable-*.yml"},
        ]

    def map_concept(self, concept: str) -> dict[str, Any]:
        mapping = {
            "stage": {"native": "job group / needs", "description": "Logical grouping via needs dependencies"},
            "job": {"native": "job", "description": "Workflow job"},
            "step": {"native": "step", "description": "Job step"},
            "trigger": {"native": "on:", "description": "Event trigger"},
            "approval": {
                "native": "environment + protection rules",
                "description": "Environment protection requires approval",
            },
            "environment": {"native": "environment", "description": "Deployment environment"},
            "artifact": {"native": "actions/upload-artifact", "description": "Artifact upload/download"},
            "cache": {"native": "actions/cache", "description": "Dependency cache"},
            "secret": {"native": "secrets.", "description": "GitHub repository secret"},
            "service_connection": {"native": "OIDC / secrets.", "description": "Connection to external service"},
            "reusable_component": {"native": "reusable workflow", "description": "Reusable workflow via workflow_call"},
            "child_workflow": {"native": "workflow_call", "description": "Reusable workflow call"},
            "downstream_workflow": {"native": "repository_dispatch", "description": "Cross-repository trigger"},
            "policy_gate": {
                "native": "job conditions + environments",
                "description": "Conditional job with env protection",
            },
            "deployment": {"native": "environment", "description": "Deployment configuration"},
            "rollback": {"native": "separate rollback job", "description": "Manual or triggered rollback job"},
            "verification": {"native": "verification job", "description": "Post-deployment verification job"},
        }
        return mapping.get(concept, {"native": concept, "description": "No specific mapping available"})
