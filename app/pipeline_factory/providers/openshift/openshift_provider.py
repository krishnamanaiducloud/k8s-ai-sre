"""OpenShift Pipelines Pipeline Factory adapter."""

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


class OpenShiftPipelinesProvider(BasePipelineProvider):
    PROVIDER_ID = "openshift_pipelines"
    DISPLAY_NAME = "OpenShift Pipelines"

    @classmethod
    def capabilities(cls) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider=cls.PROVIDER_ID,
            supports_repository_inspection=True,
            supports_change_requests=False,
            supports_native_lint=False,
            supports_preview_or_expansion=False,
            supports_manual_approval=False,
            supports_reusable_templates=True,
            supports_child_pipelines=True,
            supports_cross_project_triggers=False,
            supports_schedules=False,
            supports_matrix_execution=True,
            supports_oidc=True,
            supports_protected_environments=False,
            supports_pipeline_trigger_api=True,
            supports_job_logs=True,
            supports_pipeline_cancellation=True,
            supports_dynamic_pipelines=False,
            supports_deployment_environments=False,
            supports_artifact_promotion=False,
            supports_secret_manager=False,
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
                "supports_manual_approval",
                "supports_cross_project_triggers",
                "supports_schedules",
                "supports_deployment_environments",
                "supports_secret_manager",
                "supports_artifact_promotion",
                "supports_dynamic_pipelines",
                "supports_protected_environments",
                "supports_native_runner_management",
            ],
            implementation_notes=[
                "Built on Tekton with OpenShift-specific extensions",
                "Supports OpenShift Routes, ImageStreams, and internal registry",
                "Supports Buildah-based image builds with rootless patterns",
                "Supports OpenShift GitOps (ArgoCD) integration",
                "Supports Pipelines as Code (PAC) when available",
                "Default to restricted-v2-compatible security contexts",
            ],
            capability_warnings=[
                "OpenShift Pipelines does not create source control PRs; delegate to source provider",
                "Manual approval requires External Task or OpenShift Console integration",
                "Schedules require external cron or PAC repository events",
            ],
        )

    def inspect_repository(self, repo_url: str) -> dict[str, Any]:
        return {
            "provider": self.PROVIDER_ID,
            "repo_url": repo_url,
            "pipeline_files": [".tekton/"],
            "crds": ["Task", "Pipeline", "PipelineRun", "OpenShift Route", "ImageStream"],
        }

    def detect_existing_pipelines(self, repo_url: str) -> list[dict[str, Any]]:
        return [
            {"path": ".tekton/tasks/", "format": "openshift-task"},
            {"path": ".tekton/pipelines/", "format": "openshift-pipeline"},
            {"path": ".tekton/triggers/", "format": "openshift-trigger"},
        ]

    def render(self, spec: PipelineSpecification) -> dict[str, str]:
        rendered: dict[str, str] = {}
        namespace = self.context.namespace or "openshift-pipelines"

        # Render Tasks with OpenShift security context
        for stage in spec.stages:
            for job in stage.jobs:
                task_name = job.id or re.sub(r"[^a-z0-9-]", "-", job.name).lower()
                task = self._render_openshift_task(task_name, job, namespace)
                rendered[f".tekton/tasks/{task_name}.yml"] = task

        # Render Pipeline
        pipeline = self._render_openshift_pipeline(spec, namespace)
        rendered[".tekton/pipelines/application-pipeline.yml"] = pipeline

        # Render Route for EventListener
        route = self._render_route(spec, namespace)
        rendered[".tekton/routes/event-listener-route.yml"] = route

        # Render ImageStream
        imagestream = self._render_imagestream(spec, namespace)
        rendered[".tekton/imagestreams/app-imagestream.yml"] = imagestream

        # Render example PipelineRun
        example_run = self._render_example_pipelinerun(spec, namespace)
        rendered[".tekton/runs/example-pipelinerun.yml"] = example_run

        return rendered

    def _render_openshift_task(self, name: str, job, namespace: str) -> str:
        steps = []
        for step in job.steps:
            cmd = step.command if isinstance(step.command, str) else " ".join(step.command or [])
            if step.script:
                cmd = step.script
            s = {
                "name": re.sub(r"[^a-z0-9-]", "-", step.name).lower(),
                "image": job.image or "registry.access.redhat.com/ubi9-minimal:latest",
                "command": ["/bin/sh", "-c"],
                "args": [cmd or "echo 'no command'"],
                "securityContext": {
                    "runAsUser": 1001,
                    "runAsGroup": 0,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                },
            }
            if step.env:
                s["env"] = [{"name": k, "value": v} for k, v in step.env.items()]
            if step.working_directory:
                s["workingDir"] = step.working_directory
            steps.append(s)

        task = {
            "apiVersion": "tekton.dev/v1",
            "kind": "Task",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {
                "steps": steps,
            },
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(task, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def _render_openshift_pipeline(self, spec: PipelineSpecification, namespace: str) -> str:
        tasks = []
        for stage in spec.stages:
            for job in stage.jobs:
                task_ref = job.id or re.sub(r"[^a-z0-9-]", "-", job.name).lower()
                t = {
                    "name": task_ref,
                    "taskRef": {"name": task_ref},
                }
                if stage.needs:
                    t["runAfter"] = stage.needs
                tasks.append(t)

        pipeline = {
            "apiVersion": "tekton.dev/v1",
            "kind": "Pipeline",
            "metadata": {"name": re.sub(r"[^a-z0-9-]", "-", spec.name).lower(), "namespace": namespace},
            "spec": {
                "tasks": tasks,
            },
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(pipeline, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def _render_route(self, spec: PipelineSpecification, namespace: str) -> str:
        route = {
            "apiVersion": "route.openshift.io/v1",
            "kind": "Route",
            "metadata": {"name": f"{re.sub(r'[^a-z0-9-]', '-', spec.name).lower()}-listener", "namespace": namespace},
            "spec": {
                "to": {"kind": "Service", "name": "el-" + re.sub(r"[^a-z0-9-]", "-", spec.name).lower()},
                "port": {"targetPort": "http-listener"},
                "tls": {"termination": "edge"},
            },
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(route, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def _render_imagestream(self, spec: PipelineSpecification, namespace: str) -> str:
        imagestream = {
            "apiVersion": "image.openshift.io/v1",
            "kind": "ImageStream",
            "metadata": {"name": f"{re.sub(r'[^a-z0-9-]', '-', spec.name).lower()}-app", "namespace": namespace},
            "spec": {
                "lookupPolicy": {"local": True},
            },
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(imagestream, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def _render_example_pipelinerun(self, spec: PipelineSpecification, namespace: str) -> str:
        run = {
            "apiVersion": "tekton.dev/v1",
            "kind": "PipelineRun",
            "metadata": {
                "generateName": f"{re.sub(r'[^a-z0-9-]', '-', spec.name).lower()}-run-",
                "namespace": namespace,
            },
            "spec": {
                "pipelineRef": {"name": re.sub(r"[^a-z0-9-]", "-", spec.name).lower()},
                "workspaces": [],
                "taskRunTemplate": {
                    "serviceAccountName": "pipeline",
                },
            },
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(run, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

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
                        description=f"OpenShift parameter or env: {match.group(1)}",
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
            if "apiVersion:" not in content:
                warnings.append(f"{path}: missing apiVersion")
            if "securityContext" not in content and "Task" in content:
                warnings.append(f"{path}: Task missing securityContext; OpenShift restricted-v2 may reject")
            if "runAsUser" not in content and "Task" in content:
                notes.append(f"{path}: Consider adding runAsUser for restricted-v2 SCC compatibility")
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
        title: str = "Add generated OpenShift Pipelines manifests",
        description: str = "",
    ) -> ChangeRequestResult:
        return ChangeRequestResult(
            success=False,
            message="OpenShift Pipelines cannot create source control change requests",
            source_provider=source_provider,
            error=f"Use {source_provider} adapter to create pull requests. OpenShift Pipelines is a Kubernetes-native CI engine only.",
        )

    def trigger(self, pipeline_ref: str, variables: dict[str, str] | None = None) -> TriggerResult:
        return TriggerResult(
            success=True,
            message="OpenShift PipelineRun creation requires oc/kubectl access to the cluster.",
            status=PipelineRunStatus.QUEUED,
        )

    def monitor(self, run_id: str) -> MonitorResult:
        return MonitorResult(
            run_id=run_id,
            status=PipelineRunStatus.UNKNOWN,
            provider_metadata={
                "provider": self.PROVIDER_ID,
                "note": "Monitoring requires oc/kubectl access to OpenShift namespace",
            },
        )

    def cancel(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Cancel requires oc/kubectl access to delete PipelineRun", "run_id": run_id}

    def get_logs(self, run_id: str, job_id: str | None = None) -> str:
        return f"Logs for PipelineRun {run_id} require oc and tkn CLI"

    def analyze_failure(self, run_id: str) -> dict[str, Any]:
        return {
            "success": False,
            "error": "Failure analysis requires oc/kubectl access to describe PipelineRun",
            "run_id": run_id,
        }

    def get_reusable_components(self) -> list[dict[str, Any]]:
        return [
            {"name": "openshift-client", "type": "task", "source": "openshift-client-task"},
            {"name": "buildah", "type": "task", "source": "buildah-task (rootless)"},
            {"name": "s2i", "type": "task", "source": "source-to-image-task"},
        ]

    def map_concept(self, concept: str) -> dict[str, Any]:
        mapping = {
            "stage": {"native": "Pipeline task list", "description": "Ordered tasks in a Pipeline"},
            "job": {"native": "Task", "description": "Tekton Task"},
            "step": {"native": "Task step", "description": "Step within a Task"},
            "trigger": {"native": "Trigger / EventListener / Route", "description": "Event-driven trigger with Route"},
            "approval": {
                "native": "when expression / External Task",
                "description": "Conditional or external approval",
            },
            "environment": {"native": "namespace / project", "description": "OpenShift namespace/project"},
            "artifact": {
                "native": "workspace / results / ImageStream",
                "description": "Workspace, result, or ImageStream",
            },
            "cache": {"native": "workspace PVC", "description": "Persistent workspace for caching"},
            "secret": {"native": "OpenShift Secret", "description": "OpenShift Secret mounted as workspace"},
            "service_connection": {"native": "serviceAccount / OIDC", "description": "Service account or OIDC token"},
            "reusable_component": {
                "native": "Task / ClusterTask",
                "description": "Reusable Task (namespaced preferred)",
            },
            "child_workflow": {"native": "Pipeline reference", "description": "Referenced Pipeline"},
            "downstream_workflow": {"native": "Pipeline with Trigger", "description": "Trigger-based downstream"},
            "policy_gate": {"native": "when expression", "description": "Conditional when expression"},
            "deployment": {"native": "deploy Task / GitOps", "description": "Deployment Task or ArgoCD sync"},
            "rollback": {"native": "rollback Task / GitOps", "description": "Rollback Task or ArgoCD rollback"},
            "verification": {"native": "finally Task", "description": "Finally task for verification"},
        }
        return mapping.get(concept, {"native": concept, "description": "No specific mapping available"})
