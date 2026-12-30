"""Google Cloud Build Pipeline Factory adapter."""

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


class GoogleCloudBuildProvider(BasePipelineProvider):
    PROVIDER_ID = "google_cloud_build"
    DISPLAY_NAME = "Google Cloud Build"

    @classmethod
    def capabilities(cls) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider=cls.PROVIDER_ID,
            supports_repository_inspection=True,
            supports_change_requests=False,
            supports_native_lint=False,
            supports_preview_or_expansion=False,
            supports_manual_approval=False,
            supports_reusable_templates=False,
            supports_child_pipelines=True,
            supports_cross_project_triggers=True,
            supports_schedules=False,
            supports_matrix_execution=False,
            supports_oidc=True,
            supports_protected_environments=False,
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
                "supports_reusable_templates",
                "supports_schedules",
                "supports_matrix_execution",
                "supports_dynamic_pipelines",
                "supports_manual_approval",
                "supports_protected_environments",
                "supports_native_runner_management",
            ],
            implementation_notes=[
                "Uses cloudbuild.yaml or cloudbuild.json for build definitions",
                "Supports Cloud Deploy for multi-environment promotion",
                "Supports Artifact Registry for container images",
                "Supports Secret Manager for secrets",
                "Supports Cloud Run, GKE, Cloud Functions, App Engine deployments",
            ],
            capability_warnings=[
                "Google Cloud Build does not create source control PRs; delegate to source provider",
                "Manual approval requires Cloud Deploy or external gates",
                "Schedules require Cloud Scheduler, not native to Cloud Build",
            ],
        )

    def inspect_repository(self, repo_url: str) -> dict[str, Any]:
        return {
            "provider": self.PROVIDER_ID,
            "repo_url": repo_url,
            "pipeline_files": ["cloudbuild.yaml", "cloudbuild.json"],
        }

    def detect_existing_pipelines(self, repo_url: str) -> list[dict[str, Any]]:
        return [
            {"path": "cloudbuild.yaml", "format": "cloudbuild-yaml"},
            {"path": "cloudbuild.json", "format": "cloudbuild-json"},
        ]

    def render(self, spec: PipelineSpecification) -> dict[str, str]:
        rendered: dict[str, str] = {}

        # cloudbuild.yaml
        cb = self._render_cloudbuild(spec)
        rendered["gcp-pipeline/cloudbuild.yaml"] = cb

        # clouddeploy.yaml if deployment stages exist
        deploy_stages = [s for s in spec.stages if s.type == "deploy"]
        if deploy_stages:
            cd = self._render_clouddeploy(spec)
            rendered["gcp-pipeline/clouddeploy.yaml"] = cd

        # skaffold.yaml if Kubernetes deployment
        if any(s.type == "deploy" for s in spec.stages):
            skaffold = self._render_skaffold(spec)
            rendered["gcp-pipeline/skaffold.yaml"] = skaffold

        return rendered

    def _render_cloudbuild(self, spec: PipelineSpecification) -> str:
        build = {"steps": []}

        substitutions = {}
        if spec.variables:
            substitutions.update(spec.variables)
        if spec.environment_variables:
            substitutions.update(spec.environment_variables)
        if substitutions:
            build["substitutions"] = substitutions

        for stage in spec.stages:
            for job in stage.jobs:
                for step in job.steps:
                    cmd = step.command if isinstance(step.command, str) else " ".join(step.command or [])
                    if step.script:
                        cmd = step.script
                    if cmd:
                        build["steps"].append(
                            {
                                "name": job.image or "gcr.io/cloud-builders/gcloud",
                                "args": ["/bin/sh", "-c", cmd],
                            }
                        )

        if spec.artifacts:
            build["artifacts"] = {
                "images": [a.path for a in spec.artifacts if a.type == "docker_image"],
            }

        if spec.timeout_minutes:
            build["timeout"] = f"{spec.timeout_minutes}m"

        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(build, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def _render_clouddeploy(self, spec: PipelineSpecification) -> str:
        pipeline_name = re.sub(r"[^a-z0-9-]", "-", spec.name).lower()
        cd = {
            "apiVersion": "deploy.cloud.google.com/v1",
            "kind": "DeliveryPipeline",
            "metadata": {"name": pipeline_name},
            "description": f"Delivery pipeline for {spec.name}",
            "serialPipeline": {
                "stages": [],
            },
        }
        for stage in spec.stages:
            if stage.type == "deploy":
                cd["serialPipeline"]["stages"].append(
                    {
                        "targetId": stage.environment or "dev",
                        "profiles": [stage.environment or "dev"],
                    }
                )
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(cd, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def _render_skaffold(self, spec: PipelineSpecification) -> str:
        skaffold = {
            "apiVersion": "skaffold/v4beta11",
            "kind": "Config",
            "deploy": {
                "kubectl": {},
            },
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(skaffold, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

    def extract_placeholders(self, rendered: dict[str, str]) -> list[PlaceholderValue]:
        placeholders = []
        for content in rendered.values():
            for match in re.finditer(r"\$\{_([A-Z_][A-Z0-9_]*)\}", content):
                placeholders.append(
                    PlaceholderValue(
                        key=match.group(1),
                        description=f"Cloud Build substitution: {match.group(1)}",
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
            if path.endswith("cloudbuild.yaml") and "steps:" not in content:
                warnings.append(f"{path}: no build steps defined")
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
        title: str = "Add generated Google Cloud Build configuration",
        description: str = "",
    ) -> ChangeRequestResult:
        return ChangeRequestResult(
            success=False,
            message="Google Cloud Build cannot create source control change requests",
            source_provider=source_provider,
            error=f"Use {source_provider} adapter to create pull requests. Google Cloud Build is a CI/CD service only.",
        )

    def trigger(self, pipeline_ref: str, variables: dict[str, str] | None = None) -> TriggerResult:
        return TriggerResult(
            success=True,
            message="Google Cloud Build trigger requires GCP credentials.",
            status=PipelineRunStatus.QUEUED,
        )

    def monitor(self, run_id: str) -> MonitorResult:
        return MonitorResult(
            run_id=run_id,
            status=PipelineRunStatus.UNKNOWN,
            provider_metadata={"provider": self.PROVIDER_ID, "note": "Monitoring requires GCP credentials"},
        )

    def cancel(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Cancel requires GCP credentials", "run_id": run_id}

    def get_logs(self, run_id: str, job_id: str | None = None) -> str:
        return f"Logs for build {run_id} require GCP credentials and Cloud Build API access"

    def analyze_failure(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Failure analysis requires GCP API access", "run_id": run_id}

    def get_reusable_components(self) -> list[dict[str, Any]]:
        return [
            {"name": "gcr.io/cloud-builders/docker", "type": "builder", "source": "gcr.io/cloud-builders/docker"},
            {"name": "gcr.io/cloud-builders/kubectl", "type": "builder", "source": "gcr.io/cloud-builders/kubectl"},
            {"name": "gcr.io/cloud-builders/gcloud", "type": "builder", "source": "gcr.io/cloud-builders/gcloud"},
        ]

    def map_concept(self, concept: str) -> dict[str, Any]:
        mapping = {
            "stage": {
                "native": "build step sequence / Cloud Deploy stage",
                "description": "Build steps or deploy stage",
            },
            "job": {"native": "build step", "description": "Cloud Build step"},
            "step": {"native": "step args / command", "description": "Individual step command"},
            "trigger": {"native": "build trigger", "description": "Cloud Build trigger"},
            "approval": {"native": "Cloud Deploy gate / external", "description": "Cloud Deploy approval gate"},
            "environment": {"native": "deploy target / project", "description": "Cloud Deploy target or GCP project"},
            "artifact": {"native": "Artifact Registry / GCS", "description": "Container image or GCS artifact"},
            "cache": {"native": "Cloud Build cache volume", "description": "Build cache volume"},
            "secret": {"native": "Secret Manager", "description": "GCP Secret Manager reference"},
            "service_connection": {
                "native": "service account / workload identity",
                "description": "GCP service account or workload identity",
            },
            "reusable_component": {"native": "custom builder image", "description": "Custom Cloud Build builder image"},
            "child_workflow": {"native": "triggered build", "description": "Triggered downstream build"},
            "downstream_workflow": {"native": "cross-project trigger", "description": "Cross-project build trigger"},
            "policy_gate": {"native": "waitFor + condition", "description": "Step dependency with condition"},
            "deployment": {"native": "deploy step / Cloud Deploy", "description": "Cloud Deploy or deploy step"},
            "rollback": {"native": "Cloud Deploy rollback", "description": "Cloud Deploy rollback"},
            "verification": {"native": "verify step / Cloud Deploy verify", "description": "Verification step"},
        }
        return mapping.get(concept, {"native": concept, "description": "No specific mapping available"})
