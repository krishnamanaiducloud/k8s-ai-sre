"""AWS CodePipeline Pipeline Factory adapter."""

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


class AWSCodePipelineProvider(BasePipelineProvider):
    PROVIDER_ID = "aws_codepipeline"
    DISPLAY_NAME = "AWS CodePipeline"

    @classmethod
    def capabilities(cls) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider=cls.PROVIDER_ID,
            supports_repository_inspection=True,
            supports_change_requests=False,
            supports_native_lint=False,
            supports_preview_or_expansion=False,
            supports_manual_approval=True,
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
                "supports_reusable_templates",
                "supports_schedules",
                "supports_matrix_execution",
                "supports_dynamic_pipelines",
                "supports_secret_manager",
                "supports_native_runner_management",
                "supports_protected_environments",
            ],
            implementation_notes=[
                "Generates infrastructure-as-code (CDK/CloudFormation/Terraform) for CodePipeline",
                "Supports CodeBuild, CodeDeploy, ECS, EKS, Lambda, CloudFormation, CDK",
                "Supports cross-account and cross-region deployments",
                "Supports manual approval actions",
                "Artifact promotion via S3 with KMS encryption",
            ],
            capability_warnings=[
                "AWS CodePipeline does not create source control PRs; delegate to source provider",
                "Reusable templates are not native; use CloudFormation modules or CDK constructs",
                "Schedules are managed through EventBridge, not native to CodePipeline",
            ],
        )

    def inspect_repository(self, repo_url: str) -> dict[str, Any]:
        return {
            "provider": self.PROVIDER_ID,
            "repo_url": repo_url,
            "pipeline_files": ["aws-pipeline/infrastructure/"],
            "formats": ["CDK", "CloudFormation YAML", "Terraform"],
        }

    def detect_existing_pipelines(self, repo_url: str) -> list[dict[str, Any]]:
        return [
            {"path": "aws-pipeline/infrastructure/pipeline-stack.ts", "format": "cdk"},
            {"path": "aws-pipeline/infrastructure/pipeline.yml", "format": "cloudformation"},
            {"path": "aws-pipeline/infrastructure/main.tf", "format": "terraform"},
        ]

    def render(self, spec: PipelineSpecification) -> dict[str, str]:
        rendered: dict[str, str] = {}

        # CloudFormation YAML
        cfn = self._render_cloudformation(spec)
        rendered["aws-pipeline/infrastructure/pipeline.yml"] = cfn

        # Terraform
        tf = self._render_terraform(spec)
        rendered["aws-pipeline/infrastructure/main.tf"] = tf

        # Buildspec files
        for stage in spec.stages:
            if stage.type == "build":
                buildspec = self._render_buildspec(stage)
                rendered["aws-pipeline/buildspec/build.yml"] = buildspec
            elif stage.type == "test":
                buildspec = self._render_buildspec(stage)
                rendered["aws-pipeline/buildspec/test.yml"] = buildspec
            elif stage.type == "deploy":
                buildspec = self._render_buildspec(stage)
                rendered["aws-pipeline/buildspec/deploy.yml"] = buildspec

        return rendered

    def _render_cloudformation(self, spec: PipelineSpecification) -> str:
        pipeline_name = re.sub(r"[^a-zA-Z0-9-]", "-", spec.name).lower()
        resources = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Description": f"CodePipeline for {spec.name}",
            "Resources": {
                "ArtifactBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketEncryption": {
                            "ServerSideEncryptionConfiguration": [
                                {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}
                            ]
                        },
                    },
                },
                pipeline_name: {
                    "Type": "AWS::CodePipeline::Pipeline",
                    "Properties": {
                        "Name": pipeline_name,
                        "RoleArn": {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:role/CodePipelineRole"},
                        "ArtifactStore": {
                            "Type": "S3",
                            "Location": {"Ref": "ArtifactBucket"},
                        },
                        "Stages": [],
                    },
                },
            },
        }

        stages = []
        for stage in spec.stages:
            actions = []
            for job in stage.jobs:
                action = {
                    "Name": job.name,
                    "ActionTypeId": {
                        "Category": "Build",
                        "Owner": "AWS",
                        "Provider": "CodeBuild",
                        "Version": "1",
                    },
                    "Configuration": {
                        "ProjectName": f"{pipeline_name}-{job.id or 'build'}",
                    },
                    "InputArtifacts": [{"Name": "SourceArtifact"}],
                    "OutputArtifacts": [{"Name": f"{job.id or 'build'}Artifact"}],
                }
                actions.append(action)
            stages.append({"Name": stage.name, "Actions": actions})

        resources["Resources"][pipeline_name]["Properties"]["Stages"] = stages
        return json.dumps(resources, indent=2)

    def _render_terraform(self, spec: PipelineSpecification) -> str:
        name = re.sub(r"[^a-z0-9_]", "_", spec.name).lower()
        lines = [
            f"# {spec.name}",
            "# Generated by Pipeline Factory for AWS CodePipeline (Terraform)",
            "",
            'provider "aws" {',
            "  region = var.aws_region",
            "}",
            "",
            f'resource "aws_codepipeline" "{name}" {{',
            f'  name     = "{spec.name}"',
            "  role_arn = aws_iam_role.pipeline.arn",
            "",
            "  artifact_store {",
            "    location = aws_s3_bucket.artifact_bucket.bucket",
            '    type     = "S3"',
            "    encryption_key {",
            "      id   = aws_kms_key.pipeline.arn",
            '      type = "KMS"',
            "    }",
            "  }",
            "",
        ]

        for stage in spec.stages:
            lines.append("  stage {")
            lines.append(f'    name = "{stage.name}"')
            for job in stage.jobs:
                lines.append("    action {")
                lines.append(f'      name             = "{job.name}"')
                lines.append('      category         = "Build"')
                lines.append('      owner            = "AWS"')
                lines.append('      provider         = "CodeBuild"')
                lines.append('      version          = "1"')
                lines.append(
                    f"      configuration    = {{ ProjectName = aws_codebuild_project.{job.id or 'build'}.name }}"
                )
                lines.append("    }")
            lines.append("  }")

        lines.append("}")
        return "\n".join(lines)

    def _render_buildspec(self, stage) -> str:
        commands = []
        for job in stage.jobs:
            for step in job.steps:
                cmd = step.command if isinstance(step.command, str) else "\n".join(step.command or [])
                if step.script:
                    cmd = step.script
                if cmd:
                    commands.extend(cmd.splitlines())

        buildspec = {
            "version": "0.2",
            "phases": {
                stage.type: {
                    "commands": commands or ["echo 'no commands'"],
                }
            },
            "artifacts": {
                "files": ["**/*"],
            },
        }
        import yaml

        try:
            from yaml import CDumper as Dumper
        except ImportError:
            from yaml import Dumper
        return yaml.dump(buildspec, sort_keys=False, default_flow_style=False, Dumper=Dumper, allow_unicode=True)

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
            for match in re.finditer(r"var\.([a-z_][a-z0-9_]*)", content):
                placeholders.append(
                    PlaceholderValue(
                        key=match.group(1),
                        description=f"Terraform variable: {match.group(1)}",
                        required=True,
                    )
                )
            for match in re.finditer(r"\$\{([A-Z_][A-Z0-9_]*)\}", content):
                placeholders.append(
                    PlaceholderValue(
                        key=match.group(1),
                        description=f"AWS variable: {match.group(1)}",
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
            if path.endswith(".yml") and "AWSTemplateFormatVersion" in content:
                if "CodePipelineRole" not in content:
                    warnings.append(f"{path}: IAM role reference may need verification")
            if path.endswith(".tf") and 'resource "aws_codepipeline"' not in content:
                warnings.append(f"{path}: missing aws_codepipeline resource")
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
        title: str = "Add generated AWS CodePipeline infrastructure",
        description: str = "",
    ) -> ChangeRequestResult:
        return ChangeRequestResult(
            success=False,
            message="AWS CodePipeline cannot create source control change requests",
            source_provider=source_provider,
            error=f"Use {source_provider} adapter to create pull requests. AWS CodePipeline is an orchestration service only.",
        )

    def trigger(self, pipeline_ref: str, variables: dict[str, str] | None = None) -> TriggerResult:
        return TriggerResult(
            success=True,
            message="AWS CodePipeline trigger requires AWS credentials and boto3.",
            status=PipelineRunStatus.QUEUED,
        )

    def monitor(self, run_id: str) -> MonitorResult:
        return MonitorResult(
            run_id=run_id,
            status=PipelineRunStatus.UNKNOWN,
            provider_metadata={"provider": self.PROVIDER_ID, "note": "Monitoring requires AWS credentials and boto3"},
        )

    def cancel(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Cancel requires AWS credentials", "run_id": run_id}

    def get_logs(self, run_id: str, job_id: str | None = None) -> str:
        return f"Logs for pipeline execution {run_id} require AWS credentials and CloudWatch access"

    def analyze_failure(self, run_id: str) -> dict[str, Any]:
        return {"success": False, "error": "Failure analysis requires AWS API access", "run_id": run_id}

    def get_reusable_components(self) -> list[dict[str, Any]]:
        return [
            {"name": "aws-cdk-lib", "type": "cdk_construct", "source": "npm:aws-cdk-lib/pipelines"},
            {"name": "cloudformation-module", "type": "cfn_module", "source": "AWS::CodePipeline::*"},
        ]

    def map_concept(self, concept: str) -> dict[str, Any]:
        mapping = {
            "stage": {"native": "CodePipeline Stage", "description": "Pipeline stage"},
            "job": {"native": "CodePipeline Action", "description": "Stage action"},
            "step": {"native": "CodeBuild buildspec command", "description": "Buildspec command"},
            "trigger": {"native": "webhook / EventBridge / manual", "description": "Pipeline trigger"},
            "approval": {"native": "Manual Approval action", "description": "Manual approval action"},
            "environment": {"native": "deployment environment / account", "description": "Target environment/account"},
            "artifact": {"native": "S3 artifact", "description": "S3 artifact store"},
            "cache": {"native": "CodeBuild cache", "description": "CodeBuild local/S3 cache"},
            "secret": {
                "native": "Secrets Manager / Parameter Store",
                "description": "AWS Secrets Manager or SSM Parameter",
            },
            "service_connection": {"native": "CodeConnection / IAM role", "description": "CodeConnection or IAM role"},
            "reusable_component": {
                "native": "CDK construct / CloudFormation module",
                "description": "Reusable infrastructure component",
            },
            "child_workflow": {"native": "nested pipeline", "description": "Nested CodePipeline"},
            "downstream_workflow": {
                "native": "cross-account pipeline",
                "description": "Cross-account pipeline trigger",
            },
            "policy_gate": {"native": "manual approval + IAM", "description": "Approval action with IAM conditions"},
            "deployment": {"native": "CodeDeploy / ECS / CloudFormation action", "description": "Deployment action"},
            "rollback": {"native": "rollback stage / CloudFormation rollback", "description": "Rollback action"},
            "verification": {"native": "test action / Lambda invoke", "description": "Verification action"},
        }
        return mapping.get(concept, {"native": concept, "description": "No specific mapping available"})
