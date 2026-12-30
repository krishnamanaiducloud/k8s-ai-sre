"""Enterprise sample artifacts for Pipeline Factory generated projects."""

from __future__ import annotations

import re
import textwrap

from .models import PipelineContext, PlaceholderValue


BUILD_TOOL_BY_APP = {
    "java": "maven",
    "nodejs": "npm",
    "python": "pip",
    "go": "go-mod",
    "dotnet": "dotnet-cli",
    "terraform": "terraform",
}

RUNTIME_BY_APP = {
    "java": "21",
    "nodejs": "20",
    "python": "3.12",
    "go": "1.22",
    "dotnet": "8.0",
    "terraform": "1.7",
}

TERRAFORM_PROVIDER_MODULES = {
    "aws": "infra/terraform/providers/aws/",
    "azure": "infra/terraform/providers/azure/",
    "gcp": "infra/terraform/providers/gcp/",
    "oci": "infra/terraform/providers/oci/",
    "kubernetes": "infra/terraform/providers/kubernetes/",
    "openshift": "infra/terraform/providers/openshift/",
    "hybrid": "infra/terraform/providers/hybrid/",
    "onprem": "infra/terraform/providers/onprem/",
}

IGNORED_PLACEHOLDER_KEYS = {
    "BITBUCKET_BRANCH",
    "BITBUCKET_CLONE_DIR",
    "BITBUCKET_COMMIT",
    "BITBUCKET_PIPELINE_UUID",
    "BUILDKITE_BRANCH",
    "BUILDKITE_COMMIT",
    "BUILDKITE_PIPELINE_SLUG",
    "BUILD_BUILDID",
    "BUILD_SOURCEBRANCHNAME",
    "CI",
    "CI_COMMIT_BRANCH",
    "CI_COMMIT_REF_SLUG",
    "CI_COMMIT_SHA",
    "CI_COMMIT_TAG",
    "CI_JOB_ID",
    "CI_PIPELINE_ID",
    "CI_PIPELINE_SOURCE",
    "GITHUB_ACTION",
    "GITHUB_REF",
    "GITHUB_REPOSITORY",
    "GITHUB_RUN_ID",
    "GITHUB_SERVER_URL",
    "GITHUB_SHA",
    "PWD",
}

PLACEHOLDER_CATALOG: dict[str, dict[str, object]] = {
    "APP_NAME": {
        "description": "Application or service name used for artifact, image, and deployment names.",
        "type": "string",
    },
    "APPLICATION_REPOSITORY_URL": {"description": "Application source repository URL.", "type": "repository"},
    "SOURCE_BRANCH": {
        "description": "Application source branch that triggers or deploys this pipeline.",
        "type": "ref",
    },
    "SHARED_TEMPLATE_REPOSITORY": {
        "description": "Reusable pipeline library or template repository URL/path.",
        "type": "repository",
    },
    "SHARED_TEMPLATE_REF": {
        "description": "Pinned reusable template reference. Prefer a signed tag or commit SHA.",
        "type": "ref",
    },
    "SHARED_TEMPLATE_PATH": {
        "description": "Path to the reusable pipeline workflow, component, task, or template.",
        "type": "path",
    },
    "SHARED_TEMPLATE_TYPE": {"description": "Reusable reference type: tag, commit, or branch.", "type": "enum"},
    "APP_LANGUAGE": {
        "description": "Application runtime family such as java, nodejs, python, go, dotnet, terraform, or generic.",
        "type": "enum",
    },
    "BUILD_TOOL": {"description": "Build tool used by the application.", "type": "enum"},
    "RUNTIME_VERSION": {"description": "Runtime or SDK version used by build and test steps.", "type": "string"},
    "PIPELINE_FACTORY_PROMPT": {
        "description": "Custom prompt or generation instruction captured with this scaffold.",
        "type": "string",
    },
    "RUN_REAL_COMMANDS": {
        "description": "Set true to execute commands; false leaves commands as auditable placeholders.",
        "type": "boolean",
    },
    "CLOUD_PROVIDER": {
        "description": "Target infrastructure provider for Terraform: all, aws, azure, gcp, oci, kubernetes, openshift, hybrid, or onprem.",
        "type": "enum",
    },
    "TERRAFORM_ACTION": {
        "description": "Terraform action to run: fmt, init, validate, plan, apply, or destroy.",
        "type": "enum",
    },
    "TERRAFORM_ROOT": {"description": "Root folder containing generated Terraform provider modules.", "type": "path"},
    "TERRAFORM_WORKING_DIR": {"description": "Terraform module directory selected by the runner.", "type": "path"},
    "TERRAFORM_WORKSPACE": {
        "description": "Terraform workspace name for the target environment.",
        "type": "environment",
    },
    "TERRAFORM_VAR_FILE": {"description": "Terraform variable file relative to the Terraform root.", "type": "path"},
    "TERRAFORM_PLAN_FILE": {"description": "Terraform plan output file.", "type": "path"},
    "TERRAFORM_BACKEND_CONFIG": {
        "description": "Terraform backend configuration file or backend-config arguments.",
        "type": "path",
    },
    "AWS_REGION": {"description": "AWS region for generated Terraform resources.", "type": "environment"},
    "AWS_ACCOUNT_ID": {"description": "AWS account ID allowed for Terraform execution.", "type": "string"},
    "AWS_ROLE_ARN": {
        "description": "AWS IAM role ARN used by CI/CD OIDC or federation.",
        "type": "credential",
        "sensitive": True,
    },
    "AWS_STATE_BUCKET": {"description": "S3 bucket used for Terraform remote state.", "type": "string"},
    "AWS_DYNAMODB_TABLE": {"description": "DynamoDB table used for Terraform state locking.", "type": "string"},
    "AWS_KMS_KEY_ID": {
        "description": "KMS key ID or ARN used to encrypt state and generated resources.",
        "type": "string",
    },
    "AWS_EKS_CLUSTER_NAME": {
        "description": "EKS cluster name for Kubernetes deployment integration.",
        "type": "string",
    },
    "AZURE_SUBSCRIPTION_ID": {"description": "Azure subscription ID used by Terraform.", "type": "string"},
    "AZURE_TENANT_ID": {"description": "Azure tenant ID used by Terraform.", "type": "string"},
    "AZURE_CLIENT_ID": {
        "description": "Azure service principal or workload identity client ID.",
        "type": "credential",
        "sensitive": True,
    },
    "AZURE_CLIENT_SECRET": {
        "description": "Azure service principal client secret when workload identity is not used.",
        "type": "secret",
        "sensitive": True,
    },
    "AZURE_LOCATION": {"description": "Azure region/location for generated resources.", "type": "environment"},
    "AZURE_RESOURCE_GROUP": {"description": "Azure resource group for sample resources.", "type": "string"},
    "AZURE_AKS_CLUSTER_NAME": {
        "description": "AKS cluster name for Kubernetes deployment integration.",
        "type": "string",
    },
    "AZURE_STORAGE_ACCOUNT": {
        "description": "Azure Storage account used for Terraform remote state.",
        "type": "string",
    },
    "AZURE_STATE_CONTAINER": {"description": "Azure Blob container used for Terraform remote state.", "type": "string"},
    "GCP_PROJECT_ID": {"description": "Google Cloud project ID used by Terraform.", "type": "string"},
    "GCP_REGION": {"description": "Google Cloud region for generated resources.", "type": "environment"},
    "GCP_SERVICE_ACCOUNT": {"description": "Google Cloud service account email used by CI/CD.", "type": "credential"},
    "GCP_STATE_BUCKET": {
        "description": "Google Cloud Storage bucket used for Terraform remote state.",
        "type": "string",
    },
    "GCP_GKE_CLUSTER_NAME": {
        "description": "GKE cluster name for Kubernetes deployment integration.",
        "type": "string",
    },
    "OCI_TENANCY_OCID": {
        "description": "Oracle Cloud tenancy OCID used by Terraform.",
        "type": "credential",
        "sensitive": True,
    },
    "OCI_USER_OCID": {
        "description": "Oracle Cloud user OCID used by Terraform API-key auth.",
        "type": "credential",
        "sensitive": True,
    },
    "OCI_FINGERPRINT": {"description": "Oracle Cloud API key fingerprint.", "type": "credential", "sensitive": True},
    "OCI_PRIVATE_KEY_PATH": {
        "description": "Path to Oracle Cloud API private key on the CI runner.",
        "type": "path",
        "sensitive": True,
    },
    "OCI_REGION": {"description": "Oracle Cloud region for generated resources.", "type": "environment"},
    "OCI_COMPARTMENT_OCID": {
        "description": "Oracle Cloud compartment OCID for generated resources.",
        "type": "credential",
        "sensitive": True,
    },
    "OCI_STATE_BUCKET": {"description": "Object Storage bucket used for Terraform remote state.", "type": "string"},
    "OCI_OKE_CLUSTER_NAME": {
        "description": "OKE cluster name for Kubernetes deployment integration.",
        "type": "string",
    },
    "KUBERNETES_HOST": {
        "description": "Kubernetes API server URL for direct provider configuration.",
        "type": "string",
    },
    "KUBERNETES_CLUSTER_CA_CERT": {
        "description": "Base64 encoded Kubernetes cluster CA certificate.",
        "type": "secret",
        "sensitive": True,
    },
    "KUBERNETES_TOKEN": {
        "description": "Kubernetes bearer token for CI/CD automation.",
        "type": "secret",
        "sensitive": True,
    },
    "OPENSHIFT_API_URL": {"description": "OpenShift API server URL.", "type": "string"},
    "OPENSHIFT_TOKEN": {
        "description": "OpenShift bearer token for CI/CD automation.",
        "type": "secret",
        "sensitive": True,
    },
    "OPENSHIFT_PROJECT": {"description": "OpenShift project/namespace for sample resources.", "type": "environment"},
    "HYBRID_CONTROL_PLANE_URL": {"description": "Hybrid or private-cloud control plane endpoint.", "type": "string"},
    "ONPREM_DATACENTER": {"description": "On-premises datacenter or site identifier.", "type": "string"},
    "RANCHER_URL": {"description": "Rancher Manager URL for hybrid Kubernetes fleets.", "type": "string"},
    "RANCHER_TOKEN": {"description": "Rancher API token for fleet automation.", "type": "secret", "sensitive": True},
    "APPLICATION_COMPLEXITY": {
        "description": "Terraform Factory application shape: standard, complex, or compound.",
        "type": "enum",
    },
    "COMPOUND_ARCHITECTURE_PATTERN": {
        "description": "Architecture pattern for compound Terraform generation, such as microservices, event-driven, data-platform, or ai-platform.",
        "type": "enum",
    },
    "APPLICATION_COMPONENTS_JSON": {
        "description": "JSON component inventory for complex or compound application topology.",
        "type": "string",
    },
    "SHARED_PLATFORM_SERVICES": {
        "description": "Comma-separated shared services required by the compound application.",
        "type": "string",
    },
    "ENVIRONMENT_STRATEGY": {
        "description": "Environment promotion strategy, for example workspace-per-environment or account-per-environment.",
        "type": "enum",
    },
    "TRAFFIC_STRATEGY": {"description": "Traffic management strategy for compound applications.", "type": "enum"},
    "RESILIENCY_TIER": {"description": "Resiliency tier for generated compound application contracts.", "type": "enum"},
    "SERVICE_MESH_MODE": {"description": "Service mesh posture for inter-component traffic.", "type": "enum"},
    "GLOBAL_TRAFFIC_POLICY": {
        "description": "Global ingress, routing, and failover policy for compound applications.",
        "type": "string",
    },
    "COMPONENT_SLO_CONFIG": {
        "description": "SLO and alerting policy configuration for generated workload components.",
        "type": "string",
    },
    "SONAR_HOST_URL": {"description": "SonarQube server URL.", "type": "string"},
    "SONAR_PROJECT_KEY": {"description": "SonarQube project key.", "type": "string"},
    "SONAR_TOKEN": {"description": "SonarQube token with analysis permission.", "type": "secret", "sensitive": True},
    "SONAR_QUALITY_GATE": {
        "description": "Whether the pipeline should enforce the SonarQube quality gate.",
        "type": "boolean",
    },
    "WIZ_CLIENT_ID": {"description": "Wiz service account client ID.", "type": "credential", "sensitive": True},
    "WIZ_CLIENT_SECRET": {"description": "Wiz service account client secret.", "type": "secret", "sensitive": True},
    "WIZ_API_URL": {"description": "Wiz API endpoint, for example https://api.us20.app.wiz.io.", "type": "string"},
    "WIZ_POLICY": {"description": "Wiz policy name or ID to enforce.", "type": "string"},
    "IMAGE_REGISTRY": {
        "description": "Container registry host, for example ghcr.io or registry.example.com.",
        "type": "string",
    },
    "IMAGE_REPOSITORY": {"description": "Container image repository path.", "type": "string"},
    "IMAGE_TAG": {"description": "Container image tag, usually a commit SHA or release version.", "type": "ref"},
    "CONTAINER_IMAGE": {"description": "Fully qualified container image reference.", "type": "string"},
    "DOCKERFILE_PATH": {"description": "Path to the Dockerfile or Containerfile.", "type": "path"},
    "SBOM_FORMAT": {"description": "SBOM output format such as cyclonedx-json or spdx-json.", "type": "enum"},
    "ARTIFACT_NAME": {"description": "Build artifact name to publish or promote.", "type": "string"},
    "HELM_CHART_PATH": {"description": "Helm chart path used for Kubernetes deployment.", "type": "path"},
    "HELM_VALUES_FILE": {"description": "Helm values file for the target environment.", "type": "path"},
    "HELM_RELEASE": {"description": "Helm release name.", "type": "string"},
    "K8S_NAMESPACE": {"description": "Kubernetes namespace for deployment.", "type": "environment"},
    "KUBE_CONTEXT": {"description": "Kubeconfig context for deployment.", "type": "environment"},
    "DEPLOY_ENVIRONMENT": {
        "description": "Deployment environment such as dev, qa, stage, or prod.",
        "type": "environment",
    },
    "ARGOCD_SERVER": {"description": "Argo CD server URL.", "type": "string"},
    "ARGOCD_APPLICATION": {"description": "Argo CD application name.", "type": "string"},
    "HEALTHCHECK_URL": {"description": "Post-deploy health endpoint URL.", "type": "string"},
    "SMOKE_TEST_URL": {"description": "Post-deploy smoke-test URL.", "type": "string"},
}


def infer_build_tool(ctx: PipelineContext) -> str:
    return ctx.build_tool or BUILD_TOOL_BY_APP.get(ctx.application_type or "generic", "custom")


def infer_runtime_version(ctx: PipelineContext) -> str:
    return ctx.runtime_version or RUNTIME_BY_APP.get(ctx.application_type or "generic", "latest")


def custom_prompt(ctx: PipelineContext) -> str:
    return (ctx.custom_prompt or "").strip()


def render_enterprise_supporting_files(ctx: PipelineContext, provider_id: str) -> dict[str, str]:
    """Return sample project files with concrete enterprise CI/CD placeholders."""
    app_language = ctx.application_type or "generic"
    build_tool = infer_build_tool(ctx)
    runtime_version = infer_runtime_version(ctx)
    source_branch = ctx.source_branch or ctx.branch or "main"
    shared_repo = ctx.shared_template_repository or "<SHARED_TEMPLATE_REPOSITORY>"
    shared_ref = ctx.shared_template_ref or "<SHARED_TEMPLATE_REF>"
    shared_path = ctx.shared_template_path or "<SHARED_TEMPLATE_PATH>"
    shared_type = ctx.shared_template_type or "tag"
    prompt = custom_prompt(ctx)

    files = {
        "ci/scripts/lib.sh": _lib_script(),
        "ci/scripts/build.sh": _build_script(app_language, build_tool, runtime_version),
        "ci/scripts/test.sh": _test_script(app_language, build_tool),
        "ci/scripts/quality.sh": _quality_script(),
        "ci/scripts/security.sh": _security_script(),
        "ci/scripts/scan.sh": _scan_script(),
        "ci/scripts/terraform.sh": _terraform_script(),
        "ci/scripts/package.sh": _package_script(),
        "ci/scripts/deploy.sh": _deploy_script(),
        "ci/scripts/verify.sh": _verify_script(),
        "pipeline-factory/placeholders.env.example": _env_example(
            ctx,
            app_language,
            build_tool,
            runtime_version,
            source_branch,
            shared_repo,
            shared_ref,
            shared_path,
            shared_type,
            prompt,
        ),
        "pipeline-factory/quality-gates.yml": _quality_gates(provider_id),
        "pipeline-factory/prompt.md": _prompt_markdown(prompt),
        "pipeline-factory/README.md": _readme(
            provider_id,
            app_language,
            build_tool,
            runtime_version,
            source_branch,
            shared_repo,
            shared_ref,
            shared_path,
        ),
    }
    files.update(_terraform_files())
    return files


def render_terraform_factory_files(
    ctx: PipelineContext,
    cloud_provider: str = "all",
    create_sample_resources: bool = False,
    resource_name_prefix: str | None = None,
) -> dict[str, str]:
    """Return standalone Terraform Factory files for one provider or all providers."""
    provider = (cloud_provider or "all").strip().lower().replace("-", "").replace("_", "").replace(" ", "")
    if provider == "google":
        provider = "gcp"
    if provider == "oracle":
        provider = "oci"
    if provider not in (set(TERRAFORM_PROVIDER_MODULES) | {"all"}):
        provider = "all"

    files = _filter_terraform_files(_terraform_files(), provider)
    prompt = custom_prompt(ctx)
    app_name = str(ctx.extra_config.get("app_name") or "sample-application")
    environment = ctx.environment or str(ctx.extra_config.get("environment") or "dev")
    name_prefix = resource_name_prefix or str(ctx.extra_config.get("resource_name_prefix") or app_name)
    source_branch = ctx.source_branch or ctx.branch or "main"
    complexity = _normalize_application_complexity(str(ctx.extra_config.get("application_complexity") or "standard"))
    architecture_pattern = _normalize_architecture_pattern(
        str(ctx.extra_config.get("architecture_pattern") or "single-service")
    )
    advanced_enabled = complexity in {"complex", "compound"}

    if "infra/terraform/env/dev.tfvars.example" in files:
        files["infra/terraform/env/dev.tfvars.example"] = _customize_tfvars_example(
            files["infra/terraform/env/dev.tfvars.example"],
            app_name=app_name,
            environment=environment,
            repository=ctx.repository,
            source_branch=source_branch,
            resource_name_prefix=name_prefix,
            create_sample_resources=create_sample_resources,
        )

    if advanced_enabled:
        files.update(
            _terraform_advanced_factory_files(
                ctx,
                provider=provider,
                app_name=app_name,
                environment=environment,
                resource_name_prefix=name_prefix,
                create_sample_resources=create_sample_resources,
            )
        )

    files.update(
        {
            "ci/scripts/lib.sh": _lib_script(),
            "ci/scripts/terraform.sh": _terraform_script(),
            "terraform-factory/README.md": _terraform_factory_readme(
                provider,
                app_name,
                environment,
                prompt,
                complexity,
                architecture_pattern,
            ),
            "terraform-factory/prompt.md": _prompt_markdown(prompt),
            "terraform-factory/variables.env.example": _terraform_factory_env_example(
                ctx,
                provider,
                app_name,
                environment,
                name_prefix,
                create_sample_resources,
                complexity,
                architecture_pattern,
            ),
            "terraform-factory/quality-gates.yml": _terraform_factory_quality_gates(
                provider,
                complexity,
                architecture_pattern,
            ),
        }
    )
    return files


def merge_placeholders(rendered: dict[str, str], placeholders: list[PlaceholderValue]) -> list[PlaceholderValue]:
    """Add enterprise placeholders discovered in generated files and deduplicate."""
    by_key: dict[str, PlaceholderValue] = {}
    for placeholder in placeholders:
        if placeholder.key in IGNORED_PLACEHOLDER_KEYS:
            continue
        by_key.setdefault(placeholder.key, placeholder)

    for path, content in rendered.items():
        for key in _extract_catalog_keys(content):
            if key in by_key:
                if path not in by_key[key].referenced_files:
                    by_key[key].referenced_files.append(path)
                continue
            meta = PLACEHOLDER_CATALOG.get(key, {})
            by_key[key] = PlaceholderValue(
                key=key,
                description=str(meta.get("description") or f"Pipeline variable: {key}"),
                required=True,
                type=str(meta.get("type") or "string"),  # type: ignore[arg-type]
                sensitive=bool(meta.get("sensitive", False)),
                suggested_source=_suggested_source(key),
                referenced_files=[path],
            )
    return sorted(by_key.values(), key=lambda item: item.key)


def pipeline_setup_markdown(
    ctx: PipelineContext,
    provider_id: str,
    generated_paths: list[str],
    placeholders: list[PlaceholderValue],
) -> str:
    source_branch = ctx.source_branch or ctx.branch or "main"
    prompt_text = custom_prompt(ctx) or "No custom prompt supplied."
    top_placeholders = "\n".join(f"- `{p.key}`: {p.description}" for p in placeholders[:80])
    if not top_placeholders:
        top_placeholders = "- No unresolved placeholders were detected."

    return textwrap.dedent(
        f"""\
        # Pipeline Factory Setup

        Provider: {provider_id}
        Application: {ctx.application_type}
        Repository: {ctx.repository}
        Source branch: {source_branch}
        Shared template repository: {ctx.shared_template_repository or "<SHARED_TEMPLATE_REPOSITORY>"}
        Shared template ref: {ctx.shared_template_ref or "<SHARED_TEMPLATE_REF>"}

        ## Custom Prompt

        ```text
        {prompt_text}
        ```

        ## Generated Files

        {chr(10).join(f"- `{path}`" for path in generated_paths)}

        ## Required Placeholder Updates

        {top_placeholders}

        ## Activation Checklist

        1. Replace repository, branch, shared library, registry, cluster, SonarQube, Wiz, Terraform, and deployment placeholders.
        2. Put secrets in the provider secret store, not in generated YAML or scripts.
        3. Leave `RUN_REAL_COMMANDS=false` for dry-run validation, then set it to `true` after tools and credentials are ready.
        4. Configure Terraform backend state, workspace, variable files, and cloud credentials before enabling `plan` or `apply`.
        5. Pin shared libraries by tag or commit SHA for reproducible builds.
        6. Run provider-native linting plus a dry-run pipeline before opening the pull request.
        """
    )


def _extract_catalog_keys(content: str) -> set[str]:
    keys: set[str] = set()
    patterns = [
        r"\$\{([A-Z][A-Z0-9_]{2,})\}",
        r"\$([A-Z][A-Z0-9_]{2,})\b",
        r"\$\(([A-Z][A-Z0-9_]{2,})\)",
        r"<([A-Z][A-Z0-9_]{2,})>",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, content):
            key = match.group(1)
            if key in PLACEHOLDER_CATALOG and key not in IGNORED_PLACEHOLDER_KEYS:
                keys.add(key)
    return keys


def _suggested_source(key: str) -> str:
    if key.endswith("_TOKEN") or key.endswith("_SECRET") or key in {"WIZ_CLIENT_ID"}:
        return "Provider secret store"
    if key.startswith("SONAR_"):
        return "SonarQube project settings"
    if key.startswith("WIZ_"):
        return "Wiz service account settings"
    if key.startswith("AWS_"):
        return "AWS account, IAM, or Terraform backend settings"
    if key.startswith("AZURE_"):
        return "Azure subscription, identity, or Terraform backend settings"
    if key.startswith("GCP_"):
        return "Google Cloud project, identity, or Terraform backend settings"
    if key.startswith("OCI_"):
        return "Oracle Cloud tenancy, identity, or Terraform backend settings"
    if key.startswith("TERRAFORM_") or key == "CLOUD_PROVIDER":
        return "Terraform workspace/backend configuration"
    if (
        key.startswith("K8S_")
        or key.startswith("KUBE_")
        or key.startswith("KUBERNETES_")
        or key.startswith("OPENSHIFT_")
        or key.startswith("ARGOCD_")
    ):
        return "Deployment environment settings"
    if key.startswith("HYBRID_") or key.startswith("ONPREM_") or key.startswith("RANCHER_"):
        return "Hybrid or on-prem platform settings"
    return "Pipeline variable or repository setting"


def _lib_script() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail

log_section() {
  printf '\\n==> %s\\n' "$1"
}

run_or_echo() {
  if [[ "${RUN_REAL_COMMANDS:-false}" == "true" ]]; then
    "$@"
  else
    printf 'DRY RUN:'
    printf ' %q' "$@"
    printf '\\n'
  fi
}

require_for_real_run() {
  local name="$1"
  if [[ "${RUN_REAL_COMMANDS:-false}" == "true" && -z "${!name:-}" ]]; then
    echo "Missing required variable: ${name}" >&2
    exit 2
  fi
}

default_image_tag() {
  printf '%s' "${IMAGE_TAG:-${GITHUB_SHA:-${CI_COMMIT_SHA:-${BUILD_BUILDID:-local}}}}"
}
"""


def _build_script(app_language: str, build_tool: str, runtime_version: str) -> str:
    return f"""#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
source "${{SCRIPT_DIR}}/lib.sh"

: "${{APP_LANGUAGE:={app_language}}}"
: "${{BUILD_TOOL:={build_tool}}}"
: "${{RUNTIME_VERSION:={runtime_version}}}"
: "${{SOURCE_BRANCH:=${{GITHUB_REF##*/}}}}"
: "${{ARTIFACT_NAME:=application-artifact}}"

log_section "Build"
echo "Application: ${{APP_NAME:-sample-application}}"
echo "Repository: ${{APPLICATION_REPOSITORY_URL:-<APPLICATION_REPOSITORY_URL>}}"
echo "Branch: ${{SOURCE_BRANCH:-<SOURCE_BRANCH>}}"
echo "Language/runtime: ${{APP_LANGUAGE}} ${{RUNTIME_VERSION}}"
echo "Build tool: ${{BUILD_TOOL}}"
echo "Prompt: ${{PIPELINE_FACTORY_PROMPT:-<PIPELINE_FACTORY_PROMPT>}}"

case "${{BUILD_TOOL}}" in
  maven)
    run_or_echo mvn -B -ntp -DskipTests package
    ;;
  gradle)
    run_or_echo ./gradlew clean build -x test
    ;;
  npm)
    run_or_echo npm ci
    run_or_echo npm run build --if-present
    ;;
  yarn)
    run_or_echo yarn install --frozen-lockfile
    run_or_echo yarn build
    ;;
  pip)
    run_or_echo python -m pip install -r requirements.txt
    run_or_echo python -m compileall .
    ;;
  poetry)
    run_or_echo poetry install --no-interaction
    run_or_echo poetry build
    ;;
  go-mod)
    run_or_echo go mod download
    run_or_echo go build ./...
    ;;
  dotnet-cli)
    run_or_echo dotnet restore
    run_or_echo dotnet build --configuration Release --no-restore
    ;;
  terraform)
    run_or_echo bash ci/scripts/terraform.sh validate
    ;;
  *)
    echo "TODO: replace with the build command for ${{APP_LANGUAGE}}/${{BUILD_TOOL}}."
    ;;
esac

run_or_echo mkdir -p dist
run_or_echo tar -czf "dist/${{ARTIFACT_NAME}}.tgz" .
"""


def _test_script(app_language: str, build_tool: str) -> str:
    return f"""#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
source "${{SCRIPT_DIR}}/lib.sh"

: "${{APP_LANGUAGE:={app_language}}}"
: "${{BUILD_TOOL:={build_tool}}}"

log_section "Test"
case "${{BUILD_TOOL}}" in
  maven)
    run_or_echo mvn -B -ntp test
    ;;
  gradle)
    run_or_echo ./gradlew test
    ;;
  npm)
    run_or_echo npm test -- --ci
    ;;
  yarn)
    run_or_echo yarn test --ci
    ;;
  pip|poetry)
    run_or_echo python -m pytest --junitxml=test-results/unit.xml --cov=. --cov-report=xml
    ;;
  go-mod)
    run_or_echo go test ./... -coverprofile=test-results/coverage.out
    ;;
  dotnet-cli)
    run_or_echo dotnet test --configuration Release --logger trx --results-directory test-results
    ;;
  terraform)
    run_or_echo bash ci/scripts/terraform.sh plan
    ;;
  *)
    echo "TODO: replace with unit, integration, and contract test commands."
    ;;
esac

run_or_echo mkdir -p test-results coverage
"""


def _quality_script() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"

: "${SONAR_HOST_URL:=https://sonarqube.example.com}"
: "${SONAR_PROJECT_KEY:=${APP_NAME:-sample-application}}"
: "${SONAR_QUALITY_GATE:=true}"

log_section "Quality Gates"
echo "SonarQube URL: ${SONAR_HOST_URL}"
echo "SonarQube project: ${SONAR_PROJECT_KEY}"

if [[ -n "${SONAR_TOKEN:-}" ]]; then
  run_or_echo sonar-scanner \
    -Dsonar.host.url="${SONAR_HOST_URL}" \
    -Dsonar.projectKey="${SONAR_PROJECT_KEY}" \
    -Dsonar.login="${SONAR_TOKEN}" \
    -Dsonar.qualitygate.wait="${SONAR_QUALITY_GATE}"
else
  echo "TODO: set SONAR_TOKEN as a masked secret and enable sonar-scanner."
fi
"""


def _security_script() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"

: "${WIZ_API_URL:=https://api.us20.app.wiz.io}"
: "${WIZ_POLICY:=Default vulnerabilities policy}"
: "${IMAGE_REGISTRY:=registry.example.com}"
: "${IMAGE_REPOSITORY:=platform/sample-application}"
: "${CONTAINER_IMAGE:=${IMAGE_REGISTRY}/${IMAGE_REPOSITORY}:$(default_image_tag)}"
: "${SBOM_FORMAT:=cyclonedx-json}"
: "${TERRAFORM_ROOT:=infra/terraform}"

log_section "Security Scans"
echo "Container image: ${CONTAINER_IMAGE}"
echo "Wiz API URL: ${WIZ_API_URL}"

run_or_echo mkdir -p security-reports
run_or_echo bash -lc "command -v gitleaks >/dev/null && gitleaks detect --source . --report-path security-reports/gitleaks.json || true"
run_or_echo bash -lc "command -v trivy >/dev/null && trivy fs --format sarif --output security-reports/trivy-fs.sarif . || true"
run_or_echo bash -lc "command -v trivy >/dev/null && trivy config --format sarif --output security-reports/trivy-iac.sarif ${TERRAFORM_ROOT} || true"
run_or_echo bash -lc "command -v checkov >/dev/null && checkov -d ${TERRAFORM_ROOT} -o sarif --output-file-path security-reports/checkov-iac.sarif || true"
run_or_echo bash -lc "command -v syft >/dev/null && syft . -o ${SBOM_FORMAT}=security-reports/sbom.json || true"

if [[ -n "${WIZ_CLIENT_ID:-}" && -n "${WIZ_CLIENT_SECRET:-}" ]]; then
  run_or_echo wizcli auth --id "${WIZ_CLIENT_ID}" --secret "${WIZ_CLIENT_SECRET}" --api "${WIZ_API_URL}"
  run_or_echo wizcli docker scan --image "${CONTAINER_IMAGE}" --policy "${WIZ_POLICY}" --output security-reports/wiz-image.json
  run_or_echo wizcli iac scan --path "${TERRAFORM_ROOT}" --policy "${WIZ_POLICY}" --output security-reports/wiz-iac.json
else
  echo "TODO: set WIZ_CLIENT_ID and WIZ_CLIENT_SECRET as masked secrets, then enable Wiz image/IaC scans."
fi
"""


def _scan_script() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

"${SCRIPT_DIR}/quality.sh"
"${SCRIPT_DIR}/terraform.sh" validate
"${SCRIPT_DIR}/security.sh"
"""


def _terraform_script() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
source "${SCRIPT_DIR}/lib.sh"

: "${CLOUD_PROVIDER:=all}"
: "${TERRAFORM_ACTION:=validate}"
: "${TERRAFORM_ROOT:=infra/terraform}"
: "${TERRAFORM_WORKING_DIR:=}"
: "${TERRAFORM_WORKSPACE:=default}"
: "${TERRAFORM_VAR_FILE:=env/dev.tfvars.example}"
: "${TERRAFORM_PLAN_FILE:=tfplan}"
: "${TERRAFORM_BACKEND_CONFIG:=}"

ACTION="${1:-${TERRAFORM_ACTION}}"

absolute_or_repo_path() {
  local value="$1"
  if [[ -z "${value}" ]]; then
    return 0
  fi
  if [[ "${value}" = /* ]]; then
    printf '%s' "${value}"
  else
    printf '%s/%s' "${REPO_ROOT}" "${value}"
  fi
}

terraform_targets() {
  case "${CLOUD_PROVIDER}" in
    all|"")
      printf '%s\n' aws azure gcp oci kubernetes openshift hybrid onprem
      ;;
    aws|azure|gcp|oci|kubernetes|openshift|hybrid|onprem)
      printf '%s\n' "${CLOUD_PROVIDER}"
      ;;
    *)
      echo "Unsupported CLOUD_PROVIDER=${CLOUD_PROVIDER}. Use all, aws, azure, gcp, oci, kubernetes, openshift, hybrid, or onprem." >&2
      exit 2
      ;;
  esac
}

validate_provider_env() {
  local target="$1"
  if [[ "${RUN_REAL_COMMANDS:-false}" != "true" ]]; then
    return 0
  fi
  case "${target}" in
    aws)
      require_for_real_run AWS_REGION
      require_for_real_run AWS_ACCOUNT_ID
      ;;
    azure)
      require_for_real_run AZURE_SUBSCRIPTION_ID
      require_for_real_run AZURE_TENANT_ID
      require_for_real_run AZURE_LOCATION
      ;;
    gcp)
      require_for_real_run GCP_PROJECT_ID
      require_for_real_run GCP_REGION
      ;;
    oci)
      require_for_real_run OCI_TENANCY_OCID
      require_for_real_run OCI_REGION
      require_for_real_run OCI_COMPARTMENT_OCID
      ;;
    kubernetes)
      require_for_real_run KUBE_CONTEXT
      require_for_real_run K8S_NAMESPACE
      ;;
    openshift)
      require_for_real_run OPENSHIFT_API_URL
      require_for_real_run OPENSHIFT_PROJECT
      ;;
    hybrid)
      require_for_real_run HYBRID_CONTROL_PLANE_URL
      ;;
    onprem)
      require_for_real_run ONPREM_DATACENTER
      ;;
  esac
}

target_working_dirs() {
  local tf_root
  tf_root="$(absolute_or_repo_path "${TERRAFORM_ROOT}")"
  if [[ -n "${TERRAFORM_WORKING_DIR}" ]]; then
    absolute_or_repo_path "${TERRAFORM_WORKING_DIR}"
    printf '\n'
    return 0
  fi
  for target in $(terraform_targets); do
    printf '%s/providers/%s\n' "${tf_root}" "${target}"
  done
}

run_terraform_dir() {
  local working_dir="$1"
  local target
  target="$(basename "${working_dir}")"
  validate_provider_env "${target}"

  if [[ ! -d "${working_dir}" ]]; then
    echo "Skipping missing Terraform directory: ${working_dir}"
    return 0
  fi

  local tf_root var_file_path backend_config_path
  tf_root="$(absolute_or_repo_path "${TERRAFORM_ROOT}")"
  var_file_path="$(absolute_or_repo_path "${TERRAFORM_ROOT}/${TERRAFORM_VAR_FILE}")"
  backend_config_path=""
  if [[ -n "${TERRAFORM_BACKEND_CONFIG}" ]]; then
    backend_config_path="$(absolute_or_repo_path "${TERRAFORM_BACKEND_CONFIG}")"
  fi

  local var_args=()
  if [[ -f "${var_file_path}" ]]; then
    var_args=(-var-file="${var_file_path}")
  else
    echo "TODO: create Terraform variable file ${var_file_path} from infra/terraform/env/dev.tfvars.example."
  fi

  local backend_args=()
  if [[ -n "${backend_config_path}" && -f "${backend_config_path}" ]]; then
    backend_args=(-backend-config="${backend_config_path}")
  elif [[ -n "${TERRAFORM_BACKEND_CONFIG}" ]]; then
    echo "TODO: create Terraform backend config ${backend_config_path} from infra/terraform/backend.tf.example."
  fi

  log_section "Terraform ${ACTION}: ${target}"
  echo "Working dir: ${working_dir}"
  echo "Workspace: ${TERRAFORM_WORKSPACE}"
  echo "Var file: ${var_file_path}"
  echo "Backend config: ${backend_config_path:-backend disabled for validation}"

  pushd "${working_dir}" >/dev/null
  case "${ACTION}" in
    fmt)
      run_or_echo terraform fmt -check -recursive
      ;;
    init)
      run_or_echo terraform init -input=false "${backend_args[@]}"
      ;;
    validate)
      run_or_echo terraform fmt -check -recursive
      run_or_echo terraform init -input=false -backend=false
      run_or_echo terraform validate
      ;;
    plan)
      run_or_echo terraform fmt -check -recursive
      run_or_echo terraform init -input=false "${backend_args[@]}"
      run_or_echo terraform workspace select "${TERRAFORM_WORKSPACE}" || run_or_echo terraform workspace new "${TERRAFORM_WORKSPACE}"
      run_or_echo terraform validate
      run_or_echo terraform plan -input=false -out="${TERRAFORM_PLAN_FILE}" "${var_args[@]}"
      ;;
    apply)
      run_or_echo terraform init -input=false "${backend_args[@]}"
      run_or_echo terraform workspace select "${TERRAFORM_WORKSPACE}" || run_or_echo terraform workspace new "${TERRAFORM_WORKSPACE}"
      run_or_echo terraform apply -input=false -auto-approve "${TERRAFORM_PLAN_FILE}"
      ;;
    destroy)
      run_or_echo terraform init -input=false "${backend_args[@]}"
      run_or_echo terraform workspace select "${TERRAFORM_WORKSPACE}" || run_or_echo terraform workspace new "${TERRAFORM_WORKSPACE}"
      run_or_echo terraform destroy -input=false -auto-approve "${var_args[@]}"
      ;;
    *)
      echo "Unsupported TERRAFORM_ACTION=${ACTION}. Use fmt, init, validate, plan, apply, or destroy." >&2
      exit 2
      ;;
  esac
  popd >/dev/null
}

for dir in $(target_working_dirs); do
  run_terraform_dir "${dir}"
done
"""


def _package_script() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"

: "${IMAGE_REGISTRY:=registry.example.com}"
: "${IMAGE_REPOSITORY:=platform/sample-application}"
: "${IMAGE_TAG:=$(default_image_tag)}"
: "${CONTAINER_IMAGE:=${IMAGE_REGISTRY}/${IMAGE_REPOSITORY}:${IMAGE_TAG}}"
: "${DOCKERFILE_PATH:=Dockerfile}"

log_section "Package and Publish"
echo "Image: ${CONTAINER_IMAGE}"
run_or_echo docker build -f "${DOCKERFILE_PATH}" -t "${CONTAINER_IMAGE}" .
run_or_echo docker push "${CONTAINER_IMAGE}"
run_or_echo mkdir -p dist
printf '%s\\n' "${CONTAINER_IMAGE}" > dist/image.txt
"""


def _deploy_script() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"

: "${DEPLOY_ENVIRONMENT:=dev}"
: "${K8S_NAMESPACE:=sample-app}"
: "${KUBE_CONTEXT:=<KUBE_CONTEXT>}"
: "${HELM_RELEASE:=${APP_NAME:-sample-application}}"
: "${HELM_CHART_PATH:=deploy/chart}"
: "${HELM_VALUES_FILE:=deploy/values-${DEPLOY_ENVIRONMENT}.yaml}"
: "${ARGOCD_SERVER:=https://argocd.example.com}"
: "${ARGOCD_APPLICATION:=${APP_NAME:-sample-application}}"
: "${TERRAFORM_ACTION:=validate}"
: "${TERRAFORM_ROOT:=infra/terraform}"

log_section "Deploy"
echo "Environment: ${DEPLOY_ENVIRONMENT}"
echo "Namespace: ${K8S_NAMESPACE}"
echo "Kube context: ${KUBE_CONTEXT}"

case "${TERRAFORM_ACTION}" in
  apply|destroy)
    "${SCRIPT_DIR}/terraform.sh" "${TERRAFORM_ACTION}"
    ;;
  plan)
    "${SCRIPT_DIR}/terraform.sh" plan
    ;;
  *)
    echo "Terraform deploy action skipped. Set TERRAFORM_ACTION=plan, apply, or destroy when infrastructure changes are part of deployment."
    ;;
esac

if [[ -f "${HELM_CHART_PATH}/Chart.yaml" ]]; then
  run_or_echo helm upgrade --install "${HELM_RELEASE}" "${HELM_CHART_PATH}" \
    --namespace "${K8S_NAMESPACE}" \
    --create-namespace \
    --values "${HELM_VALUES_FILE}" \
    --set image.repository="${IMAGE_REGISTRY:-registry.example.com}/${IMAGE_REPOSITORY:-platform/sample-application}" \
    --set image.tag="${IMAGE_TAG:-$(default_image_tag)}"
else
  echo "TODO: add Helm chart at ${HELM_CHART_PATH}, or replace with kubectl/kustomize/Argo CD commands."
fi

echo "Argo CD placeholder: argocd app sync ${ARGOCD_APPLICATION} --server ${ARGOCD_SERVER}"
"${SCRIPT_DIR}/verify.sh"
"""


def _verify_script() -> str:
    return """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"

: "${HEALTHCHECK_URL:=https://app.example.com/healthz}"
: "${SMOKE_TEST_URL:=https://app.example.com/}"

log_section "Post-deploy Verification"
run_or_echo curl --fail --retry 6 --retry-delay 10 "${HEALTHCHECK_URL}"
run_or_echo curl --fail --retry 3 "${SMOKE_TEST_URL}"
echo "TODO: add synthetic transaction, canary analysis, and rollback trigger for production."
"""


def _terraform_files() -> dict[str, str]:
    return {
        "infra/terraform/README.md": _terraform_readme(),
        "infra/terraform/versions.tf": _terraform_root_versions(),
        "infra/terraform/backend.tf.example": _terraform_backend_example(),
        "infra/terraform/env/dev.tfvars.example": _terraform_tfvars_example(),
        "infra/terraform/providers/aws/main.tf": _terraform_aws_main(),
        "infra/terraform/providers/aws/variables.tf": _terraform_aws_variables(),
        "infra/terraform/providers/aws/outputs.tf": _terraform_aws_outputs(),
        "infra/terraform/providers/azure/main.tf": _terraform_azure_main(),
        "infra/terraform/providers/azure/variables.tf": _terraform_azure_variables(),
        "infra/terraform/providers/azure/outputs.tf": _terraform_azure_outputs(),
        "infra/terraform/providers/gcp/main.tf": _terraform_gcp_main(),
        "infra/terraform/providers/gcp/variables.tf": _terraform_gcp_variables(),
        "infra/terraform/providers/gcp/outputs.tf": _terraform_gcp_outputs(),
        "infra/terraform/providers/oci/main.tf": _terraform_oci_main(),
        "infra/terraform/providers/oci/variables.tf": _terraform_oci_variables(),
        "infra/terraform/providers/oci/outputs.tf": _terraform_oci_outputs(),
        "infra/terraform/providers/kubernetes/main.tf": _terraform_kubernetes_main(),
        "infra/terraform/providers/kubernetes/variables.tf": _terraform_kubernetes_variables(),
        "infra/terraform/providers/kubernetes/outputs.tf": _terraform_kubernetes_outputs(),
        "infra/terraform/providers/openshift/main.tf": _terraform_openshift_main(),
        "infra/terraform/providers/openshift/variables.tf": _terraform_openshift_variables(),
        "infra/terraform/providers/openshift/outputs.tf": _terraform_openshift_outputs(),
        "infra/terraform/providers/hybrid/main.tf": _terraform_hybrid_main(),
        "infra/terraform/providers/hybrid/variables.tf": _terraform_hybrid_variables(),
        "infra/terraform/providers/hybrid/outputs.tf": _terraform_hybrid_outputs(),
        "infra/terraform/providers/onprem/main.tf": _terraform_onprem_main(),
        "infra/terraform/providers/onprem/variables.tf": _terraform_onprem_variables(),
        "infra/terraform/providers/onprem/outputs.tf": _terraform_onprem_outputs(),
    }


def _filter_terraform_files(files: dict[str, str], provider: str) -> dict[str, str]:
    if provider == "all":
        return dict(files)

    keep_prefix = TERRAFORM_PROVIDER_MODULES[provider]
    always_keep = {
        "infra/terraform/README.md",
        "infra/terraform/versions.tf",
        "infra/terraform/backend.tf.example",
        "infra/terraform/env/dev.tfvars.example",
    }
    return {path: content for path, content in files.items() if path in always_keep or path.startswith(keep_prefix)}


def _customize_tfvars_example(
    content: str,
    app_name: str,
    environment: str,
    repository: str,
    source_branch: str,
    resource_name_prefix: str,
    create_sample_resources: bool,
) -> str:
    replacements = {
        'app_name = "sample-application"': f'app_name = "{_hcl_string(app_name)}"',
        'environment = "dev"': f'environment = "{_hcl_string(environment)}"',
        'application_repository_url = "<APPLICATION_REPOSITORY_URL>"': f'application_repository_url = "{_hcl_string(repository or "<APPLICATION_REPOSITORY_URL>")}"',
        'source_branch = "<SOURCE_BRANCH>"': f'source_branch = "{_hcl_string(source_branch)}"',
        "create_sample_resources = false": f"create_sample_resources = {str(create_sample_resources).lower()}",
        'resource_name_prefix = "sample-application"': f'resource_name_prefix = "{_hcl_string(resource_name_prefix)}"',
    }
    for old, new in replacements.items():
        content = content.replace(old, new)
    return content


def _hcl_string(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def _normalize_application_complexity(value: str) -> str:
    normalized = (value or "standard").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "simple": "standard",
        "single": "standard",
        "single_service": "standard",
        "advanced": "complex",
        "multi_service": "complex",
        "multiservice": "complex",
        "composite": "compound",
        "multi_app": "compound",
        "multi_application": "compound",
    }
    normalized = aliases.get(normalized, normalized)
    return normalized if normalized in {"standard", "complex", "compound"} else "standard"


def _normalize_architecture_pattern(value: str) -> str:
    normalized = (value or "single-service").strip().lower().replace("_", "-").replace(" ", "-")
    aliases = {
        "microservice": "microservices",
        "micro-services": "microservices",
        "event": "event-driven",
        "events": "event-driven",
        "data": "data-platform",
        "ml": "ai-platform",
        "machine-learning": "ai-platform",
    }
    normalized = aliases.get(normalized, normalized)
    return (
        normalized
        if normalized
        in {"single-service", "microservices", "event-driven", "data-platform", "ai-platform", "modular-monolith"}
        else "microservices"
    )


def _as_string_list(value: object, default: list[str]) -> list[str]:
    if isinstance(value, list):
        items = [str(item).strip() for item in value if str(item).strip()]
        return items or default
    if isinstance(value, str) and value.strip():
        items = [item.strip() for item in re.split(r"[,;\n]+", value) if item.strip()]
        return items or default
    return default


def _component_inventory(ctx: PipelineContext, app_name: str) -> list[dict[str, object]]:
    raw_components = ctx.extra_config.get("components")
    if isinstance(raw_components, list):
        components = [_normalize_component(item, idx) for idx, item in enumerate(raw_components)]
        components = [item for item in components if item["name"]]
        if components:
            return components

    blueprint = str(ctx.extra_config.get("component_blueprint") or "").strip()
    parsed = _parse_component_blueprint(blueprint)
    if parsed:
        return parsed

    return [
        {
            "name": "web",
            "kind": "frontend",
            "runtime": "nodejs",
            "exposure": "public",
            "replicas": 2,
            "dependencies": ["api"],
            "data_stores": [],
            "queues": [],
            "topics": [],
            "slo": "99.9",
        },
        {
            "name": "api",
            "kind": "service",
            "runtime": "java",
            "exposure": "internal",
            "replicas": 3,
            "dependencies": ["worker"],
            "data_stores": ["primary-postgres", "cache-redis"],
            "queues": ["orders-events"],
            "topics": ["orders.created", "orders.updated"],
            "slo": "99.95",
        },
        {
            "name": "worker",
            "kind": "worker",
            "runtime": "python",
            "exposure": "private",
            "replicas": 2,
            "dependencies": [],
            "data_stores": ["primary-postgres"],
            "queues": ["orders-events"],
            "topics": ["orders.processed"],
            "slo": "99.5",
        },
        {
            "name": "scheduler",
            "kind": "job",
            "runtime": "go",
            "exposure": "private",
            "replicas": 1,
            "dependencies": ["api"],
            "data_stores": [],
            "queues": [],
            "topics": [],
            "slo": "99.0",
        },
    ]


def _parse_component_blueprint(blueprint: str) -> list[dict[str, object]]:
    """Parse optional lines formatted as name|kind|runtime|exposure|replicas|deps."""
    components: list[dict[str, object]] = []
    for idx, line in enumerate(blueprint.splitlines()):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = [part.strip() for part in text.split("|")]
        if not parts[0]:
            continue
        raw = {
            "name": parts[0],
            "kind": parts[1] if len(parts) > 1 else "service",
            "runtime": parts[2] if len(parts) > 2 else "container",
            "exposure": parts[3] if len(parts) > 3 else "internal",
            "replicas": parts[4] if len(parts) > 4 else 2,
            "dependencies": parts[5] if len(parts) > 5 else "",
        }
        components.append(_normalize_component(raw, idx))
    return components


def _normalize_component(raw: object, idx: int) -> dict[str, object]:
    item = raw if isinstance(raw, dict) else {}
    name = _slug(str(item.get("name") or f"component-{idx + 1}"))
    replicas_raw = item.get("replicas", 2)
    try:
        replicas = max(1, int(str(replicas_raw)))
    except ValueError:
        replicas = 2
    return {
        "name": name,
        "kind": str(item.get("kind") or "service").strip() or "service",
        "runtime": str(item.get("runtime") or "container").strip() or "container",
        "exposure": str(item.get("exposure") or "internal").strip() or "internal",
        "replicas": replicas,
        "dependencies": _as_string_list(item.get("dependencies"), []),
        "data_stores": _as_string_list(item.get("data_stores"), []),
        "queues": _as_string_list(item.get("queues"), []),
        "topics": _as_string_list(item.get("topics"), []),
        "slo": str(item.get("slo") or "99.9").strip() or "99.9",
    }


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", value.strip().lower())
    slug = re.sub(r"-+", "-", slug).strip("-")
    return slug or "component"


def _component_hcl_map(components: list[dict[str, object]], indent: str = "  ") -> str:
    lines = ["{"]
    for component in components:
        name = str(component["name"])
        lines.append(f"{indent}{name} = {{")
        lines.append(f'{indent}  kind         = "{_hcl_string(str(component["kind"]))}"')
        lines.append(f'{indent}  runtime      = "{_hcl_string(str(component["runtime"]))}"')
        lines.append(f'{indent}  exposure     = "{_hcl_string(str(component["exposure"]))}"')
        lines.append(f"{indent}  replicas     = {int(component['replicas'])}")
        lines.append(f"{indent}  dependencies = {_hcl_list(component['dependencies'])}")
        lines.append(f"{indent}  data_stores  = {_hcl_list(component['data_stores'])}")
        lines.append(f"{indent}  queues       = {_hcl_list(component['queues'])}")
        lines.append(f"{indent}  topics       = {_hcl_list(component['topics'])}")
        lines.append(f'{indent}  slo          = "{_hcl_string(str(component["slo"]))}"')
        lines.append(f"{indent}}}")
    lines.append("}")
    return "\n".join(lines)


def _hcl_list(values: object) -> str:
    if not isinstance(values, list):
        values = []
    return "[" + ", ".join(f'"{_hcl_string(str(value))}"' for value in values) + "]"


def _yaml_scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if not text:
        return '""'
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _yaml_list(values: list[object], indent: int = 0) -> str:
    prefix = " " * indent
    if not values:
        return f"{prefix}[]"
    return "\n".join(f"{prefix}- {_yaml_scalar(value)}" for value in values)


def _terraform_advanced_factory_files(
    ctx: PipelineContext,
    provider: str,
    app_name: str,
    environment: str,
    resource_name_prefix: str,
    create_sample_resources: bool,
) -> dict[str, str]:
    complexity = _normalize_application_complexity(str(ctx.extra_config.get("application_complexity") or "complex"))
    architecture_pattern = _normalize_architecture_pattern(
        str(ctx.extra_config.get("architecture_pattern") or "microservices")
    )
    components = _component_inventory(ctx, app_name)
    shared_services = _as_string_list(
        ctx.extra_config.get("shared_services"),
        ["identity", "secrets", "observability", "policy", "backup", "artifact-registry"],
    )
    environment_strategy = str(ctx.extra_config.get("environment_strategy") or "workspace-per-environment")
    traffic_strategy = str(ctx.extra_config.get("traffic_strategy") or "service-mesh-canary")
    resiliency_tier = str(ctx.extra_config.get("resiliency_tier") or "business-critical")
    service_mesh_mode = str(ctx.extra_config.get("service_mesh_mode") or "optional")

    return {
        "infra/terraform/applications/compound/README.md": _terraform_compound_readme(
            provider,
            app_name,
            environment,
            complexity,
            architecture_pattern,
            components,
            shared_services,
        ),
        "infra/terraform/applications/compound/main.tf": _terraform_compound_main(),
        "infra/terraform/applications/compound/variables.tf": _terraform_compound_variables(),
        "infra/terraform/applications/compound/outputs.tf": _terraform_compound_outputs(),
        "infra/terraform/applications/compound/env/compound.tfvars.example": _terraform_compound_tfvars_example(
            app_name,
            environment,
            resource_name_prefix,
            create_sample_resources,
            complexity,
            architecture_pattern,
            components,
            shared_services,
            environment_strategy,
            traffic_strategy,
            resiliency_tier,
            service_mesh_mode,
        ),
        "infra/terraform/modules/workload-component/main.tf": _terraform_workload_component_module_main(),
        "infra/terraform/modules/workload-component/variables.tf": _terraform_workload_component_module_variables(),
        "infra/terraform/modules/workload-component/outputs.tf": _terraform_workload_component_module_outputs(),
        "infra/terraform/modules/shared-platform-services/main.tf": _terraform_shared_services_module_main(),
        "infra/terraform/modules/shared-platform-services/variables.tf": _terraform_shared_services_module_variables(),
        "infra/terraform/modules/shared-platform-services/outputs.tf": _terraform_shared_services_module_outputs(),
        "terraform-factory/compound-application.yml": _terraform_compound_manifest(
            provider,
            app_name,
            environment,
            complexity,
            architecture_pattern,
            components,
            shared_services,
            environment_strategy,
            traffic_strategy,
            resiliency_tier,
            service_mesh_mode,
        ),
        "terraform-factory/advanced-topology.md": _terraform_advanced_topology_markdown(
            components,
            shared_services,
            environment_strategy,
            traffic_strategy,
            resiliency_tier,
        ),
        "terraform-factory/promotion-plan.yml": _terraform_promotion_plan(
            environment_strategy,
            traffic_strategy,
            resiliency_tier,
        ),
    }


def _terraform_factory_readme(
    provider: str,
    app_name: str,
    environment: str,
    prompt: str,
    complexity: str = "standard",
    architecture_pattern: str = "single-service",
) -> str:
    provider_label = "all providers" if provider == "all" else provider
    prompt_line = prompt or "No custom prompt supplied."
    advanced_scope = ""
    if complexity in {"complex", "compound"}:
        advanced_scope = f"""
## Advanced Compound Application Mode

Application complexity: `{complexity}`
Architecture pattern: `{architecture_pattern}`

The generated package includes a compound application layer under `infra/terraform/applications/compound/`.
That layer models component contracts, dependencies, shared platform services, environment strategy, traffic policy, SLO inputs, and promotion guardrails independently from cloud-specific resource baselines.
Use it as the orchestration layer above provider modules, then replace the sample `terraform_data` contracts with approved organization modules when your platform baseline is ready.
"""
    return f"""# Terraform Factory

Application: `{app_name}`
Environment: `{environment}`
Provider selection: `{provider_label}`
Application complexity: `{complexity}`
Architecture pattern: `{architecture_pattern}`

## Generated Scope

Terraform Factory generates standalone infrastructure-as-code assets without requiring a CI/CD pipeline provider selection.
The generated files include provider modules, backend examples, variable examples, policy gates, and a dry-run Terraform runner.
{advanced_scope}

## Provider Resource Baselines

- AWS: ECR repository, ECR lifecycle policy, CloudWatch log group
- Azure: Resource group, Azure Container Registry, Log Analytics workspace
- Google Cloud: Artifact Registry repository, CI service account, Artifact Registry IAM binding
- OCI: VCN, Object Storage artifact bucket, OCIR repository
- Kubernetes: namespace, deployer service account, quota, limit range, default-deny network policy
- OpenShift: project namespace, deployer service account, role binding, quota
- Hybrid: Rancher/GitOps fleet registration manifest
- On-prem: Kubernetes bootstrap manifest with datacenter metadata

## Custom Prompt

```text
{prompt_line}
```

## Activation Checklist

1. Replace all cloud credentials, backend state, region, subscription, project, tenancy, cluster, and namespace placeholders.
2. Keep `RUN_REAL_COMMANDS=false` until Terraform credentials, state backend, and policy scans are ready.
3. Run `bash ci/scripts/terraform.sh validate`, then `plan`, before enabling `apply`.
4. Set `create_sample_resources=true` only after reviewing cost, IAM, network exposure, and policy requirements.
5. Replace starter resources with approved organization modules where your platform standards require them.
"""


def _terraform_compound_readme(
    provider: str,
    app_name: str,
    environment: str,
    complexity: str,
    architecture_pattern: str,
    components: list[dict[str, object]],
    shared_services: list[str],
) -> str:
    component_rows = "\n".join(
        f"| `{c['name']}` | {c['kind']} | {c['runtime']} | {c['exposure']} | {', '.join(c['dependencies']) or '-'} |"
        for c in components
    )
    service_rows = "\n".join(f"- `{service}`" for service in shared_services)
    return f"""# Compound Terraform Application

Application: `{app_name}`
Environment: `{environment}`
Provider scope: `{provider}`
Complexity: `{complexity}`
Architecture pattern: `{architecture_pattern}`

This application layer coordinates complex and compound workloads above the provider-specific modules.
It models component boundaries, dependencies, shared services, SLO hints, promotion strategy, traffic policy, and cross-provider contracts.

## Component Matrix

| Component | Kind | Runtime | Exposure | Dependencies |
| --- | --- | --- | --- | --- |
{component_rows}

## Shared Platform Services

{service_rows}

## Industrial Usage

1. Copy `env/compound.tfvars.example` to an environment-specific file.
2. Replace placeholders, component inventory, backend, cloud, SLO, and promotion-policy values.
3. Keep `create_sample_resources=false` until architecture, cost, IAM, network, and policy reviews are complete.
4. Run `terraform fmt`, `terraform validate`, `plan`, Checkov, Trivy IaC, and Wiz IaC before approval.
5. Replace the sample contract modules with approved organization modules once the topology is reviewed.
"""


def _terraform_compound_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
}

locals {
  application_components = var.application_components
  shared_platform_services = toset(var.shared_platform_services)
  component_dependencies = flatten([
    for name, component in local.application_components : [
      for dependency in component.dependencies : {
        from = name
        to   = dependency
      }
    ]
  ])
  public_components = {
    for name, component in local.application_components : name => component
    if component.exposure == "public"
  }
  topology_tags = merge(var.common_tags, {
    Application        = var.app_name
    Environment        = var.environment
    Architecture       = var.architecture_pattern
    Complexity         = var.application_complexity
    EnvironmentStrategy = var.environment_strategy
    ManagedBy          = "terraform-factory"
  })
}

module "shared_platform_services" {
  source = "../../modules/shared-platform-services"

  app_name                 = var.app_name
  environment              = var.environment
  cloud_provider           = var.cloud_provider
  shared_services          = var.shared_platform_services
  architecture_pattern     = var.architecture_pattern
  resiliency_tier          = var.resiliency_tier
  environment_strategy     = var.environment_strategy
  service_mesh_mode        = var.service_mesh_mode
  create_sample_resources  = var.create_sample_resources
  tags                     = local.topology_tags
}

module "component_contracts" {
  source   = "../../modules/workload-component"
  for_each = local.application_components

  app_name                 = var.app_name
  environment              = var.environment
  cloud_provider           = var.cloud_provider
  component_name           = each.key
  component_kind           = each.value.kind
  runtime                  = each.value.runtime
  exposure                 = each.value.exposure
  replicas                 = each.value.replicas
  dependencies             = each.value.dependencies
  data_stores              = each.value.data_stores
  queues                   = each.value.queues
  topics                   = each.value.topics
  slo                      = each.value.slo
  traffic_strategy         = var.traffic_strategy
  service_mesh_mode        = var.service_mesh_mode
  resiliency_tier          = var.resiliency_tier
  component_slo_config     = lookup(var.component_slo_config, each.key, null)
  create_sample_resources  = var.create_sample_resources
  tags                     = local.topology_tags
}

resource "terraform_data" "compound_application_topology" {
  input = {
    application_name         = var.app_name
    cloud_provider           = var.cloud_provider
    application_complexity   = var.application_complexity
    architecture_pattern     = var.architecture_pattern
    environment              = var.environment
    environment_strategy     = var.environment_strategy
    traffic_strategy         = var.traffic_strategy
    resiliency_tier          = var.resiliency_tier
    service_mesh_mode        = var.service_mesh_mode
    global_traffic_policy    = var.global_traffic_policy
    component_count          = length(local.application_components)
    public_components        = keys(local.public_components)
    component_dependencies   = local.component_dependencies
    shared_platform_services = module.shared_platform_services.service_contract
    component_contracts      = {
      for name, module_ref in module.component_contracts : name => module_ref.component_contract
    }
  }
}
"""


def _terraform_compound_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "cloud_provider" {
  description = "Terraform provider scope selected in the factory."
  type        = string
  default     = "<CLOUD_PROVIDER>"
}

variable "application_complexity" {
  description = "Application shape: standard, complex, or compound."
  type        = string
  default     = "<APPLICATION_COMPLEXITY>"
}

variable "architecture_pattern" {
  description = "Compound architecture pattern."
  type        = string
  default     = "<COMPOUND_ARCHITECTURE_PATTERN>"
}

variable "application_components" {
  description = "Component inventory for the compound application."
  type = map(object({
    kind         = string
    runtime      = string
    exposure     = string
    replicas     = number
    dependencies = list(string)
    data_stores  = list(string)
    queues       = list(string)
    topics       = list(string)
    slo          = string
  }))
}

variable "shared_platform_services" {
  description = "Shared services required by the compound application."
  type        = list(string)
  default     = []
}

variable "environment_strategy" {
  description = "Environment promotion and isolation strategy."
  type        = string
  default     = "<ENVIRONMENT_STRATEGY>"
}

variable "traffic_strategy" {
  description = "Traffic management strategy."
  type        = string
  default     = "<TRAFFIC_STRATEGY>"
}

variable "resiliency_tier" {
  description = "Resiliency tier for the application."
  type        = string
  default     = "<RESILIENCY_TIER>"
}

variable "service_mesh_mode" {
  description = "Service mesh mode for inter-component traffic."
  type        = string
  default     = "<SERVICE_MESH_MODE>"
}

variable "global_traffic_policy" {
  description = "Global traffic and failover policy."
  type        = string
  default     = "<GLOBAL_TRAFFIC_POLICY>"
}

variable "component_slo_config" {
  description = "Optional component-specific SLO config."
  type        = map(string)
  default     = {}
}
"""
    )


def _terraform_compound_outputs() -> str:
    return """output "compound_application_topology" {
  description = "Compound application topology contract."
  value       = terraform_data.compound_application_topology.output
}

output "component_contracts" {
  description = "Per-component deployment contracts."
  value = {
    for name, module_ref in module.component_contracts : name => module_ref.component_contract
  }
}

output "shared_platform_services" {
  description = "Shared service contracts."
  value       = module.shared_platform_services.service_contract
}

output "component_dependencies" {
  description = "Flattened dependency graph for policy and release orchestration."
  value       = local.component_dependencies
}
"""


def _terraform_compound_tfvars_example(
    app_name: str,
    environment: str,
    resource_name_prefix: str,
    create_sample_resources: bool,
    complexity: str,
    architecture_pattern: str,
    components: list[dict[str, object]],
    shared_services: list[str],
    environment_strategy: str,
    traffic_strategy: str,
    resiliency_tier: str,
    service_mesh_mode: str,
) -> str:
    return f"""app_name = "{_hcl_string(app_name)}"
environment = "{_hcl_string(environment)}"
resource_name_prefix = "{_hcl_string(resource_name_prefix)}"
create_sample_resources = {str(create_sample_resources).lower()}
cloud_provider = "<CLOUD_PROVIDER>"
application_complexity = "{_hcl_string(complexity)}"
architecture_pattern = "{_hcl_string(architecture_pattern)}"
environment_strategy = "{_hcl_string(environment_strategy)}"
traffic_strategy = "{_hcl_string(traffic_strategy)}"
resiliency_tier = "{_hcl_string(resiliency_tier)}"
service_mesh_mode = "{_hcl_string(service_mesh_mode)}"
global_traffic_policy = "<GLOBAL_TRAFFIC_POLICY>"

# Replace with organization-specific topology when needed.
# APPLICATION_COMPONENTS_JSON=<APPLICATION_COMPONENTS_JSON>
application_components = {_component_hcl_map(components)}

# SHARED_PLATFORM_SERVICES=<SHARED_PLATFORM_SERVICES>
shared_platform_services = {_hcl_list(shared_services)}

# COMPONENT_SLO_CONFIG=<COMPONENT_SLO_CONFIG>
component_slo_config = {{
  for_example = "latency_p95_ms=300,error_budget=0.1"
}}

common_tags = {{
  managed_by = "terraform-factory"
  data_classification = "internal"
  architecture_pattern = "{_hcl_string(architecture_pattern)}"
}}
"""


def _terraform_workload_component_module_main() -> str:
    return """locals {
  component_labels = merge(var.tags, {
    Component = var.component_name
    Kind      = var.component_kind
    Runtime   = var.runtime
    Exposure  = var.exposure
    SLO       = var.slo
  })
  dependency_contracts = [
    for dependency in var.dependencies : {
      component = var.component_name
      depends_on = dependency
    }
  ]
}

resource "terraform_data" "workload_component_contract" {
  input = {
    component_name          = var.component_name
    component_kind          = var.component_kind
    runtime                 = var.runtime
    exposure                = var.exposure
    replicas                = var.replicas
    dependencies            = var.dependencies
    dependency_contracts    = local.dependency_contracts
    data_stores             = var.data_stores
    queues                  = var.queues
    topics                  = var.topics
    slo                     = var.slo
    component_slo_config    = var.component_slo_config
    cloud_provider          = var.cloud_provider
    environment             = var.environment
    traffic_strategy        = var.traffic_strategy
    service_mesh_mode       = var.service_mesh_mode
    resiliency_tier         = var.resiliency_tier
    create_sample_resources = var.create_sample_resources
    tags                    = local.component_labels
  }
}
"""


def _terraform_workload_component_module_variables() -> str:
    return """variable "app_name" { type = string }
variable "environment" { type = string }
variable "cloud_provider" { type = string }
variable "component_name" { type = string }
variable "component_kind" { type = string }
variable "runtime" { type = string }
variable "exposure" { type = string }
variable "replicas" { type = number }
variable "dependencies" { type = list(string) }
variable "data_stores" { type = list(string) }
variable "queues" { type = list(string) }
variable "topics" { type = list(string) }
variable "slo" { type = string }
variable "traffic_strategy" { type = string }
variable "service_mesh_mode" { type = string }
variable "resiliency_tier" { type = string }
variable "component_slo_config" {
  type    = string
  default = null
}
variable "create_sample_resources" { type = bool }
variable "tags" {
  type    = map(string)
  default = {}
}
"""


def _terraform_workload_component_module_outputs() -> str:
    return """output "component_contract" {
  description = "Deployment contract for one workload component."
  value       = terraform_data.workload_component_contract.output
}
"""


def _terraform_shared_services_module_main() -> str:
    return """locals {
  enabled_services = toset(var.shared_services)
  service_contracts = {
    for service in local.enabled_services : service => {
      service_name            = service
      app_name                = var.app_name
      environment             = var.environment
      cloud_provider          = var.cloud_provider
      architecture_pattern    = var.architecture_pattern
      resiliency_tier         = var.resiliency_tier
      environment_strategy    = var.environment_strategy
      service_mesh_mode       = var.service_mesh_mode
      create_sample_resources = var.create_sample_resources
    }
  }
}

resource "terraform_data" "shared_platform_services" {
  input = {
    shared_platform_services = local.service_contracts
    tags                     = var.tags
  }
}
"""


def _terraform_shared_services_module_variables() -> str:
    return """variable "app_name" { type = string }
variable "environment" { type = string }
variable "cloud_provider" { type = string }
variable "shared_services" { type = list(string) }
variable "architecture_pattern" { type = string }
variable "resiliency_tier" { type = string }
variable "environment_strategy" { type = string }
variable "service_mesh_mode" { type = string }
variable "create_sample_resources" { type = bool }
variable "tags" {
  type    = map(string)
  default = {}
}
"""


def _terraform_shared_services_module_outputs() -> str:
    return """output "service_contract" {
  description = "Shared platform service contract map."
  value       = terraform_data.shared_platform_services.output
}
"""


def _terraform_compound_manifest(
    provider: str,
    app_name: str,
    environment: str,
    complexity: str,
    architecture_pattern: str,
    components: list[dict[str, object]],
    shared_services: list[str],
    environment_strategy: str,
    traffic_strategy: str,
    resiliency_tier: str,
    service_mesh_mode: str,
) -> str:
    lines = [
        "terraform_factory:",
        f"  provider: {_yaml_scalar(provider)}",
        f"  application: {_yaml_scalar(app_name)}",
        f"  environment: {_yaml_scalar(environment)}",
        f"  application_complexity: {_yaml_scalar(complexity)}",
        f"  architecture_pattern: {_yaml_scalar(architecture_pattern)}",
        f"  environment_strategy: {_yaml_scalar(environment_strategy)}",
        f"  traffic_strategy: {_yaml_scalar(traffic_strategy)}",
        f"  resiliency_tier: {_yaml_scalar(resiliency_tier)}",
        f"  service_mesh_mode: {_yaml_scalar(service_mesh_mode)}",
        "  shared_platform_services:",
        _yaml_list(shared_services, 4),
        "  application_components:",
    ]
    for component in components:
        lines.extend(
            [
                f"    - name: {_yaml_scalar(component['name'])}",
                f"      kind: {_yaml_scalar(component['kind'])}",
                f"      runtime: {_yaml_scalar(component['runtime'])}",
                f"      exposure: {_yaml_scalar(component['exposure'])}",
                f"      replicas: {_yaml_scalar(component['replicas'])}",
                "      dependencies:",
                _yaml_list(component["dependencies"], 8),
                "      data_stores:",
                _yaml_list(component["data_stores"], 8),
                "      queues:",
                _yaml_list(component["queues"], 8),
                "      topics:",
                _yaml_list(component["topics"], 8),
                f"      slo: {_yaml_scalar(component['slo'])}",
            ]
        )
    lines.extend(
        [
            "  placeholders:",
            "    application_components_json: <APPLICATION_COMPONENTS_JSON>",
            "    shared_platform_services: <SHARED_PLATFORM_SERVICES>",
            "    global_traffic_policy: <GLOBAL_TRAFFIC_POLICY>",
            "    component_slo_config: <COMPONENT_SLO_CONFIG>",
        ]
    )
    return "\n".join(lines) + "\n"


def _terraform_advanced_topology_markdown(
    components: list[dict[str, object]],
    shared_services: list[str],
    environment_strategy: str,
    traffic_strategy: str,
    resiliency_tier: str,
) -> str:
    dependency_rows = []
    for component in components:
        deps = component.get("dependencies")
        if isinstance(deps, list) and deps:
            dependency_rows.extend(f"- `{component['name']}` depends on `{dep}`" for dep in deps)
    dependencies = "\n".join(dependency_rows) or "- No inter-component dependencies declared."
    services = "\n".join(f"- `{service}`" for service in shared_services)
    components_list = "\n".join(
        f"- `{c['name']}`: {c['kind']} / {c['runtime']} / {c['exposure']} / replicas={c['replicas']} / slo={c['slo']}"
        for c in components
    )
    return f"""# Advanced Compound Topology

## Components

{components_list}

## Dependencies

{dependencies}

## Shared Platform Services

{services}

## Operations Contract

- Environment strategy: `{environment_strategy}`
- Traffic strategy: `{traffic_strategy}`
- Resiliency tier: `{resiliency_tier}`
- Replace `<APPLICATION_COMPONENTS_JSON>`, `<SHARED_PLATFORM_SERVICES>`, `<GLOBAL_TRAFFIC_POLICY>`, and `<COMPONENT_SLO_CONFIG>` with approved platform values.
"""


def _terraform_promotion_plan(environment_strategy: str, traffic_strategy: str, resiliency_tier: str) -> str:
    return f"""terraform_factory_promotion:
  environment_strategy: {environment_strategy}
  traffic_strategy: {traffic_strategy}
  resiliency_tier: {resiliency_tier}
  required_evidence:
    - terraform_fmt
    - terraform_validate
    - saved_plan
    - cost_estimate
    - checkov
    - trivy_iac
    - wiz_iac
    - dependency_graph_review
    - component_slo_review
  gates:
    plan:
      require_no_destroy_for_shared_services: true
      require_backend_locking: true
      require_encrypted_state: true
    apply:
      manual_approval_before_apply: true
      approval_scope:
        - platform_owner
        - application_owner
        - security_owner
    promotion:
      require_previous_environment_success: true
      require_traffic_policy_review: true
      require_resiliency_tier_review: true
"""


def _terraform_factory_env_example(
    ctx: PipelineContext,
    provider: str,
    app_name: str,
    environment: str,
    resource_name_prefix: str,
    create_sample_resources: bool,
    complexity: str = "standard",
    architecture_pattern: str = "single-service",
) -> str:
    source_branch = ctx.source_branch or ctx.branch or "main"
    repository = ctx.repository or "<APPLICATION_REPOSITORY_URL>"
    shared_services = ",".join(
        _as_string_list(ctx.extra_config.get("shared_services"), ["identity", "secrets", "observability", "policy"])
    )
    environment_strategy = str(ctx.extra_config.get("environment_strategy") or "<ENVIRONMENT_STRATEGY>")
    traffic_strategy = str(ctx.extra_config.get("traffic_strategy") or "<TRAFFIC_STRATEGY>")
    resiliency_tier = str(ctx.extra_config.get("resiliency_tier") or "<RESILIENCY_TIER>")
    service_mesh_mode = str(ctx.extra_config.get("service_mesh_mode") or "<SERVICE_MESH_MODE>")
    return f"""# Terraform Factory variables for CI/CD or local shell execution.
# Keep secret values in masked/protected secret storage.

APP_NAME={app_name}
APPLICATION_REPOSITORY_URL={repository}
SOURCE_BRANCH={source_branch}
DEPLOY_ENVIRONMENT={environment}
CLOUD_PROVIDER={provider}
RUN_REAL_COMMANDS=false

TERRAFORM_ACTION=validate
TERRAFORM_ROOT=infra/terraform
TERRAFORM_WORKING_DIR=<TERRAFORM_WORKING_DIR>
TERRAFORM_WORKSPACE={environment}
TERRAFORM_VAR_FILE=env/dev.tfvars.example
TERRAFORM_PLAN_FILE=tfplan
TERRAFORM_BACKEND_CONFIG=<TERRAFORM_BACKEND_CONFIG>
TF_VAR_app_name={app_name}
TF_VAR_environment={environment}
TF_VAR_resource_name_prefix={resource_name_prefix}
TF_VAR_create_sample_resources={str(create_sample_resources).lower()}
APPLICATION_COMPLEXITY={complexity}
COMPOUND_ARCHITECTURE_PATTERN={architecture_pattern}
APPLICATION_COMPONENTS_JSON=<APPLICATION_COMPONENTS_JSON>
SHARED_PLATFORM_SERVICES={shared_services}
ENVIRONMENT_STRATEGY={environment_strategy}
TRAFFIC_STRATEGY={traffic_strategy}
RESILIENCY_TIER={resiliency_tier}
SERVICE_MESH_MODE={service_mesh_mode}
GLOBAL_TRAFFIC_POLICY=<GLOBAL_TRAFFIC_POLICY>
COMPONENT_SLO_CONFIG=<COMPONENT_SLO_CONFIG>

AWS_REGION=<AWS_REGION>
AWS_ACCOUNT_ID=<AWS_ACCOUNT_ID>
AWS_ROLE_ARN=<AWS_ROLE_ARN>
AWS_STATE_BUCKET=<AWS_STATE_BUCKET>
AWS_DYNAMODB_TABLE=<AWS_DYNAMODB_TABLE>
AWS_KMS_KEY_ID=<AWS_KMS_KEY_ID>
AWS_EKS_CLUSTER_NAME=<AWS_EKS_CLUSTER_NAME>

AZURE_SUBSCRIPTION_ID=<AZURE_SUBSCRIPTION_ID>
AZURE_TENANT_ID=<AZURE_TENANT_ID>
AZURE_CLIENT_ID=<AZURE_CLIENT_ID>
AZURE_CLIENT_SECRET=<AZURE_CLIENT_SECRET>
AZURE_LOCATION=<AZURE_LOCATION>
AZURE_RESOURCE_GROUP=<AZURE_RESOURCE_GROUP>
AZURE_AKS_CLUSTER_NAME=<AZURE_AKS_CLUSTER_NAME>
AZURE_STORAGE_ACCOUNT=<AZURE_STORAGE_ACCOUNT>
AZURE_STATE_CONTAINER=<AZURE_STATE_CONTAINER>

GCP_PROJECT_ID=<GCP_PROJECT_ID>
GCP_REGION=<GCP_REGION>
GCP_SERVICE_ACCOUNT=<GCP_SERVICE_ACCOUNT>
GCP_STATE_BUCKET=<GCP_STATE_BUCKET>
GCP_GKE_CLUSTER_NAME=<GCP_GKE_CLUSTER_NAME>

OCI_TENANCY_OCID=<OCI_TENANCY_OCID>
OCI_USER_OCID=<OCI_USER_OCID>
OCI_FINGERPRINT=<OCI_FINGERPRINT>
OCI_PRIVATE_KEY_PATH=<OCI_PRIVATE_KEY_PATH>
OCI_REGION=<OCI_REGION>
OCI_COMPARTMENT_OCID=<OCI_COMPARTMENT_OCID>
OCI_STATE_BUCKET=<OCI_STATE_BUCKET>
OCI_OKE_CLUSTER_NAME=<OCI_OKE_CLUSTER_NAME>

KUBE_CONTEXT=<KUBE_CONTEXT>
K8S_NAMESPACE=<K8S_NAMESPACE>
KUBERNETES_HOST=<KUBERNETES_HOST>
KUBERNETES_CLUSTER_CA_CERT=<KUBERNETES_CLUSTER_CA_CERT>
KUBERNETES_TOKEN=<KUBERNETES_TOKEN>
OPENSHIFT_API_URL=<OPENSHIFT_API_URL>
OPENSHIFT_TOKEN=<OPENSHIFT_TOKEN>
OPENSHIFT_PROJECT=<OPENSHIFT_PROJECT>
HYBRID_CONTROL_PLANE_URL=<HYBRID_CONTROL_PLANE_URL>
ONPREM_DATACENTER=<ONPREM_DATACENTER>
RANCHER_URL=<RANCHER_URL>
RANCHER_TOKEN=<RANCHER_TOKEN>
"""


def _terraform_factory_quality_gates(
    provider: str,
    complexity: str = "standard",
    architecture_pattern: str = "single-service",
) -> str:
    return f"""# Terraform Factory policy gates
terraform_factory:
  provider: {provider}
  application_complexity: {complexity}
  architecture_pattern: {architecture_pattern}
  required_actions:
    - fmt
    - validate
    - plan
  required_scans:
    - trivy_config
    - checkov
    - wiz_iac
  state:
    remote_state_required: true
    locking_required: true
    encryption_required: true
  governance:
    tags_required:
      - application
      - environment
      - owner
      - cost_center
      - managed_by
    create_sample_resources_default: false
    manual_approval_before_apply: true
  compound_application:
    topology_contract_required: {str(complexity in {"complex", "compound"}).lower()}
    dependency_graph_review_required: {str(complexity in {"complex", "compound"}).lower()}
    shared_services_review_required: {str(complexity in {"complex", "compound"}).lower()}
    component_slo_review_required: {str(complexity in {"complex", "compound"}).lower()}
    promotion_policy_required: {str(complexity in {"complex", "compound"}).lower()}
  generated_resource_baselines:
    aws:
      - aws_ecr_repository
      - aws_ecr_lifecycle_policy
      - aws_cloudwatch_log_group
    azure:
      - azurerm_resource_group
      - azurerm_container_registry
      - azurerm_log_analytics_workspace
    gcp:
      - google_artifact_registry_repository
      - google_service_account
      - google_project_iam_member
    oci:
      - oci_core_vcn
      - oci_objectstorage_bucket
      - oci_artifacts_container_repository
    kubernetes:
      - kubernetes_namespace_v1
      - kubernetes_resource_quota_v1
      - kubernetes_network_policy_v1
    openshift:
      - kubernetes_namespace_v1
      - kubernetes_service_account_v1
      - kubernetes_role_binding_v1
    hybrid:
      - local_file
    onprem:
      - local_file
"""


def _terraform_readme() -> str:
    return """# Terraform Infrastructure Scaffold

This folder adds provider-specific Terraform resource scaffolds to the generated pipeline sample.
Use `ci/scripts/terraform.sh` to run `fmt`, `init`, `validate`, `plan`, `apply`, or `destroy` against one provider module or all generated modules.

## Provider Modules

| Provider | Directory | Primary placeholders |
| --- | --- | --- |
| AWS | `providers/aws` | `AWS_REGION`, `AWS_ACCOUNT_ID`, `AWS_ROLE_ARN`, `AWS_STATE_BUCKET`, `AWS_DYNAMODB_TABLE`, `AWS_EKS_CLUSTER_NAME` |
| Azure | `providers/azure` | `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID`, `AZURE_LOCATION`, `AZURE_RESOURCE_GROUP`, `AZURE_AKS_CLUSTER_NAME` |
| Google Cloud | `providers/gcp` | `GCP_PROJECT_ID`, `GCP_REGION`, `GCP_SERVICE_ACCOUNT`, `GCP_STATE_BUCKET`, `GCP_GKE_CLUSTER_NAME` |
| Oracle Cloud | `providers/oci` | `OCI_TENANCY_OCID`, `OCI_REGION`, `OCI_COMPARTMENT_OCID`, `OCI_STATE_BUCKET`, `OCI_OKE_CLUSTER_NAME` |
| Kubernetes | `providers/kubernetes` | `KUBE_CONTEXT`, `K8S_NAMESPACE`, `KUBERNETES_HOST`, `KUBERNETES_TOKEN` |
| OpenShift | `providers/openshift` | `OPENSHIFT_API_URL`, `OPENSHIFT_PROJECT`, `OPENSHIFT_TOKEN` |
| Hybrid | `providers/hybrid` | `HYBRID_CONTROL_PLANE_URL`, `RANCHER_URL`, `RANCHER_TOKEN` |
| On-prem | `providers/onprem` | `ONPREM_DATACENTER`, `KUBE_CONTEXT`, `K8S_NAMESPACE` |

## Generated Baseline Resources

| Provider | Guarded resources generated when `create_sample_resources=true` |
| --- | --- |
| AWS | ECR repository, ECR lifecycle policy, CloudWatch log group, baseline integration contract |
| Azure | Resource group, Azure Container Registry, Log Analytics workspace, baseline integration contract |
| Google Cloud | Artifact Registry repository, CI service account, Artifact Registry IAM binding, baseline integration contract |
| Oracle Cloud | VCN, Object Storage artifact bucket, OCIR repository, baseline integration contract |
| Kubernetes | Namespace, deployer service account, resource quota, limit range, default-deny network policy |
| OpenShift | Project namespace, deployer service account, edit role binding, resource quota |
| Hybrid | Fleet registration manifest for Rancher/GitOps bootstrap |
| On-prem | Kubernetes bootstrap manifest with ownership and datacenter metadata |

## Industrial Guardrails

- Resources are disabled by default. Review cost, IAM, networking, state backend, and policy gates before setting `create_sample_resources=true`.
- Use remote state with locking and encryption before running real plans in shared environments.
- Keep secrets in CI/CD secret stores or cloud secret managers; never put secret values in `.tfvars` committed to Git.
- Preserve tagging/labeling for ownership, environment, repository, branch, and cost allocation.
- Run `terraform fmt`, `terraform validate`, a saved `terraform plan`, Trivy IaC scan, Checkov, and Wiz IaC scan before approval.
- Replace starter resources with approved organization modules as your platform baseline matures.

## Usage

```bash
export RUN_REAL_COMMANDS=false
export CLOUD_PROVIDER=all
export TERRAFORM_ACTION=validate
bash ci/scripts/terraform.sh
```

Change `CLOUD_PROVIDER` to `aws`, `azure`, `gcp`, `oci`, `kubernetes`, `openshift`, `hybrid`, or `onprem` to focus one provider.
Copy `env/dev.tfvars.example` to an environment-specific `.tfvars` file and create a backend config from `backend.tf.example` before enabling real plan/apply steps.

The sample modules use disabled resources by default. Set `create_sample_resources=true` only after replacing placeholder values and confirming the generated baseline matches your organization's modules, policy packs, and naming standards.
"""


def _terraform_root_versions() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
}
"""


def _terraform_backend_example() -> str:
    return """# Terraform backend examples. Copy the relevant block into each provider module after replacing placeholders.

# AWS S3 backend
# terraform {
#   backend "s3" {
#     bucket         = "<AWS_STATE_BUCKET>"
#     key            = "pipeline-factory/<APP_NAME>/<DEPLOY_ENVIRONMENT>/terraform.tfstate"
#     region         = "<AWS_REGION>"
#     dynamodb_table = "<AWS_DYNAMODB_TABLE>"
#     encrypt        = true
#     kms_key_id     = "<AWS_KMS_KEY_ID>"
#   }
# }

# Azure Blob backend
# terraform {
#   backend "azurerm" {
#     resource_group_name  = "<AZURE_RESOURCE_GROUP>"
#     storage_account_name = "<AZURE_STORAGE_ACCOUNT>"
#     container_name       = "<AZURE_STATE_CONTAINER>"
#     key                  = "pipeline-factory/<APP_NAME>/<DEPLOY_ENVIRONMENT>/terraform.tfstate"
#   }
# }

# Google Cloud Storage backend
# terraform {
#   backend "gcs" {
#     bucket = "<GCP_STATE_BUCKET>"
#     prefix = "pipeline-factory/<APP_NAME>/<DEPLOY_ENVIRONMENT>"
#   }
# }

# OCI Object Storage can use an S3-compatible backend or Terraform Cloud/Enterprise.
# Store tenancy, user, fingerprint, private key, compartment, and state bucket values in protected variables:
# <OCI_TENANCY_OCID>, <OCI_USER_OCID>, <OCI_FINGERPRINT>, <OCI_PRIVATE_KEY_PATH>, <OCI_COMPARTMENT_OCID>, <OCI_STATE_BUCKET>
"""


def _terraform_tfvars_example() -> str:
    return """app_name = "sample-application"
environment = "dev"
application_repository_url = "<APPLICATION_REPOSITORY_URL>"
source_branch = "<SOURCE_BRANCH>"
owner = "platform-team"
cost_center = "platform"
create_sample_resources = false
resource_name_prefix = "sample-application"
common_tags = {
  managed_by = "pipeline-factory"
  data_classification = "internal"
}
log_retention_days = 30
enable_delete_protection = true

aws_region = "<AWS_REGION>"
aws_account_id = "<AWS_ACCOUNT_ID>"
aws_role_arn = "<AWS_ROLE_ARN>"
aws_state_bucket = "<AWS_STATE_BUCKET>"
aws_dynamodb_table = "<AWS_DYNAMODB_TABLE>"
aws_kms_key_id = "<AWS_KMS_KEY_ID>"
aws_eks_cluster_name = "<AWS_EKS_CLUSTER_NAME>"

azure_subscription_id = "<AZURE_SUBSCRIPTION_ID>"
azure_tenant_id = "<AZURE_TENANT_ID>"
azure_client_id = "<AZURE_CLIENT_ID>"
azure_client_secret = "<AZURE_CLIENT_SECRET>"
azure_location = "<AZURE_LOCATION>"
azure_resource_group = "<AZURE_RESOURCE_GROUP>"
azure_aks_cluster_name = "<AZURE_AKS_CLUSTER_NAME>"
azure_storage_account = "<AZURE_STORAGE_ACCOUNT>"
azure_state_container = "<AZURE_STATE_CONTAINER>"

gcp_project_id = "<GCP_PROJECT_ID>"
gcp_region = "<GCP_REGION>"
gcp_service_account = "<GCP_SERVICE_ACCOUNT>"
gcp_state_bucket = "<GCP_STATE_BUCKET>"
gcp_gke_cluster_name = "<GCP_GKE_CLUSTER_NAME>"

oci_tenancy_ocid = "<OCI_TENANCY_OCID>"
oci_user_ocid = "<OCI_USER_OCID>"
oci_fingerprint = "<OCI_FINGERPRINT>"
oci_private_key_path = "<OCI_PRIVATE_KEY_PATH>"
oci_region = "<OCI_REGION>"
oci_compartment_ocid = "<OCI_COMPARTMENT_OCID>"
oci_state_bucket = "<OCI_STATE_BUCKET>"
oci_oke_cluster_name = "<OCI_OKE_CLUSTER_NAME>"

kube_context = "<KUBE_CONTEXT>"
k8s_namespace = "<K8S_NAMESPACE>"
kubernetes_host = "<KUBERNETES_HOST>"
kubernetes_cluster_ca_cert = "<KUBERNETES_CLUSTER_CA_CERT>"
kubernetes_token = "<KUBERNETES_TOKEN>"

openshift_api_url = "<OPENSHIFT_API_URL>"
openshift_token = "<OPENSHIFT_TOKEN>"
openshift_project = "<OPENSHIFT_PROJECT>"

hybrid_control_plane_url = "<HYBRID_CONTROL_PLANE_URL>"
onprem_datacenter = "<ONPREM_DATACENTER>"
rancher_url = "<RANCHER_URL>"
rancher_token = "<RANCHER_TOKEN>"
"""


def _terraform_common_variables() -> str:
    return """variable "app_name" {
  description = "Application or platform component name."
  type        = string
  default     = "<APP_NAME>"
}

variable "environment" {
  description = "Deployment environment."
  type        = string
  default     = "dev"
}

variable "application_repository_url" {
  description = "Application source repository URL."
  type        = string
  default     = "<APPLICATION_REPOSITORY_URL>"
}

variable "source_branch" {
  description = "Source branch that triggered the pipeline."
  type        = string
  default     = "<SOURCE_BRANCH>"
}

variable "owner" {
  description = "Owning team or contact."
  type        = string
  default     = "platform-team"
}

variable "cost_center" {
  description = "Chargeback or cost allocation tag."
  type        = string
  default     = "platform"
}

variable "create_sample_resources" {
  description = "Set true only after reviewing generated resources, backend state, cost impact, IAM, and policy gates."
  type        = bool
  default     = false
}

variable "resource_name_prefix" {
  description = "Stable naming prefix for generated resources. Keep it short and environment-neutral."
  type        = string
  default     = ""

  validation {
    condition     = length(var.resource_name_prefix) <= 40
    error_message = "resource_name_prefix must be 40 characters or fewer."
  }
}

variable "common_tags" {
  description = "Organization tags or labels merged into provider-specific metadata."
  type        = map(string)
  default     = {}
}

variable "log_retention_days" {
  description = "Default retention period for generated logs and audit resources."
  type        = number
  default     = 30

  validation {
    condition     = contains([7, 14, 30, 60, 90, 120, 180, 365, 400, 545, 731, 1827, 3653], var.log_retention_days)
    error_message = "log_retention_days must match a common cloud retention interval."
  }
}

variable "enable_delete_protection" {
  description = "Enable provider delete-protection or immutable settings where supported."
  type        = bool
  default     = true
}

"""


def _terraform_aws_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = local.tags
  }
}

locals {
  raw_name    = var.resource_name_prefix != "" ? var.resource_name_prefix : var.app_name
  name_prefix = substr(lower(replace(local.raw_name, "/[^a-zA-Z0-9-]/", "-")), 0, 40)
  kms_key_id  = contains(["", "<AWS_KMS_KEY_ID>"], trimspace(var.aws_kms_key_id)) ? null : var.aws_kms_key_id
  tags = merge(var.common_tags, {
    Application = var.app_name
    Environment = var.environment
    Owner       = var.owner
    CostCenter  = var.cost_center
    Repository  = var.application_repository_url
    Branch      = var.source_branch
    ManagedBy   = "pipeline-factory"
  })
}

resource "aws_ecr_repository" "application" {
  count = var.create_sample_resources ? 1 : 0

  name                 = "${local.name_prefix}-${var.environment}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = !var.enable_delete_protection

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = local.kms_key_id == null ? "AES256" : "KMS"
    kms_key         = local.kms_key_id
  }

  tags = local.tags
}

resource "aws_ecr_lifecycle_policy" "application" {
  count = var.create_sample_resources ? 1 : 0

  repository = aws_ecr_repository.application[0].name
  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep the latest 50 immutable images"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 50
        }
        action = {
          type = "expire"
        }
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "application" {
  count = var.create_sample_resources ? 1 : 0

  name              = "/pipeline-factory/${local.name_prefix}/${var.environment}"
  retention_in_days = var.log_retention_days
  kms_key_id        = local.kms_key_id
  tags              = local.tags
}

resource "terraform_data" "aws_baseline_contract" {
  input = {
    provider         = "aws"
    region           = var.aws_region
    account_id       = var.aws_account_id
    oidc_role_arn    = var.aws_role_arn
    state_bucket     = var.aws_state_bucket
    state_lock_table = var.aws_dynamodb_table
    eks_cluster_name = var.aws_eks_cluster_name
    ecr_repository   = try(aws_ecr_repository.application[0].repository_url, null)
    log_group        = try(aws_cloudwatch_log_group.application[0].name, null)
  }
}
"""


def _terraform_aws_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "aws_region" {
  description = "AWS region."
  type        = string
  default     = "<AWS_REGION>"
}

variable "aws_account_id" {
  description = "AWS account ID."
  type        = string
  default     = "<AWS_ACCOUNT_ID>"
}

variable "aws_role_arn" {
  description = "AWS IAM role ARN for CI/CD federation."
  type        = string
  sensitive   = true
  default     = "<AWS_ROLE_ARN>"
}

variable "aws_state_bucket" {
  description = "S3 bucket for Terraform state."
  type        = string
  default     = "<AWS_STATE_BUCKET>"
}

variable "aws_dynamodb_table" {
  description = "DynamoDB lock table for Terraform state."
  type        = string
  default     = "<AWS_DYNAMODB_TABLE>"
}

variable "aws_kms_key_id" {
  description = "KMS key ID or ARN."
  type        = string
  default     = "<AWS_KMS_KEY_ID>"
}

variable "aws_eks_cluster_name" {
  description = "EKS cluster name."
  type        = string
  default     = "<AWS_EKS_CLUSTER_NAME>"
}
"""
    )


def _terraform_aws_outputs() -> str:
    return """output "aws_baseline_contract" {
  description = "AWS baseline resources and integration values consumed by the generated pipeline."
  value       = terraform_data.aws_baseline_contract.output
  sensitive   = true
}

output "aws_region" {
  value = var.aws_region
}

output "aws_ecr_repository_url" {
  value = try(aws_ecr_repository.application[0].repository_url, null)
}

output "aws_log_group_name" {
  value = try(aws_cloudwatch_log_group.application[0].name, null)
}
"""


def _terraform_azure_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.100"
    }
  }
}

provider "azurerm" {
  features {}

  subscription_id = var.azure_subscription_id
  tenant_id       = var.azure_tenant_id
  client_id       = var.azure_client_id
  client_secret   = var.azure_client_secret
}

locals {
  raw_name    = var.resource_name_prefix != "" ? var.resource_name_prefix : var.app_name
  name_prefix = substr(lower(replace(local.raw_name, "/[^a-zA-Z0-9-]/", "-")), 0, 40)
  acr_name    = substr(replace("${local.name_prefix}${var.environment}acr", "-", ""), 0, 50)
  tags = merge(var.common_tags, {
    application = var.app_name
    environment = var.environment
    owner       = var.owner
    cost_center = var.cost_center
    repository  = var.application_repository_url
    branch      = var.source_branch
    managed_by  = "pipeline-factory"
  })
}

resource "azurerm_resource_group" "application" {
  count = var.create_sample_resources ? 1 : 0

  name     = var.azure_resource_group
  location = var.azure_location
  tags     = local.tags
}

resource "azurerm_container_registry" "application" {
  count = var.create_sample_resources ? 1 : 0

  name                          = local.acr_name
  resource_group_name           = azurerm_resource_group.application[0].name
  location                      = azurerm_resource_group.application[0].location
  sku                           = "Basic"
  admin_enabled                 = false
  public_network_access_enabled = true
  anonymous_pull_enabled        = false
  tags                          = local.tags
}

resource "azurerm_log_analytics_workspace" "application" {
  count = var.create_sample_resources ? 1 : 0

  name                = "${local.name_prefix}-${var.environment}-logs"
  resource_group_name = azurerm_resource_group.application[0].name
  location            = azurerm_resource_group.application[0].location
  sku                 = "PerGB2018"
  retention_in_days   = var.log_retention_days
  tags                = local.tags
}

resource "terraform_data" "azure_baseline_contract" {
  input = {
    provider            = "azure"
    subscription_id     = var.azure_subscription_id
    tenant_id           = var.azure_tenant_id
    location            = var.azure_location
    resource_group      = var.azure_resource_group
    aks_cluster_name    = var.azure_aks_cluster_name
    storage_account     = var.azure_storage_account
    state_container     = var.azure_state_container
    container_registry  = try(azurerm_container_registry.application[0].login_server, null)
    log_workspace_id    = try(azurerm_log_analytics_workspace.application[0].workspace_id, null)
  }
}
"""


def _terraform_azure_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "azure_subscription_id" {
  description = "Azure subscription ID."
  type        = string
  default     = "<AZURE_SUBSCRIPTION_ID>"
}

variable "azure_tenant_id" {
  description = "Azure tenant ID."
  type        = string
  default     = "<AZURE_TENANT_ID>"
}

variable "azure_client_id" {
  description = "Azure service principal or workload identity client ID."
  type        = string
  sensitive   = true
  default     = "<AZURE_CLIENT_ID>"
}

variable "azure_client_secret" {
  description = "Azure service principal client secret."
  type        = string
  sensitive   = true
  default     = "<AZURE_CLIENT_SECRET>"
}

variable "azure_location" {
  description = "Azure location."
  type        = string
  default     = "<AZURE_LOCATION>"
}

variable "azure_resource_group" {
  description = "Azure resource group."
  type        = string
  default     = "<AZURE_RESOURCE_GROUP>"
}

variable "azure_aks_cluster_name" {
  description = "AKS cluster name."
  type        = string
  default     = "<AZURE_AKS_CLUSTER_NAME>"
}

variable "azure_storage_account" {
  description = "Azure Storage account for Terraform state."
  type        = string
  default     = "<AZURE_STORAGE_ACCOUNT>"
}

variable "azure_state_container" {
  description = "Azure Blob container for Terraform state."
  type        = string
  default     = "<AZURE_STATE_CONTAINER>"
}
"""
    )


def _terraform_azure_outputs() -> str:
    return """output "azure_baseline_contract" {
  description = "Azure baseline resources and integration values consumed by the generated pipeline."
  value       = terraform_data.azure_baseline_contract.output
  sensitive   = true
}

output "azure_location" {
  value = var.azure_location
}

output "azure_container_registry_login_server" {
  value = try(azurerm_container_registry.application[0].login_server, null)
}

output "azure_log_analytics_workspace_id" {
  value = try(azurerm_log_analytics_workspace.application[0].workspace_id, null)
}
"""


def _terraform_gcp_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

locals {
  raw_name    = var.resource_name_prefix != "" ? var.resource_name_prefix : var.app_name
  name_prefix = substr(lower(replace(local.raw_name, "/[^a-zA-Z0-9-]/", "-")), 0, 40)
  service_account_id = substr("${local.name_prefix}-${var.environment}-ci", 0, 30)
  labels = {
    application = local.name_prefix
    environment = var.environment
    owner       = lower(replace(var.owner, "_", "-"))
    cost_center = lower(replace(var.cost_center, "_", "-"))
    managed_by  = "pipeline-factory"
  }
}

resource "google_artifact_registry_repository" "application" {
  count = var.create_sample_resources ? 1 : 0

  project       = var.gcp_project_id
  location      = var.gcp_region
  repository_id = "${local.name_prefix}-${var.environment}"
  description   = "Container artifacts for ${var.app_name} ${var.environment}"
  format        = "DOCKER"
  labels        = local.labels
}

resource "google_service_account" "pipeline" {
  count = var.create_sample_resources ? 1 : 0

  project      = var.gcp_project_id
  account_id   = local.service_account_id
  display_name = "Pipeline Factory ${var.app_name} ${var.environment}"
  description  = "CI/CD identity for generated pipeline resources."
}

resource "google_project_iam_member" "artifact_writer" {
  count = var.create_sample_resources ? 1 : 0

  project = var.gcp_project_id
  role    = "roles/artifactregistry.writer"
  member  = "serviceAccount:${google_service_account.pipeline[0].email}"
}

resource "terraform_data" "gcp_baseline_contract" {
  input = {
    provider                    = "gcp"
    project_id                  = var.gcp_project_id
    region                      = var.gcp_region
    service_account             = coalesce(var.gcp_service_account, try(google_service_account.pipeline[0].email, null))
    state_bucket                = var.gcp_state_bucket
    gke_cluster_name            = var.gcp_gke_cluster_name
    artifact_registry_repo_name = try(google_artifact_registry_repository.application[0].name, null)
    repository                  = var.application_repository_url
    branch                      = var.source_branch
  }
}
"""


def _terraform_gcp_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "gcp_project_id" {
  description = "Google Cloud project ID."
  type        = string
  default     = "<GCP_PROJECT_ID>"
}

variable "gcp_region" {
  description = "Google Cloud region."
  type        = string
  default     = "<GCP_REGION>"
}

variable "gcp_service_account" {
  description = "Google Cloud service account email for CI/CD."
  type        = string
  default     = "<GCP_SERVICE_ACCOUNT>"
}

variable "gcp_state_bucket" {
  description = "GCS bucket for Terraform state."
  type        = string
  default     = "<GCP_STATE_BUCKET>"
}

variable "gcp_gke_cluster_name" {
  description = "GKE cluster name."
  type        = string
  default     = "<GCP_GKE_CLUSTER_NAME>"
}
"""
    )


def _terraform_gcp_outputs() -> str:
    return """output "gcp_baseline_contract" {
  description = "Google Cloud baseline resources and integration values consumed by the generated pipeline."
  value       = terraform_data.gcp_baseline_contract.output
}

output "gcp_project_id" {
  value = var.gcp_project_id
}

output "gcp_artifact_registry_repository" {
  value = try(google_artifact_registry_repository.application[0].name, null)
}

output "gcp_pipeline_service_account" {
  value = try(google_service_account.pipeline[0].email, null)
}
"""


def _terraform_oci_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "~> 5.0"
    }
  }
}

provider "oci" {
  tenancy_ocid     = var.oci_tenancy_ocid
  user_ocid        = var.oci_user_ocid
  fingerprint      = var.oci_fingerprint
  private_key_path = var.oci_private_key_path
  region           = var.oci_region
}

locals {
  raw_name    = var.resource_name_prefix != "" ? var.resource_name_prefix : var.app_name
  name_prefix = substr(lower(replace(local.raw_name, "/[^a-zA-Z0-9-]/", "-")), 0, 40)
  dns_label   = substr(replace(local.name_prefix, "-", ""), 0, 14)
  tags = merge(var.common_tags, {
    application = var.app_name
    environment = var.environment
    owner       = var.owner
    cost_center = var.cost_center
    repository  = var.application_repository_url
    branch      = var.source_branch
    managed_by  = "pipeline-factory"
  })
}

data "oci_objectstorage_namespace" "current" {
  count = var.create_sample_resources ? 1 : 0

  compartment_id = var.oci_compartment_ocid
}

resource "oci_core_vcn" "application" {
  count = var.create_sample_resources ? 1 : 0

  compartment_id = var.oci_compartment_ocid
  cidr_blocks    = ["10.42.0.0/16"]
  display_name   = "${local.name_prefix}-${var.environment}-vcn"
  dns_label      = local.dns_label
  freeform_tags  = local.tags
}

resource "oci_objectstorage_bucket" "artifacts" {
  count = var.create_sample_resources ? 1 : 0

  compartment_id = var.oci_compartment_ocid
  namespace      = data.oci_objectstorage_namespace.current[0].namespace
  name           = "${local.name_prefix}-${var.environment}-artifacts"
  access_type    = "NoPublicAccess"
  storage_tier   = "Standard"
  versioning     = "Enabled"
  freeform_tags  = local.tags
}

resource "oci_artifacts_container_repository" "application" {
  count = var.create_sample_resources ? 1 : 0

  compartment_id = var.oci_compartment_ocid
  display_name   = "${local.name_prefix}/${var.environment}"
  is_immutable   = var.enable_delete_protection
  is_public      = false
}

resource "terraform_data" "oci_baseline_contract" {
  input = {
    provider             = "oci"
    tenancy_ocid         = var.oci_tenancy_ocid
    region               = var.oci_region
    compartment_ocid     = var.oci_compartment_ocid
    state_bucket         = var.oci_state_bucket
    oke_cluster_name     = var.oci_oke_cluster_name
    vcn_id               = try(oci_core_vcn.application[0].id, null)
    artifact_bucket_name = try(oci_objectstorage_bucket.artifacts[0].name, null)
    container_repository = try(oci_artifacts_container_repository.application[0].display_name, null)
  }
}
"""


def _terraform_oci_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "oci_tenancy_ocid" {
  description = "OCI tenancy OCID."
  type        = string
  sensitive   = true
  default     = "<OCI_TENANCY_OCID>"
}

variable "oci_user_ocid" {
  description = "OCI user OCID."
  type        = string
  sensitive   = true
  default     = "<OCI_USER_OCID>"
}

variable "oci_fingerprint" {
  description = "OCI API key fingerprint."
  type        = string
  sensitive   = true
  default     = "<OCI_FINGERPRINT>"
}

variable "oci_private_key_path" {
  description = "OCI API private key path on the runner."
  type        = string
  sensitive   = true
  default     = "<OCI_PRIVATE_KEY_PATH>"
}

variable "oci_region" {
  description = "OCI region."
  type        = string
  default     = "<OCI_REGION>"
}

variable "oci_compartment_ocid" {
  description = "OCI compartment OCID."
  type        = string
  sensitive   = true
  default     = "<OCI_COMPARTMENT_OCID>"
}

variable "oci_state_bucket" {
  description = "OCI Object Storage bucket for Terraform state."
  type        = string
  default     = "<OCI_STATE_BUCKET>"
}

variable "oci_oke_cluster_name" {
  description = "OKE cluster name."
  type        = string
  default     = "<OCI_OKE_CLUSTER_NAME>"
}
"""
    )


def _terraform_oci_outputs() -> str:
    return """output "oci_baseline_contract" {
  description = "OCI baseline resources and integration values consumed by the generated pipeline."
  value       = terraform_data.oci_baseline_contract.output
  sensitive   = true
}

output "oci_region" {
  value = var.oci_region
}

output "oci_vcn_id" {
  value = try(oci_core_vcn.application[0].id, null)
}

output "oci_artifact_bucket_name" {
  value = try(oci_objectstorage_bucket.artifacts[0].name, null)
}
"""


def _terraform_kubernetes_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.30"
    }
  }
}

provider "kubernetes" {
  config_context         = var.kube_context
  host                   = var.kubernetes_host
  token                  = var.kubernetes_token
  cluster_ca_certificate = var.kubernetes_cluster_ca_cert == "" ? null : base64decode(var.kubernetes_cluster_ca_cert)
}

locals {
  raw_name = var.resource_name_prefix != "" ? var.resource_name_prefix : var.app_name
  labels = {
    "app.kubernetes.io/name"       = lower(replace(local.raw_name, "/[^a-zA-Z0-9-]/", "-"))
    "app.kubernetes.io/managed-by" = "pipeline-factory"
    "platform.example.com/env"     = var.environment
    "platform.example.com/branch"  = var.source_branch
  }
}

resource "kubernetes_namespace_v1" "application" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name = var.k8s_namespace
    labels = local.labels
    annotations = {
      "platform.example.com/repository" = var.application_repository_url
      "platform.example.com/owner"      = var.owner
    }
  }
}

resource "kubernetes_service_account_v1" "pipeline" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name      = "pipeline-deployer"
    namespace = kubernetes_namespace_v1.application[0].metadata[0].name
    labels    = local.labels
  }
}

resource "kubernetes_resource_quota_v1" "application" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name      = "application-quota"
    namespace = kubernetes_namespace_v1.application[0].metadata[0].name
    labels    = local.labels
  }

  spec {
    hard = {
      "requests.cpu"    = "2"
      "requests.memory" = "4Gi"
      "limits.cpu"      = "4"
      "limits.memory"   = "8Gi"
      "pods"            = "25"
    }
  }
}

resource "kubernetes_limit_range_v1" "application" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name      = "container-defaults"
    namespace = kubernetes_namespace_v1.application[0].metadata[0].name
    labels    = local.labels
  }

  spec {
    limit {
      type = "Container"
      default = {
        cpu    = "500m"
        memory = "512Mi"
      }
      default_request = {
        cpu    = "100m"
        memory = "128Mi"
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "default_deny" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name      = "default-deny"
    namespace = kubernetes_namespace_v1.application[0].metadata[0].name
    labels    = local.labels
  }

  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
  }
}

resource "terraform_data" "kubernetes_baseline_contract" {
  input = {
    provider        = "kubernetes"
    kube_context    = var.kube_context
    namespace       = var.k8s_namespace
    api_server      = var.kubernetes_host
    service_account = try(kubernetes_service_account_v1.pipeline[0].metadata[0].name, null)
    network_policy  = try(kubernetes_network_policy_v1.default_deny[0].metadata[0].name, null)
  }
}
"""


def _terraform_kubernetes_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "kube_context" {
  description = "Kubeconfig context."
  type        = string
  default     = "<KUBE_CONTEXT>"
}

variable "k8s_namespace" {
  description = "Kubernetes namespace."
  type        = string
  default     = "<K8S_NAMESPACE>"
}

variable "kubernetes_host" {
  description = "Kubernetes API server URL."
  type        = string
  default     = "<KUBERNETES_HOST>"
}

variable "kubernetes_cluster_ca_cert" {
  description = "Base64 encoded cluster CA certificate."
  type        = string
  sensitive   = true
  default     = ""
}

variable "kubernetes_token" {
  description = "Kubernetes bearer token."
  type        = string
  sensitive   = true
  default     = "<KUBERNETES_TOKEN>"
}
"""
    )


def _terraform_kubernetes_outputs() -> str:
    return """output "kubernetes_baseline_contract" {
  description = "Kubernetes baseline resources and integration values consumed by the generated pipeline."
  value       = terraform_data.kubernetes_baseline_contract.output
  sensitive   = true
}

output "kubernetes_namespace" {
  value = var.k8s_namespace
}

output "kubernetes_pipeline_service_account" {
  value = try(kubernetes_service_account_v1.pipeline[0].metadata[0].name, null)
}
"""


def _terraform_openshift_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.30"
    }
  }
}

provider "kubernetes" {
  host  = var.openshift_api_url
  token = var.openshift_token
}

locals {
  raw_name = var.resource_name_prefix != "" ? var.resource_name_prefix : var.app_name
  labels = {
    "app.kubernetes.io/name"       = lower(replace(local.raw_name, "/[^a-zA-Z0-9-]/", "-"))
    "app.kubernetes.io/managed-by" = "pipeline-factory"
    "platform.example.com/env"     = var.environment
    "platform.example.com/branch"  = var.source_branch
    "platform.example.com/runtime" = "openshift"
  }
}

resource "kubernetes_namespace_v1" "project" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name = var.openshift_project
    labels = local.labels
    annotations = {
      "openshift.io/display-name"       = "${var.app_name} ${var.environment}"
      "openshift.io/requester"          = var.owner
      "platform.example.com/repository" = var.application_repository_url
    }
  }
}

resource "kubernetes_service_account_v1" "pipeline" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name      = "pipeline-deployer"
    namespace = kubernetes_namespace_v1.project[0].metadata[0].name
    labels    = local.labels
  }
}

resource "kubernetes_role_binding_v1" "pipeline_edit" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name      = "pipeline-deployer-edit"
    namespace = kubernetes_namespace_v1.project[0].metadata[0].name
    labels    = local.labels
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "edit"
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.pipeline[0].metadata[0].name
    namespace = kubernetes_namespace_v1.project[0].metadata[0].name
  }
}

resource "kubernetes_resource_quota_v1" "project" {
  count = var.create_sample_resources ? 1 : 0

  metadata {
    name      = "project-quota"
    namespace = kubernetes_namespace_v1.project[0].metadata[0].name
    labels    = local.labels
  }

  spec {
    hard = {
      "requests.cpu"    = "2"
      "requests.memory" = "4Gi"
      "limits.cpu"      = "4"
      "limits.memory"   = "8Gi"
      "pods"            = "25"
    }
  }
}

resource "terraform_data" "openshift_baseline_contract" {
  input = {
    provider        = "openshift"
    api_url         = var.openshift_api_url
    project         = var.openshift_project
    repository      = var.application_repository_url
    branch          = var.source_branch
    service_account = try(kubernetes_service_account_v1.pipeline[0].metadata[0].name, null)
    role_binding    = try(kubernetes_role_binding_v1.pipeline_edit[0].metadata[0].name, null)
  }
}
"""


def _terraform_openshift_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "openshift_api_url" {
  description = "OpenShift API URL."
  type        = string
  default     = "<OPENSHIFT_API_URL>"
}

variable "openshift_token" {
  description = "OpenShift bearer token."
  type        = string
  sensitive   = true
  default     = "<OPENSHIFT_TOKEN>"
}

variable "openshift_project" {
  description = "OpenShift project."
  type        = string
  default     = "<OPENSHIFT_PROJECT>"
}
"""
    )


def _terraform_openshift_outputs() -> str:
    return """output "openshift_baseline_contract" {
  description = "OpenShift baseline resources and integration values consumed by the generated pipeline."
  value       = terraform_data.openshift_baseline_contract.output
  sensitive   = true
}

output "openshift_project" {
  value = var.openshift_project
}

output "openshift_pipeline_service_account" {
  value = try(kubernetes_service_account_v1.pipeline[0].metadata[0].name, null)
}
"""


def _terraform_hybrid_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }
}

locals {
  raw_name    = var.resource_name_prefix != "" ? var.resource_name_prefix : var.app_name
  name_prefix = substr(lower(replace(local.raw_name, "/[^a-zA-Z0-9-]/", "-")), 0, 40)
  labels = merge(var.common_tags, {
    application = var.app_name
    environment = var.environment
    owner       = var.owner
    cost_center = var.cost_center
    repository  = var.application_repository_url
    branch      = var.source_branch
    managed_by  = "pipeline-factory"
  })
}

resource "local_file" "fleet_registration" {
  count = var.create_sample_resources ? 1 : 0

  filename        = "${path.module}/generated/${local.name_prefix}-${var.environment}-fleet-registration.yaml"
  file_permission = "0640"
  content = yamlencode({
    apiVersion = "platform.example.com/v1alpha1"
    kind       = "HybridFleetRegistration"
    metadata = {
      name   = "${local.name_prefix}-${var.environment}"
      labels = local.labels
    }
    spec = {
      controlPlaneUrl = var.hybrid_control_plane_url
      rancherUrl      = var.rancher_url
      datacenter      = var.onprem_datacenter
      repository      = var.application_repository_url
      branch          = var.source_branch
      bootstrapWith   = "gitops"
    }
  })
}

resource "terraform_data" "hybrid_baseline_contract" {
  input = {
    provider                  = "hybrid"
    control_plane_url         = var.hybrid_control_plane_url
    rancher_url               = var.rancher_url
    datacenter                = var.onprem_datacenter
    repository                = var.application_repository_url
    branch                    = var.source_branch
    fleet_registration_file   = try(local_file.fleet_registration[0].filename, null)
  }
}
"""


def _terraform_hybrid_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "hybrid_control_plane_url" {
  description = "Hybrid control plane URL."
  type        = string
  default     = "<HYBRID_CONTROL_PLANE_URL>"
}

variable "onprem_datacenter" {
  description = "On-premises datacenter or site."
  type        = string
  default     = "<ONPREM_DATACENTER>"
}

variable "rancher_url" {
  description = "Rancher Manager URL."
  type        = string
  default     = "<RANCHER_URL>"
}

variable "rancher_token" {
  description = "Rancher API token."
  type        = string
  sensitive   = true
  default     = "<RANCHER_TOKEN>"
}
"""
    )


def _terraform_hybrid_outputs() -> str:
    return """output "hybrid_baseline_contract" {
  description = "Hybrid baseline resources and integration values consumed by the generated pipeline."
  value       = terraform_data.hybrid_baseline_contract.output
  sensitive   = true
}

output "hybrid_control_plane_url" {
  value = var.hybrid_control_plane_url
}

output "hybrid_fleet_registration_file" {
  value = try(local_file.fleet_registration[0].filename, null)
}
"""


def _terraform_onprem_main() -> str:
    return """terraform {
  required_version = ">= 1.6.0"
  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }
}

locals {
  raw_name    = var.resource_name_prefix != "" ? var.resource_name_prefix : var.app_name
  name_prefix = substr(lower(replace(local.raw_name, "/[^a-zA-Z0-9-]/", "-")), 0, 40)
  labels = merge(var.common_tags, {
    application = var.app_name
    environment = var.environment
    owner       = var.owner
    cost_center = var.cost_center
    repository  = var.application_repository_url
    branch      = var.source_branch
    managed_by  = "pipeline-factory"
  })
}

resource "local_file" "kubernetes_bootstrap" {
  count = var.create_sample_resources ? 1 : 0

  filename        = "${path.module}/generated/${local.name_prefix}-${var.environment}-bootstrap.yaml"
  file_permission = "0640"
  content = yamlencode({
    apiVersion = "v1"
    kind       = "Namespace"
    metadata = {
      name   = var.k8s_namespace
      labels = local.labels
      annotations = {
        "platform.example.com/datacenter"  = var.onprem_datacenter
        "platform.example.com/repository"  = var.application_repository_url
        "platform.example.com/sourceBranch" = var.source_branch
      }
    }
  })
}

resource "terraform_data" "onprem_baseline_contract" {
  input = {
    provider            = "onprem"
    datacenter          = var.onprem_datacenter
    kube_context        = var.kube_context
    namespace           = var.k8s_namespace
    repository          = var.application_repository_url
    branch              = var.source_branch
    bootstrap_manifest  = try(local_file.kubernetes_bootstrap[0].filename, null)
  }
}
"""


def _terraform_onprem_variables() -> str:
    return (
        _terraform_common_variables()
        + """variable "onprem_datacenter" {
  description = "On-premises datacenter or site."
  type        = string
  default     = "<ONPREM_DATACENTER>"
}

variable "kube_context" {
  description = "Kubeconfig context."
  type        = string
  default     = "<KUBE_CONTEXT>"
}

variable "k8s_namespace" {
  description = "Kubernetes namespace."
  type        = string
  default     = "<K8S_NAMESPACE>"
}
"""
    )


def _terraform_onprem_outputs() -> str:
    return """output "onprem_baseline_contract" {
  description = "On-prem baseline resources and integration values consumed by the generated pipeline."
  value       = terraform_data.onprem_baseline_contract.output
}

output "onprem_datacenter" {
  value = var.onprem_datacenter
}

output "onprem_bootstrap_manifest" {
  value = try(local_file.kubernetes_bootstrap[0].filename, null)
}
"""


def _env_example(
    ctx: PipelineContext,
    app_language: str,
    build_tool: str,
    runtime_version: str,
    source_branch: str,
    shared_repo: str,
    shared_ref: str,
    shared_path: str,
    shared_type: str,
    prompt: str,
) -> str:
    prompt_one_line = prompt.replace("\r", " ").replace("\n", " ").strip()
    return f"""# Copy these values into your CI/CD variable store.
# Keep secret values in masked/protected secret storage.

APP_NAME=sample-application
APPLICATION_REPOSITORY_URL={ctx.repository or "<APPLICATION_REPOSITORY_URL>"}
SOURCE_BRANCH={source_branch}
SHARED_TEMPLATE_REPOSITORY={shared_repo}
SHARED_TEMPLATE_REF={shared_ref}
SHARED_TEMPLATE_PATH={shared_path}
SHARED_TEMPLATE_TYPE={shared_type}
APP_LANGUAGE={app_language}
BUILD_TOOL={build_tool}
RUNTIME_VERSION={runtime_version}
PIPELINE_FACTORY_PROMPT={prompt_one_line or "<PIPELINE_FACTORY_PROMPT>"}
RUN_REAL_COMMANDS=false
CLOUD_PROVIDER=all

TERRAFORM_ACTION=validate
TERRAFORM_ROOT=infra/terraform
TERRAFORM_WORKING_DIR=<TERRAFORM_WORKING_DIR>
TERRAFORM_WORKSPACE=dev
TERRAFORM_VAR_FILE=env/dev.tfvars.example
TERRAFORM_PLAN_FILE=tfplan
TERRAFORM_BACKEND_CONFIG=<TERRAFORM_BACKEND_CONFIG>

AWS_REGION=<AWS_REGION>
AWS_ACCOUNT_ID=<AWS_ACCOUNT_ID>
AWS_ROLE_ARN=<AWS_ROLE_ARN>
AWS_STATE_BUCKET=<AWS_STATE_BUCKET>
AWS_DYNAMODB_TABLE=<AWS_DYNAMODB_TABLE>
AWS_KMS_KEY_ID=<AWS_KMS_KEY_ID>
AWS_EKS_CLUSTER_NAME=<AWS_EKS_CLUSTER_NAME>

AZURE_SUBSCRIPTION_ID=<AZURE_SUBSCRIPTION_ID>
AZURE_TENANT_ID=<AZURE_TENANT_ID>
AZURE_CLIENT_ID=<AZURE_CLIENT_ID>
AZURE_CLIENT_SECRET=<AZURE_CLIENT_SECRET>
AZURE_LOCATION=<AZURE_LOCATION>
AZURE_RESOURCE_GROUP=<AZURE_RESOURCE_GROUP>
AZURE_AKS_CLUSTER_NAME=<AZURE_AKS_CLUSTER_NAME>
AZURE_STORAGE_ACCOUNT=<AZURE_STORAGE_ACCOUNT>
AZURE_STATE_CONTAINER=<AZURE_STATE_CONTAINER>

GCP_PROJECT_ID=<GCP_PROJECT_ID>
GCP_REGION=<GCP_REGION>
GCP_SERVICE_ACCOUNT=<GCP_SERVICE_ACCOUNT>
GCP_STATE_BUCKET=<GCP_STATE_BUCKET>
GCP_GKE_CLUSTER_NAME=<GCP_GKE_CLUSTER_NAME>

OCI_TENANCY_OCID=<OCI_TENANCY_OCID>
OCI_USER_OCID=<OCI_USER_OCID>
OCI_FINGERPRINT=<OCI_FINGERPRINT>
OCI_PRIVATE_KEY_PATH=<OCI_PRIVATE_KEY_PATH>
OCI_REGION=<OCI_REGION>
OCI_COMPARTMENT_OCID=<OCI_COMPARTMENT_OCID>
OCI_STATE_BUCKET=<OCI_STATE_BUCKET>
OCI_OKE_CLUSTER_NAME=<OCI_OKE_CLUSTER_NAME>

KUBERNETES_HOST=<KUBERNETES_HOST>
KUBERNETES_CLUSTER_CA_CERT=<KUBERNETES_CLUSTER_CA_CERT>
KUBERNETES_TOKEN=<KUBERNETES_TOKEN>
OPENSHIFT_API_URL=<OPENSHIFT_API_URL>
OPENSHIFT_TOKEN=<OPENSHIFT_TOKEN>
OPENSHIFT_PROJECT=<OPENSHIFT_PROJECT>
HYBRID_CONTROL_PLANE_URL=<HYBRID_CONTROL_PLANE_URL>
ONPREM_DATACENTER=<ONPREM_DATACENTER>
RANCHER_URL=<RANCHER_URL>
RANCHER_TOKEN=<RANCHER_TOKEN>

SONAR_HOST_URL=https://sonarqube.example.com
SONAR_PROJECT_KEY=sample-application
SONAR_TOKEN=<SONAR_TOKEN>
SONAR_QUALITY_GATE=true

WIZ_CLIENT_ID=<WIZ_CLIENT_ID>
WIZ_CLIENT_SECRET=<WIZ_CLIENT_SECRET>
WIZ_API_URL=https://api.us20.app.wiz.io
WIZ_POLICY=Default vulnerabilities policy

IMAGE_REGISTRY=registry.example.com
IMAGE_REPOSITORY=platform/sample-application
IMAGE_TAG=<IMAGE_TAG>
CONTAINER_IMAGE=registry.example.com/platform/sample-application:<IMAGE_TAG>
DOCKERFILE_PATH=Dockerfile
SBOM_FORMAT=cyclonedx-json
ARTIFACT_NAME=application-artifact

HELM_CHART_PATH=deploy/chart
HELM_VALUES_FILE=deploy/values-dev.yaml
HELM_RELEASE=sample-application
K8S_NAMESPACE=sample-app
KUBE_CONTEXT=<KUBE_CONTEXT>
DEPLOY_ENVIRONMENT=dev
ARGOCD_SERVER=https://argocd.example.com
ARGOCD_APPLICATION=sample-application
HEALTHCHECK_URL=https://app.example.com/healthz
SMOKE_TEST_URL=https://app.example.com/
"""


def _quality_gates(provider_id: str) -> str:
    return f"""# Provider: {provider_id}
# Replace thresholds to match your release policy.
quality_gates:
  sonarqube:
    enabled: true
    host_url: ${{SONAR_HOST_URL}}
    project_key: ${{SONAR_PROJECT_KEY}}
    wait_for_quality_gate: ${{SONAR_QUALITY_GATE}}
  wiz:
    enabled: true
    api_url: ${{WIZ_API_URL}}
    policy: ${{WIZ_POLICY}}
    fail_on_critical: true
  terraform:
    enabled: true
    root: ${{TERRAFORM_ROOT}}
    provider: ${{CLOUD_PROVIDER}}
    workspace: ${{TERRAFORM_WORKSPACE}}
    required_actions:
      - fmt
      - validate
      - plan
    generated_resource_baselines:
      - aws_ecr_repository
      - azurerm_container_registry
      - google_artifact_registry_repository
      - oci_core_vcn
      - kubernetes_namespace_v1
      - kubernetes_network_policy_v1
      - local_file
    providers:
      aws:
        region: ${{AWS_REGION}}
        account_id: ${{AWS_ACCOUNT_ID}}
        state_bucket: ${{AWS_STATE_BUCKET}}
      azure:
        subscription_id: ${{AZURE_SUBSCRIPTION_ID}}
        tenant_id: ${{AZURE_TENANT_ID}}
        location: ${{AZURE_LOCATION}}
      gcp:
        project_id: ${{GCP_PROJECT_ID}}
        region: ${{GCP_REGION}}
        state_bucket: ${{GCP_STATE_BUCKET}}
      oci:
        tenancy_ocid: ${{OCI_TENANCY_OCID}}
        region: ${{OCI_REGION}}
        compartment_ocid: ${{OCI_COMPARTMENT_OCID}}
      kubernetes:
        namespace: ${{K8S_NAMESPACE}}
        host: ${{KUBERNETES_HOST}}
      openshift:
        api_url: ${{OPENSHIFT_API_URL}}
        project: ${{OPENSHIFT_PROJECT}}
      hybrid:
        control_plane_url: ${{HYBRID_CONTROL_PLANE_URL}}
      onprem:
        datacenter: ${{ONPREM_DATACENTER}}
  supply_chain:
    sbom_required: true
    secret_detection_required: true
    iac_scan_required: true
    container_scan_required: true
  deployment:
    require_manual_approval_for:
      - stage
      - prod
    require_post_deploy_verification: true
"""


def _prompt_markdown(prompt: str) -> str:
    prompt_text = prompt or "Describe organization-specific pipeline requirements here."
    return f"""# Pipeline Factory Prompt

Use this file to preserve the prompt that shaped the generated scaffold.
Update it when your platform team changes the shared library contract.

```text
{prompt_text}
```
"""


def _readme(
    provider_id: str,
    app_language: str,
    build_tool: str,
    runtime_version: str,
    source_branch: str,
    shared_repo: str,
    shared_ref: str,
    shared_path: str,
) -> str:
    return f"""# Enterprise Pipeline Sample

This generated sample keeps the provider entrypoint thin and moves reusable behavior into shared templates and scripts.

## Current Scaffold

- Provider: `{provider_id}`
- Language: `{app_language}`
- Build tool: `{build_tool}`
- Runtime version: `{runtime_version}`
- Source branch: `{source_branch}`
- Shared template repository: `{shared_repo}`
- Shared template ref: `{shared_ref}`
- Shared template path: `{shared_path}`

## Included Steps

- Build and artifact packaging
- Unit/integration test placeholder
- SonarQube quality gate placeholder
- Secret, dependency, SBOM, container, and Wiz scan placeholders
- Terraform fmt/validate/plan/apply scaffolds for AWS, Azure, Google Cloud, OCI, Kubernetes, OpenShift, hybrid, and on-prem targets
- Container package/publish placeholder
- Helm/Argo CD/Kubernetes deploy placeholder
- Health and smoke verification placeholder

Set `RUN_REAL_COMMANDS=true` only after replacing placeholders and installing the required tools on your runner image.
"""
