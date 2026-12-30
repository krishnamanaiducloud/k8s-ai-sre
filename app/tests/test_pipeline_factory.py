import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pipeline_factory.catalog import ProviderCatalog
from pipeline_factory.models import (
    PipelineContext,
    PipelineSpecification,
    PipelineStage,
    PipelineJob,
    PipelineStep,
    ProviderCapabilities,
)


def test_all_providers_load():
    ids = ProviderCatalog.all_provider_ids()
    assert len(ids) > 0
    for pid in ids:
        cls = ProviderCatalog.get_provider_class(pid)
        assert cls is not None, f"Provider {pid} not loaded"


def test_all_providers_have_thin_entrypoint_capability():
    for pid in ProviderCatalog.all_provider_ids():
        cls = ProviderCatalog.get_provider_class(pid)
        caps = cls.capabilities()
        assert hasattr(caps, "supports_thin_entrypoint"), f"{pid}: missing supports_thin_entrypoint"


def test_all_providers_have_render_thin():
    for pid in ProviderCatalog.all_provider_ids():
        cls = ProviderCatalog.get_provider_class(pid)
        assert hasattr(cls, "render_thin"), f"{pid}: missing render_thin method"


def test_github_render_thin():
    cls = ProviderCatalog.get_provider_class("github")
    ctx = PipelineContext(
        source_provider="github",
        pipeline_provider="github",
        repository="https://github.com/org/repo",
        source_branch="main",
        application_type="java",
        use_thin_entrypoint=True,
        generate_shared_library=True,
    )
    provider = cls(context=ctx)
    spec = PipelineSpecification(
        name="test",
        stages=[
            PipelineStage(
                id="build",
                name="Build",
                type="build",
                jobs=[PipelineJob(id="build", name="Build", steps=[PipelineStep(name="Build", command="echo build")])],
            )
        ],
    )
    files = provider.render_thin(spec)
    assert ".github/workflows/ci.yml" in files
    assert ".github/workflows/reusable-pipeline.yml" in files


def test_gitlab_render_thin():
    cls = ProviderCatalog.get_provider_class("gitlab")
    ctx = PipelineContext(
        source_provider="gitlab",
        pipeline_provider="gitlab",
        repository="https://gitlab.com/org/repo",
        source_branch="main",
        application_type="nodejs",
        use_thin_entrypoint=True,
        generate_shared_library=True,
    )
    provider = cls(context=ctx)
    spec = PipelineSpecification(
        name="test",
        stages=[
            PipelineStage(
                id="build",
                name="Build",
                type="build",
                jobs=[PipelineJob(id="build", name="Build", steps=[PipelineStep(name="Build", command="echo build")])],
            )
        ],
    )
    files = provider.render_thin(spec)
    assert ".gitlab-ci.yml" in files
    assert ".gitlab/ci/application.yml" in files


def test_jenkins_render_thin():
    cls = ProviderCatalog.get_provider_class("jenkins")
    ctx = PipelineContext(
        source_provider="github",
        pipeline_provider="jenkins",
        repository="https://github.com/org/repo",
        source_branch="main",
        application_type="python",
        use_thin_entrypoint=True,
        generate_shared_library=True,
    )
    provider = cls(context=ctx)
    spec = PipelineSpecification(
        name="test",
        stages=[
            PipelineStage(
                id="build",
                name="Build",
                type="build",
                jobs=[PipelineJob(id="build", name="Build", steps=[PipelineStep(name="Build", command="echo build")])],
            )
        ],
    )
    files = provider.render_thin(spec)
    assert "Jenkinsfile" in files
    assert "vars/runApplicationPipeline.groovy" in files


def test_travis_render_thin():
    cls = ProviderCatalog.get_provider_class("travis")
    ctx = PipelineContext(
        source_provider="github",
        pipeline_provider="travis",
        repository="https://github.com/org/repo",
        source_branch="main",
        application_type="java",
        use_thin_entrypoint=True,
        generate_shared_library=True,
    )
    provider = cls(context=ctx)
    spec = PipelineSpecification(
        name="test",
        stages=[
            PipelineStage(
                id="build",
                name="Build",
                type="build",
                jobs=[PipelineJob(id="build", name="Build", steps=[PipelineStep(name="Build", command="echo build")])],
            )
        ],
    )
    files = provider.render_thin(spec)
    assert ".travis.yml" in files
    assert "travis/templates/pipeline.yml" in files
    assert "ci/scripts/build.sh" in files


def test_zip_path_security():
    from fastapi.testclient import TestClient
    from api import app

    client = TestClient(app)
    payload = {
        "pipeline_provider": "github",
        "source_provider": "github",
        "repository": "https://github.com/org/repo",
        "branch": "main",
        "application_type": "java",
        "use_thin_entrypoint": True,
        "generate_shared_library": True,
        "custom_prompt": "Use SonarQube, Wiz, SBOM, Helm deploy, and production approval gates.",
    }
    resp = client.post("/api/pipeline_factory/zip", json=payload)
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/zip"
    import io
    import zipfile

    z = zipfile.ZipFile(io.BytesIO(resp.content))
    names = z.namelist()
    assert any(".github/workflows/ci.yml" in n for n in names)
    assert "ci/scripts/quality.sh" in names
    assert "ci/scripts/security.sh" in names
    assert "ci/scripts/terraform.sh" in names
    assert "infra/terraform/README.md" in names
    assert "infra/terraform/providers/aws/main.tf" in names
    assert "infra/terraform/providers/azure/main.tf" in names
    assert "infra/terraform/providers/gcp/main.tf" in names
    assert "infra/terraform/providers/oci/main.tf" in names
    assert "infra/terraform/providers/kubernetes/main.tf" in names
    assert "infra/terraform/providers/openshift/main.tf" in names
    assert "infra/terraform/providers/hybrid/main.tf" in names
    assert "infra/terraform/providers/onprem/main.tf" in names
    assert "pipeline-factory/prompt.md" in names
    assert "pipeline-setup.md" in names
    assert "validation-report.json" in names
    setup = z.read("pipeline-setup.md").decode()
    assert "Use SonarQube, Wiz, SBOM, Helm deploy" in setup
    assert "Terraform backend state" in setup
    assert "aws_ecr_repository" in z.read("infra/terraform/providers/aws/main.tf").decode()
    assert "azurerm_container_registry" in z.read("infra/terraform/providers/azure/main.tf").decode()
    assert "google_artifact_registry_repository" in z.read("infra/terraform/providers/gcp/main.tf").decode()
    assert "oci_core_vcn" in z.read("infra/terraform/providers/oci/main.tf").decode()
    assert "kubernetes_resource_quota_v1" in z.read("infra/terraform/providers/kubernetes/main.tf").decode()
    assert "kubernetes_role_binding_v1" in z.read("infra/terraform/providers/openshift/main.tf").decode()


def test_generate_enhanced_response():
    from fastapi.testclient import TestClient
    from api import app

    client = TestClient(app)
    payload = {
        "pipeline_provider": "github",
        "source_provider": "github",
        "repository": "https://github.com/org/repo",
        "branch": "main",
        "application_type": "java",
        "use_thin_entrypoint": True,
        "generate_shared_library": True,
        "custom_prompt": "Generate a hardened shared pipeline with SonarQube and Wiz gates.",
    }
    resp = client.post("/api/pipeline_factory/generate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert "files" in data
    assert isinstance(data["files"], list)
    assert "validation" in data
    assert "checks" in data["validation"]
    assert "placeholders" in data
    assert "capabilities" in data
    assert data["capabilities"]["supports_thin_entrypoint"] is True
    assert data["custom_prompt"] == "Generate a hardened shared pipeline with SonarQube and Wiz gates."
    file_paths = {f["path"] for f in data["files"]}
    assert "ci/scripts/quality.sh" in file_paths
    assert "ci/scripts/security.sh" in file_paths
    assert "ci/scripts/terraform.sh" in file_paths
    assert "infra/terraform/README.md" in file_paths
    assert "infra/terraform/providers/aws/main.tf" in file_paths
    assert "infra/terraform/providers/azure/main.tf" in file_paths
    assert "infra/terraform/providers/gcp/main.tf" in file_paths
    assert "infra/terraform/providers/oci/main.tf" in file_paths
    assert "infra/terraform/providers/kubernetes/main.tf" in file_paths
    assert "infra/terraform/providers/openshift/main.tf" in file_paths
    assert "infra/terraform/providers/hybrid/main.tf" in file_paths
    assert "infra/terraform/providers/onprem/main.tf" in file_paths
    assert "pipeline-factory/placeholders.env.example" in file_paths
    files_by_path = {f["path"]: f["content"] for f in data["files"]}
    assert "aws_ecr_repository" in files_by_path["infra/terraform/providers/aws/main.tf"]
    assert "azurerm_container_registry" in files_by_path["infra/terraform/providers/azure/main.tf"]
    assert "google_artifact_registry_repository" in files_by_path["infra/terraform/providers/gcp/main.tf"]
    assert "oci_core_vcn" in files_by_path["infra/terraform/providers/oci/main.tf"]
    assert "kubernetes_network_policy_v1" in files_by_path["infra/terraform/providers/kubernetes/main.tf"]
    assert "local_file" in files_by_path["infra/terraform/providers/hybrid/main.tf"]
    assert "local_file" in files_by_path["infra/terraform/providers/onprem/main.tf"]
    placeholder_keys = {p["key"] for p in data["placeholders"]}
    assert {
        "SONAR_HOST_URL",
        "SONAR_TOKEN",
        "WIZ_CLIENT_ID",
        "WIZ_CLIENT_SECRET",
        "WIZ_API_URL",
        "SOURCE_BRANCH",
        "TERRAFORM_WORKING_DIR",
        "AWS_REGION",
        "AZURE_SUBSCRIPTION_ID",
        "GCP_PROJECT_ID",
        "OCI_TENANCY_OCID",
        "KUBERNETES_HOST",
        "OPENSHIFT_API_URL",
        "HYBRID_CONTROL_PLANE_URL",
        "ONPREM_DATACENTER",
    } <= placeholder_keys
    check_names = {c["name"]: c["status"] for c in data["validation"]["checks"]}
    assert check_names["Custom prompt captured"] == "passed"
    assert check_names["SonarQube placeholders"] == "passed"
    assert check_names["Wiz placeholders"] == "passed"
    assert check_names["Terraform cloud placeholders"] == "passed"
    assert check_names["Terraform resource scaffolds"] == "passed"


def test_terraform_factory_generate_all_providers():
    from fastapi.testclient import TestClient
    from api import app

    client = TestClient(app)
    payload = {
        "cloud_provider": "all",
        "repository": "https://github.com/org/infra-app",
        "branch": "release/main",
        "app_name": "orders-api",
        "environment": "qa",
        "resource_name_prefix": "orders-qa",
        "create_sample_resources": True,
        "custom_prompt": "Use organization platform modules, Wiz IaC scan, Checkov, encrypted remote state, and approval before apply.",
    }
    resp = client.post("/api/terraform_factory/generate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["provider"] == "all"
    assert data["entry_file"] == "terraform-factory/README.md"
    assert data["custom_prompt"].startswith("Use organization platform modules")

    file_paths = {f["path"] for f in data["files"]}
    required_paths = {
        "ci/scripts/terraform.sh",
        "terraform-factory/README.md",
        "terraform-factory/prompt.md",
        "terraform-factory/variables.env.example",
        "terraform-factory/quality-gates.yml",
        "infra/terraform/README.md",
        "infra/terraform/backend.tf.example",
        "infra/terraform/env/dev.tfvars.example",
        "infra/terraform/providers/aws/main.tf",
        "infra/terraform/providers/azure/main.tf",
        "infra/terraform/providers/gcp/main.tf",
        "infra/terraform/providers/oci/main.tf",
        "infra/terraform/providers/kubernetes/main.tf",
        "infra/terraform/providers/openshift/main.tf",
        "infra/terraform/providers/hybrid/main.tf",
        "infra/terraform/providers/onprem/main.tf",
    }
    assert required_paths <= file_paths

    files_by_path = {f["path"]: f["content"] for f in data["files"]}
    assert 'app_name = "orders-api"' in files_by_path["infra/terraform/env/dev.tfvars.example"]
    assert 'environment = "qa"' in files_by_path["infra/terraform/env/dev.tfvars.example"]
    assert 'resource_name_prefix = "orders-qa"' in files_by_path["infra/terraform/env/dev.tfvars.example"]
    assert "create_sample_resources = true" in files_by_path["infra/terraform/env/dev.tfvars.example"]
    assert "aws_ecr_repository" in files_by_path["infra/terraform/providers/aws/main.tf"]
    assert "azurerm_container_registry" in files_by_path["infra/terraform/providers/azure/main.tf"]
    assert "google_artifact_registry_repository" in files_by_path["infra/terraform/providers/gcp/main.tf"]
    assert "oci_core_vcn" in files_by_path["infra/terraform/providers/oci/main.tf"]
    assert "kubernetes_network_policy_v1" in files_by_path["infra/terraform/providers/kubernetes/main.tf"]
    assert "kubernetes_role_binding_v1" in files_by_path["infra/terraform/providers/openshift/main.tf"]
    assert "local_file" in files_by_path["infra/terraform/providers/hybrid/main.tf"]
    assert "local_file" in files_by_path["infra/terraform/providers/onprem/main.tf"]

    placeholder_keys = {p["key"] for p in data["placeholders"]}
    assert {
        "TERRAFORM_WORKING_DIR",
        "TERRAFORM_BACKEND_CONFIG",
        "AWS_REGION",
        "AZURE_SUBSCRIPTION_ID",
        "GCP_PROJECT_ID",
        "OCI_TENANCY_OCID",
        "KUBERNETES_HOST",
        "OPENSHIFT_API_URL",
        "HYBRID_CONTROL_PLANE_URL",
        "ONPREM_DATACENTER",
    } <= placeholder_keys
    check_names = {c["name"]: c["status"] for c in data["validation"]["checks"]}
    assert check_names["Terraform runner generated"] == "passed"
    assert check_names["Terraform cloud placeholders"] == "passed"
    assert check_names["Terraform resource scaffolds"] == "passed"
    assert check_names["Industrial guardrails"] == "passed"
    assert check_names["Custom prompt captured"] == "passed"


def test_terraform_factory_single_provider_zip_filters_modules():
    from fastapi.testclient import TestClient
    from api import app
    import io
    import zipfile

    client = TestClient(app)
    payload = {
        "cloud_provider": "aws",
        "repository": "https://github.com/org/infra-app",
        "branch": "main",
        "app_name": "orders-api",
        "environment": "dev",
        "custom_prompt": "Generate only the AWS baseline with guarded sample resources disabled.",
    }
    resp = client.post("/api/terraform_factory/generate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    file_paths = {f["path"] for f in data["files"]}
    assert "infra/terraform/providers/aws/main.tf" in file_paths
    assert "infra/terraform/providers/azure/main.tf" not in file_paths
    assert "infra/terraform/backend.tf.example" in file_paths
    checks = {c["name"]: c["status"] for c in data["validation"]["checks"]}
    assert checks["Terraform resource scaffolds"] == "passed"

    zip_resp = client.post("/api/terraform_factory/zip", json=payload)
    assert zip_resp.status_code == 200
    assert zip_resp.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(zip_resp.content))
    names = set(z.namelist())
    assert "terraform-factory-specification.json" in names
    assert "validation-report.json" in names
    assert "terraform-factory/variables.env.example" in names
    assert "infra/terraform/providers/aws/main.tf" in names
    assert "infra/terraform/providers/azure/main.tf" not in names
    assert "aws_ecr_repository" in z.read("infra/terraform/providers/aws/main.tf").decode()


def test_terraform_factory_compound_application_mode():
    from fastapi.testclient import TestClient
    from api import app
    import io
    import zipfile

    client = TestClient(app)
    payload = {
        "cloud_provider": "all",
        "repository": "https://github.com/org/compound-app",
        "branch": "main",
        "app_name": "commerce-platform",
        "environment": "stage",
        "resource_name_prefix": "commerce-stage",
        "application_complexity": "compound",
        "architecture_pattern": "event-driven",
        "component_blueprint": "web|frontend|nodejs|public|2|api\napi|service|java|internal|3|worker\nworker|worker|python|private|2|",
        "shared_services": ["identity", "secrets", "observability", "policy", "event-stream"],
        "environment_strategy": "account-per-environment",
        "traffic_strategy": "global-failover",
        "resiliency_tier": "mission-critical",
        "service_mesh_mode": "required",
        "custom_prompt": "Generate compound Terraform for a commerce platform with dependency graph and shared services.",
    }
    resp = client.post("/api/terraform_factory/generate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["advanced_enabled"] is True
    assert data["application_complexity"] == "compound"
    assert data["architecture_pattern"] == "event-driven"

    file_paths = {f["path"] for f in data["files"]}
    required_paths = {
        "infra/terraform/applications/compound/README.md",
        "infra/terraform/applications/compound/main.tf",
        "infra/terraform/applications/compound/variables.tf",
        "infra/terraform/applications/compound/outputs.tf",
        "infra/terraform/applications/compound/env/compound.tfvars.example",
        "infra/terraform/modules/workload-component/main.tf",
        "infra/terraform/modules/shared-platform-services/main.tf",
        "terraform-factory/compound-application.yml",
        "terraform-factory/advanced-topology.md",
        "terraform-factory/promotion-plan.yml",
    }
    assert required_paths <= file_paths

    files_by_path = {f["path"]: f["content"] for f in data["files"]}
    compound_main = files_by_path["infra/terraform/applications/compound/main.tf"]
    assert "compound_application_topology" in compound_main
    assert 'module "component_contracts"' in compound_main
    assert 'module "shared_platform_services"' in compound_main
    assert "component_dependencies" in compound_main
    tfvars = files_by_path["infra/terraform/applications/compound/env/compound.tfvars.example"]
    assert 'application_complexity = "compound"' in tfvars
    assert 'architecture_pattern = "event-driven"' in tfvars
    assert "web =" in tfvars
    assert "api =" in tfvars
    assert "event-stream" in tfvars
    manifest = files_by_path["terraform-factory/compound-application.yml"]
    assert manifest.startswith("terraform_factory:\n")
    assert not manifest.lstrip().startswith("{")
    assert "  application_components:\n" in manifest
    assert '    - name: "web"' in manifest
    assert "  shared_platform_services:\n" in manifest

    placeholder_keys = {p["key"] for p in data["placeholders"]}
    assert {
        "APPLICATION_COMPLEXITY",
        "COMPOUND_ARCHITECTURE_PATTERN",
        "APPLICATION_COMPONENTS_JSON",
        "SHARED_PLATFORM_SERVICES",
        "ENVIRONMENT_STRATEGY",
        "TRAFFIC_STRATEGY",
        "RESILIENCY_TIER",
        "SERVICE_MESH_MODE",
        "GLOBAL_TRAFFIC_POLICY",
        "COMPONENT_SLO_CONFIG",
    } <= placeholder_keys
    checks = {c["name"]: c["status"] for c in data["validation"]["checks"]}
    assert checks["Advanced compound topology"] == "passed"
    assert checks["Terraform resource scaffolds"] == "passed"

    zip_resp = client.post("/api/terraform_factory/zip", json=payload)
    assert zip_resp.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(zip_resp.content))
    names = set(z.namelist())
    assert required_paths <= names
    spec = z.read("terraform-factory-specification.json").decode()
    assert '"application_complexity": "compound"' in spec
    assert '"architecture_pattern": "event-driven"' in spec


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
