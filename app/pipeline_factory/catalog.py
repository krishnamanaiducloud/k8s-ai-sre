"""Provider catalog and factory for Pipeline Factory adapters."""

from __future__ import annotations

from typing import Any, Type

from .base import BasePipelineProvider
from .models import ProviderCapabilities

# ── Provider registry ─────────────────────────────────────────────────────────
SUPPORTED_PROVIDERS: set[str] = {
    "gitlab",
    "github",
    "jenkins",
    "azure_pipelines",
    "bitbucket",
    "tekton",
    "openshift_pipelines",
    "circleci",
    "travis",
    "teamcity",
    "buildkite",
    "aws_codepipeline",
    "google_cloud_build",
    "harness",
}

_PROVIDER_ADAPTERS: dict[str, Type[BasePipelineProvider]] = {}
_PROVIDER_DISPLAY_NAMES: dict[str, str] = {
    "gitlab": "GitLab CI/CD",
    "github": "GitHub Actions",
    "jenkins": "Jenkins",
    "azure_pipelines": "Azure Pipelines",
    "bitbucket": "Bitbucket Pipelines",
    "tekton": "Tekton Pipelines",
    "openshift_pipelines": "OpenShift Pipelines",
    "circleci": "CircleCI",
    "travis": "Travis CI",
    "teamcity": "TeamCity",
    "buildkite": "Buildkite",
    "aws_codepipeline": "AWS CodePipeline",
    "google_cloud_build": "Google Cloud Build",
    "harness": "Harness",
}

_PROVIDER_CATEGORIES: dict[str, str] = {
    "gitlab": "source-integrated",
    "github": "source-integrated",
    "bitbucket": "source-integrated",
    "azure_pipelines": "source-integrated",
    "jenkins": "enterprise-ci",
    "teamcity": "enterprise-ci",
    "circleci": "enterprise-ci",
    "travis": "enterprise-ci",
    "buildkite": "enterprise-ci",
    "tekton": "kubernetes-native",
    "openshift_pipelines": "kubernetes-native",
    "aws_codepipeline": "cloud-native",
    "google_cloud_build": "cloud-native",
    "harness": "enterprise-software-delivery",
}


# ── Lazy imports to avoid circular deps ───────────────────────────────────────
def _import_providers():
    if _PROVIDER_ADAPTERS:
        return
    try:
        from .providers.gitlab import GitLabPipelineProvider

        _PROVIDER_ADAPTERS["gitlab"] = GitLabPipelineProvider
    except ImportError:
        pass
    try:
        from .providers.github import GitHubActionsProvider

        _PROVIDER_ADAPTERS["github"] = GitHubActionsProvider
    except ImportError:
        pass
    try:
        from .providers.jenkins import JenkinsPipelineProvider

        _PROVIDER_ADAPTERS["jenkins"] = JenkinsPipelineProvider
    except ImportError:
        pass
    try:
        from .providers.azure import AzurePipelinesProvider

        _PROVIDER_ADAPTERS["azure_pipelines"] = AzurePipelinesProvider
    except ImportError:
        pass
    try:
        from .providers.bitbucket import BitbucketPipelinesProvider

        _PROVIDER_ADAPTERS["bitbucket"] = BitbucketPipelinesProvider
    except ImportError:
        pass
    try:
        from .providers.tekton import TektonPipelineProvider

        _PROVIDER_ADAPTERS["tekton"] = TektonPipelineProvider
    except ImportError:
        pass
    try:
        from .providers.openshift import OpenShiftPipelinesProvider

        _PROVIDER_ADAPTERS["openshift_pipelines"] = OpenShiftPipelinesProvider
    except ImportError:
        pass
    try:
        from .providers.circleci import CircleCIPipelineProvider

        _PROVIDER_ADAPTERS["circleci"] = CircleCIPipelineProvider
    except ImportError:
        pass
    try:
        from .providers.travis import TravisCIPipelineProvider

        _PROVIDER_ADAPTERS["travis"] = TravisCIPipelineProvider
    except ImportError:
        pass
    try:
        from .providers.teamcity import TeamCityPipelineProvider

        _PROVIDER_ADAPTERS["teamcity"] = TeamCityPipelineProvider
    except ImportError:
        pass
    try:
        from .providers.buildkite import BuildkitePipelineProvider

        _PROVIDER_ADAPTERS["buildkite"] = BuildkitePipelineProvider
    except ImportError:
        pass
    try:
        from .providers.aws_codepipeline import AWSCodePipelineProvider

        _PROVIDER_ADAPTERS["aws_codepipeline"] = AWSCodePipelineProvider
    except ImportError:
        pass
    try:
        from .providers.google_cloud_build import GoogleCloudBuildProvider

        _PROVIDER_ADAPTERS["google_cloud_build"] = GoogleCloudBuildProvider
    except ImportError:
        pass
    try:
        from .providers.harness import HarnessPipelineProvider

        _PROVIDER_ADAPTERS["harness"] = HarnessPipelineProvider
    except ImportError:
        pass


class ProviderCatalog:
    """Catalog of all registered pipeline providers."""

    @staticmethod
    def available_providers() -> list[str]:
        _import_providers()
        return sorted(_PROVIDER_ADAPTERS.keys())

    @staticmethod
    def all_provider_ids() -> set[str]:
        return set(SUPPORTED_PROVIDERS)

    @staticmethod
    def get_provider_class(provider_id: str) -> Type[BasePipelineProvider] | None:
        _import_providers()
        return _PROVIDER_ADAPTERS.get(provider_id)

    @staticmethod
    def get_display_name(provider_id: str) -> str:
        return _PROVIDER_DISPLAY_NAMES.get(provider_id, provider_id)

    @staticmethod
    def get_category(provider_id: str) -> str:
        return _PROVIDER_CATEGORIES.get(provider_id, "other")

    @staticmethod
    def get_capability_matrix(provider_id: str) -> ProviderCapabilities | None:
        cls = ProviderCatalog.get_provider_class(provider_id)
        if cls is None:
            return None
        return cls.capabilities()

    @staticmethod
    def list_by_category() -> dict[str, list[dict[str, Any]]]:
        """Return providers grouped by category for UI display."""
        result: dict[str, list[dict[str, Any]]] = {
            "Source-integrated CI/CD": [],
            "Enterprise CI Systems": [],
            "Kubernetes-native": [],
            "Cloud-native Pipeline Services": [],
            "Enterprise Software Delivery": [],
        }
        for pid in SUPPORTED_PROVIDERS:
            cat = ProviderCatalog.get_category(pid)
            display = ProviderCatalog.get_display_name(pid)
            caps = ProviderCatalog.get_capability_matrix(pid)
            entry = {
                "id": pid,
                "display_name": display,
                "capabilities": caps.model_dump() if caps else {},
            }
            if cat == "source-integrated":
                result["Source-integrated CI/CD"].append(entry)
            elif cat == "enterprise-ci":
                result["Enterprise CI Systems"].append(entry)
            elif cat == "kubernetes-native":
                result["Kubernetes-native"].append(entry)
            elif cat == "cloud-native":
                result["Cloud-native Pipeline Services"].append(entry)
            elif cat == "enterprise-software-delivery":
                result["Enterprise Software Delivery"].append(entry)
        return result

    @staticmethod
    def source_providers() -> list[dict[str, str]]:
        return [
            {"id": "github", "display_name": "GitHub"},
            {"id": "gitlab", "display_name": "GitLab"},
            {"id": "bitbucket", "display_name": "Bitbucket"},
            {"id": "azure_repos", "display_name": "Azure Repos"},
            {"id": "other", "display_name": "Other Git repository"},
        ]
