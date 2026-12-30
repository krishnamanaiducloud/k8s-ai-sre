"""Base adapter interface for all Pipeline Factory providers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from .models import (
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


class BasePipelineProvider(ABC):
    """Abstract base class that every provider adapter must implement."""

    PROVIDER_ID: str = ""
    DISPLAY_NAME: str = ""

    def __init__(self, context: PipelineContext | None = None):
        self.context = context or PipelineContext(
            source_provider="unknown",
            pipeline_provider=self.PROVIDER_ID,
            repository="",
        )

    @classmethod
    @abstractmethod
    def capabilities(cls) -> ProviderCapabilities:
        """Return the truthful capability matrix for this provider."""
        ...

    @abstractmethod
    def inspect_repository(self, repo_url: str) -> dict[str, Any]:
        """Inspect a repository for existing pipeline files and configurations."""
        ...

    @abstractmethod
    def detect_existing_pipelines(self, repo_url: str) -> list[dict[str, Any]]:
        """Detect existing pipeline files in the repository."""
        ...

    @abstractmethod
    def render(self, spec: PipelineSpecification) -> dict[str, str]:
        """Render provider-native pipeline output.

        Returns a dict mapping file paths to content.
        """
        ...

    def render_thin(self, spec: PipelineSpecification) -> dict[str, str]:
        """Render thin entrypoint + reusable template files.

        When use_thin_entrypoint is enabled in context, providers should
        generate a minimal entry file that references a reusable, versioned
        implementation. Returns a dict mapping file paths to content.

        Default implementation falls back to render() for providers that
        have not implemented thin entrypoint yet.
        """
        return self.render(spec)

    @abstractmethod
    def extract_placeholders(self, rendered: dict[str, str]) -> list[PlaceholderValue]:
        """Extract unresolved placeholders from rendered output."""
        ...

    @abstractmethod
    def validate(self, rendered: dict[str, str]) -> ValidationResult:
        """Validate rendered pipeline output."""
        ...

    def validate_offline(self, rendered: dict[str, str]) -> ValidationResult:
        """Offline structural validation. Override if provider has specific needs."""
        return self.validate(rendered)

    def validate_with_api(self, rendered: dict[str, str]) -> ValidationResult:
        """Provider API validation when credentials are available."""
        result = self.validate_offline(rendered)
        result.level = "provider_api"
        result.provider_reachable = False
        result.provider_validation_performed = False
        result.notes.append("API validation not configured for this provider.")
        return result

    @abstractmethod
    def generate_change_request(
        self,
        rendered: dict[str, str],
        source_provider: str,
        repo_url: str,
        branch: str = "main",
        title: str = "Add generated pipeline",
        description: str = "",
    ) -> ChangeRequestResult:
        """Generate a change request through the source provider."""
        ...

    @abstractmethod
    def trigger(self, pipeline_ref: str, variables: dict[str, str] | None = None) -> TriggerResult:
        """Trigger a pipeline run."""
        ...

    @abstractmethod
    def monitor(self, run_id: str) -> MonitorResult:
        """Monitor a pipeline run."""
        ...

    @abstractmethod
    def cancel(self, run_id: str) -> dict[str, Any]:
        """Cancel a pipeline run."""
        ...

    @abstractmethod
    def get_logs(self, run_id: str, job_id: str | None = None) -> str:
        """Retrieve logs for a run or specific job."""
        ...

    @abstractmethod
    def analyze_failure(self, run_id: str) -> dict[str, Any]:
        """Analyze a failed run and propose repairs."""
        ...

    @abstractmethod
    def get_reusable_components(self) -> list[dict[str, Any]]:
        """Return available reusable components (templates, orbs, tasks, etc)."""
        ...

    @abstractmethod
    def map_concept(self, concept: str) -> dict[str, Any]:
        """Map a provider-neutral concept to provider-native terminology."""
        ...

    def _not_implemented(self, feature: str) -> dict[str, Any]:
        """Return a standardized not-implemented response."""
        return {
            "success": False,
            "feature": feature,
            "error": f"{feature} is not implemented for {self.PROVIDER_ID}",
            "capability_warning": f"{self.PROVIDER_ID} does not support {feature}",
            "provider": self.PROVIDER_ID,
        }

    def _warn_unsupported(self, feature: str, mapping: str | None = None) -> str:
        """Generate a capability warning for an unsupported feature."""
        msg = f"{self.PROVIDER_ID} does not natively support '{feature}'"
        if mapping:
            msg += f"; mapped to closest equivalent: {mapping}"
        return msg
