"""Platform Blueprint Studio package.

This package is intentionally self-contained and deterministic. Ollama may
interpret prompts and provide advisory text, but all canonical architecture
models and rendered diagrams are produced by local code.
"""

from .backend.studio import (
    compare_architectures,
    estimate_cost,
    generate_blueprint,
    get_catalog,
    render_architecture,
    reverse_engineer,
    tool_info,
    validate_architecture,
)

__all__ = [
    "compare_architectures",
    "estimate_cost",
    "generate_blueprint",
    "get_catalog",
    "render_architecture",
    "reverse_engineer",
    "tool_info",
    "validate_architecture",
]
