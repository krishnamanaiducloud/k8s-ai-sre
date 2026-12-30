"""Optional RCA metadata for legacy chat/generate response shapes.

The primary structured contract lives in response_envelope.py and is returned
by /api/analyze. This helper lets compatibility endpoints attach the same RCA
shape only when a caller explicitly requests it.
"""

from __future__ import annotations

from typing import Any

from response_envelope import build_response


def build_rca_metadata(
    content: str,
    *,
    intent: str = "generic",
    intent_meta: dict[str, Any] | None = None,
    facts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build additive metadata from existing analyzer markdown.

    The returned object intentionally excludes the raw `content` field so it can
    be attached beside legacy response payloads without duplicating the answer.
    """
    payload = build_response(
        content,
        intent=intent,
        intent_meta=intent_meta,
        facts=facts,
    ).to_dict()

    # Envelope uses str-backed enums; legacy callers expect plain string values.
    response_type = payload.get("response_type", "generic")
    response_type_value = getattr(response_type, "value", response_type)
    if response_type_value == "informational":
        response_type_value = "generic"

    # Only attach the RCA structure for actual root-cause analysis responses.
    rca = payload.get("rca", {})
    if response_type_value != "rca":
        rca = {}

    return {
        "response_type": response_type_value,
        "intent": payload.get("intent", intent),
        "confidence": payload.get("confidence", 0.0),
        "severity": payload.get("severity", "info"),
        "summary": payload.get("summary", ""),
        "affected_entities": payload.get("affected_entities", []),
        "actions": payload.get("actions", []),
        "evidence": payload.get("evidence", []),
        "causal_chain": payload.get("causal_chain", []),
        "rca": rca,
    }
