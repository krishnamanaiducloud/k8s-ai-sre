#!/usr/bin/env python3
"""Semantic guardrail tests for exact-answer chat behavior."""

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"
sys.path.insert(0, str(APP))

import agent  # noqa: E402
import semantic_answer  # noqa: E402


def assert_contains(text: str, needle: str) -> None:
    if needle not in text:
        raise AssertionError(f"expected {needle!r} in answer:\n{text}")


def assert_not_startswith(text: str, prefix: str) -> None:
    if text.strip().lower().startswith(prefix.lower()):
        raise AssertionError(f"answer unexpectedly starts with {prefix!r}:\n{text}")


def test_dockerfile_definition() -> None:
    answer = agent.answer_generic("What is Dockerfile?")
    assert_contains(answer, "A Dockerfile is")
    assert_contains(answer, "build a Docker image")
    assert_contains(answer, "FROM")
    assert_contains(answer, "Docker vs Dockerfile vs image vs container")
    assert_contains(answer, "Docker is the platform")
    assert_contains(answer, "Evidence source:")
    assert_contains(answer, "Confidence:")
    assert_contains(answer, "Data mode:")
    assert_not_startswith(answer, "Docker is")

    valid, reason = semantic_answer.validate_definition_answer("What is Dockerfile?", answer)
    if not valid:
        raise AssertionError(f"Dockerfile deterministic answer failed validation: {reason}\n{answer}")


def test_parent_concept_drift_is_rejected() -> None:
    wrong = "Docker is an open-source platform for building, shipping, and running applications in containers."
    valid, reason = semantic_answer.validate_definition_answer("What is Dockerfile?", wrong)
    if valid:
        raise AssertionError("semantic validator accepted a parent-concept Docker answer for Dockerfile")
    if "define" not in reason and "drift" not in reason:
        raise AssertionError(f"unexpected drift reason: {reason}")


def test_kubernetes_definition_does_not_shift_to_parent() -> None:
    answer = agent.answer_generic("What is Kubernetes Deployment?")
    assert_contains(answer, "A Kubernetes Deployment is")
    assert_not_startswith(answer, "Kubernetes is")

    valid, reason = semantic_answer.validate_definition_answer("What is Kubernetes Deployment?", answer)
    if not valid:
        raise AssertionError(f"Deployment answer failed validation: {reason}\n{answer}")


def main() -> int:
    test_dockerfile_definition()
    test_parent_concept_drift_is_rejected()
    test_kubernetes_definition_does_not_shift_to_parent()
    print("semantic tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
