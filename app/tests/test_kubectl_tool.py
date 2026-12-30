"""
test_kubectl_tool.py — Tests for the `run_json` / `run_text` wrappers
in `kubectl_tool`.

Goals:
  - Lock down auto-`-o json` injection (only when missing).
  - Lock down failure-mode contracts: `None` for run_json, `""` for run_text.
  - Verify args-list AND command-string acceptance.
  - Verify the existing `run()` function contract is stable.
  - All tests use a monkey-patched `kubectl_tool.run` so they don't shell
    out and don't require a live cluster — they're hermetic and fast.

Run with:
    python -m pytest tests/test_kubectl_tool.py -v   # if pytest installed
    python tests/test_kubectl_tool.py                # standalone fallback
"""

from __future__ import annotations

import json
import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except Exception:
    pass

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import kubectl_tool


#
# Mock infrastructure: capture every call to `run()` without shelling out.
#
class _MockRun:
    """Replaces `kubectl_tool.run` for the duration of a test.

    Records every call as `self.calls = [(cmd, timeout, max_output), ...]`
    and returns the value supplied by `set_return(...)`.
    """

    def __init__(self):
        self.calls = []
        self._next_return = "(no output)"

    def set_return(self, value):
        self._next_return = value

    def __call__(self, cmd, timeout=120, max_output=None):
        self.calls.append((cmd, timeout, max_output))
        return self._next_return


class _patch_run:
    """Context manager that patches `kubectl_tool.run` with a `_MockRun`."""

    def __init__(self):
        self.mock = _MockRun()
        self._original = None

    def __enter__(self):
        self._original = kubectl_tool.run
        kubectl_tool.run = self.mock  # type: ignore[assignment]
        return self.mock

    def __exit__(self, *exc):
        kubectl_tool.run = self._original  # type: ignore[assignment]
        return False


#
# _build_cmd
#
def test_build_cmd_args_list():
    assert kubectl_tool._build_cmd(["get", "pods", "-A"]) == "kubectl get pods -A"


def test_build_cmd_args_list_quotes_special_chars():
    # shquote should wrap items containing spaces or shell metachars.
    # shlex.quote wraps the WHOLE argument (e.g. `'app=my app'`), not just
    # the part with the space, so we assert the whole-arg quoted form.
    out = kubectl_tool._build_cmd(["get", "pods", "-l", "app=my app"])
    assert "'app=my app'" in out or '"app=my app"' in out, f"unexpected build_cmd output: {out!r}"


def test_build_cmd_string_without_kubectl_prefix():
    assert kubectl_tool._build_cmd("get pods -A") == "kubectl get pods -A"


def test_build_cmd_string_with_kubectl_prefix_unchanged():
    assert kubectl_tool._build_cmd("kubectl get pods -A") == "kubectl get pods -A"


def test_build_cmd_empty_string():
    assert kubectl_tool._build_cmd("") == "kubectl"


def test_build_cmd_string_strips_whitespace():
    assert kubectl_tool._build_cmd("   get pods   ") == "kubectl get pods"


#
# _has_json_flag
#
def test_has_json_flag_dash_o_json():
    assert kubectl_tool._has_json_flag("kubectl get pods -o json")


def test_has_json_flag_dash_o_equals_json():
    assert kubectl_tool._has_json_flag("kubectl get pods -o=json")


def test_has_json_flag_dash_ojson():
    assert kubectl_tool._has_json_flag("kubectl get pods -ojson")


def test_has_json_flag_long_form():
    assert kubectl_tool._has_json_flag("kubectl get pods --output=json")
    assert kubectl_tool._has_json_flag("kubectl get pods --output json")


def test_has_json_flag_negative():
    assert not kubectl_tool._has_json_flag("kubectl get pods")
    assert not kubectl_tool._has_json_flag("kubectl get pods -o yaml")
    assert not kubectl_tool._has_json_flag("kubectl get pods -o wide")


#
# run_json — happy path
#
def test_run_json_returns_parsed_dict():
    payload = {"items": [{"metadata": {"name": "p1"}}]}
    with _patch_run() as m:
        m.set_return(json.dumps(payload))
        result = kubectl_tool.run_json(["get", "pods", "-A"])
    assert result == payload


def test_run_json_auto_appends_o_json_when_missing():
    with _patch_run() as m:
        m.set_return("{}")
        kubectl_tool.run_json(["get", "pods", "-A"])
    cmd = m.calls[0][0]
    assert cmd.endswith("-o json"), f"expected '-o json' suffix, got {cmd!r}"


def test_run_json_does_not_double_append_o_json():
    with _patch_run() as m:
        m.set_return("{}")
        kubectl_tool.run_json(["get", "pods", "-A", "-o", "json"])
    cmd = m.calls[0][0]
    # exactly ONE occurrence of "-o json" (or its alternate spellings)
    occurrences = cmd.count("-o json") + cmd.count("-o=json") + cmd.count("-ojson")
    assert occurrences == 1, f"expected 1 json flag, got {occurrences} in {cmd!r}"


def test_run_json_passes_max_output_zero_for_full_payloads():
    """JSON callers MUST get untruncated output or `json.loads` could fail
    on truncated CRD payloads."""
    with _patch_run() as m:
        m.set_return("{}")
        kubectl_tool.run_json(["get", "pods"])
    _cmd, _timeout, max_out = m.calls[0]
    assert max_out == 0, f"run_json must pass max_output=0, got {max_out}"


def test_run_json_forwards_timeout():
    with _patch_run() as m:
        m.set_return("{}")
        kubectl_tool.run_json(["get", "pods"], timeout=45)
    _cmd, timeout, _max = m.calls[0]
    assert timeout == 45


def test_run_json_accepts_command_string():
    with _patch_run() as m:
        m.set_return('{"kind": "List"}')
        result = kubectl_tool.run_json("get nodes")
    assert result == {"kind": "List"}


def test_run_json_accepts_kubectl_prefixed_string():
    with _patch_run() as m:
        m.set_return("{}")
        kubectl_tool.run_json("kubectl get pods -A -o json")
    cmd = m.calls[0][0]
    # Should not have appended a duplicate `-o json`
    assert cmd.count("-o json") == 1


#
# run_json — failure modes
#
def test_run_json_returns_none_on_empty_output():
    with _patch_run() as m:
        m.set_return("")
        assert kubectl_tool.run_json(["get", "pods"]) is None


def test_run_json_returns_none_on_no_output_sentinel():
    with _patch_run() as m:
        m.set_return("(no output)")
        assert kubectl_tool.run_json(["get", "pods"]) is None


def test_run_json_returns_none_on_command_error_block():
    with _patch_run() as m:
        m.set_return("COMMAND: kubectl get pods\nEXIT_CODE: 1\nSTDERR:\nfoo")
        assert kubectl_tool.run_json(["get", "pods"]) is None


def test_run_json_returns_none_on_malformed_json():
    with _patch_run() as m:
        m.set_return("{not valid json")
        assert kubectl_tool.run_json(["get", "pods"]) is None


def test_run_json_returns_none_on_timeout_block():
    with _patch_run() as m:
        m.set_return("COMMAND: kubectl get pods\nERROR: command timed out after 30 seconds")
        assert kubectl_tool.run_json(["get", "pods"]) is None


def test_run_json_does_not_raise_on_any_input():
    """Should never raise — only return None on failure."""
    with _patch_run() as m:
        for mock_value in ["", None, "garbage", "[1, 2", "(no output)"]:
            m.set_return(mock_value)
            try:
                result = kubectl_tool.run_json(["get", "pods"])
                assert result is None or isinstance(result, (dict, list))
            except Exception as e:
                raise AssertionError(f"run_json raised on {mock_value!r}: {e}")


def test_run_json_parses_json_array():
    with _patch_run() as m:
        m.set_return('[{"a": 1}, {"a": 2}]')
        result = kubectl_tool.run_json(["get", "pods"])
    # `json.loads` on an array gives a list — our type hint says Dict but
    # the parser returns whatever JSON shape it gets. Important: it must
    # not raise.
    assert result == [{"a": 1}, {"a": 2}]


#
# run_text — happy path
#
def test_run_text_returns_raw_stdout():
    with _patch_run() as m:
        m.set_return("node1   100m   500Mi\nnode2   200m   1Gi")
        result = kubectl_tool.run_text(["top", "nodes", "--no-headers"])
    assert result == "node1   100m   500Mi\nnode2   200m   1Gi"


def test_run_text_does_not_append_o_json():
    with _patch_run() as m:
        m.set_return("foo")
        kubectl_tool.run_text(["top", "pods"])
    cmd = m.calls[0][0]
    assert "-o json" not in cmd
    assert "json" not in cmd


def test_run_text_forwards_timeout_and_max_output():
    with _patch_run() as m:
        m.set_return("ok")
        kubectl_tool.run_text(["top", "pods"], timeout=45, max_output=0)
    _cmd, timeout, max_out = m.calls[0]
    assert timeout == 45
    assert max_out == 0


def test_run_text_default_max_output_is_none():
    """When caller doesn't specify max_output, run_text should pass None
    so kubectl_tool.run uses its module-default cap."""
    with _patch_run() as m:
        m.set_return("ok")
        kubectl_tool.run_text(["top", "pods"])
    _cmd, _timeout, max_out = m.calls[0]
    assert max_out is None


#
# run_text — failure modes
#
def test_run_text_returns_empty_on_empty_output():
    with _patch_run() as m:
        m.set_return("")
        assert kubectl_tool.run_text(["top", "pods"]) == ""


def test_run_text_returns_empty_on_no_output_sentinel():
    with _patch_run() as m:
        m.set_return("(no output)")
        assert kubectl_tool.run_text(["top", "pods"]) == ""


def test_run_text_returns_empty_on_error_block():
    with _patch_run() as m:
        m.set_return("COMMAND: kubectl top pods\nEXIT_CODE: 1\nSTDERR:\nno metrics")
        assert kubectl_tool.run_text(["top", "pods"]) == ""


def test_run_text_does_not_raise_on_any_input():
    with _patch_run() as m:
        for mock_value in ["", "(no output)", "COMMAND: kubectl get pods\nERROR: x"]:
            m.set_return(mock_value)
            try:
                result = kubectl_tool.run_text(["top", "pods"])
                assert isinstance(result, str)
            except Exception as e:
                raise AssertionError(f"run_text raised on {mock_value!r}: {e}")


#
# Existing `run()` is unchanged — callers that import it directly still work
#
def test_run_function_still_callable_and_signature_intact():
    import inspect

    sig = inspect.signature(kubectl_tool.run)
    params = list(sig.parameters)
    # Existing positional+keyword params: cmd, timeout, max_output
    assert params == ["cmd", "timeout", "max_output"], f"run() signature changed: {params}"


def test_run_function_returns_string_for_simple_local_command():
    """Smoke test: `kubectl_tool.run` itself still works end-to-end with a
    cheap local command. We use `echo hello` (cross-platform via the same
    shell-args resolver `run` already uses)."""
    out = kubectl_tool.run("echo hello", timeout=5)
    # WSL/sh both produce "hello"; cmd.exe also outputs "hello"
    assert "hello" in out, f"unexpected output from echo: {out!r}"


#
# Migrated callers still work after the refactor (smoke)
#
def test_capacity_forecast_kubectl_helpers_delegate():
    """capacity_forecast._kubectl_json / _kubectl_text must still call
    through and return their documented contract: None / ''."""
    import capacity_forecast

    with _patch_run() as m:
        m.set_return("(no output)")
        assert capacity_forecast._kubectl_json(["get", "pods"]) is None
        assert capacity_forecast._kubectl_text(["top", "pods"]) == ""


def test_predictive_scaling_kubectl_json_delegate():
    import predictive_scaling

    with _patch_run() as m:
        m.set_return('{"items": []}')
        result = predictive_scaling._kubectl_json("kubectl get deployments -A -o json")
    assert result == {"items": []}


def test_insights_common_kubectl_json_returns_empty_dict_on_failure():
    """Per the documented contract, insights_common._kubectl_json returns
    `{}` (NOT None) on any failure — many features depend on this."""
    import insights_common

    with _patch_run() as m:
        m.set_return("(no output)")
        result = insights_common._kubectl_json(["get", "pods"])
    assert result == {}, f"expected {{}}, got {result!r}"


def test_insights_common_kubectl_text_returns_empty_on_failure():
    import insights_common

    with _patch_run() as m:
        m.set_return("(no output)")
        result = insights_common._kubectl_text(["top", "pods"])
    assert result == "", f"expected '', got {result!r}"


def test_insights_common_kubectl_text_passes_max_output_zero():
    """Critical: insights_common's `_kubectl_text` must NOT truncate output,
    because `kubectl top` consumers iterate every line."""
    import insights_common

    with _patch_run() as m:
        m.set_return("ok")
        insights_common._kubectl_text(["top", "pods"])
    _cmd, _timeout, max_out = m.calls[0]
    assert max_out == 0, f"insights_common._kubectl_text must pass max_output=0, got {max_out}"


#
# Standalone runner
#
def _run_all():
    tests = [
        ("_build_cmd args list", test_build_cmd_args_list),
        ("_build_cmd quotes special", test_build_cmd_args_list_quotes_special_chars),
        ("_build_cmd plain string", test_build_cmd_string_without_kubectl_prefix),
        ("_build_cmd kubectl-prefixed", test_build_cmd_string_with_kubectl_prefix_unchanged),
        ("_build_cmd empty string", test_build_cmd_empty_string),
        ("_build_cmd strips whitespace", test_build_cmd_string_strips_whitespace),
        ("_has_json_flag '-o json'", test_has_json_flag_dash_o_json),
        ("_has_json_flag '-o=json'", test_has_json_flag_dash_o_equals_json),
        ("_has_json_flag '-ojson'", test_has_json_flag_dash_ojson),
        ("_has_json_flag long-form", test_has_json_flag_long_form),
        ("_has_json_flag negative cases", test_has_json_flag_negative),
        ("run_json returns parsed dict", test_run_json_returns_parsed_dict),
        ("run_json auto-appends -o json", test_run_json_auto_appends_o_json_when_missing),
        ("run_json no double -o json", test_run_json_does_not_double_append_o_json),
        ("run_json passes max_output=0", test_run_json_passes_max_output_zero_for_full_payloads),
        ("run_json forwards timeout", test_run_json_forwards_timeout),
        ("run_json accepts command string", test_run_json_accepts_command_string),
        ("run_json accepts kubectl-prefix", test_run_json_accepts_kubectl_prefixed_string),
        ("run_json None on empty output", test_run_json_returns_none_on_empty_output),
        ("run_json None on '(no output)'", test_run_json_returns_none_on_no_output_sentinel),
        ("run_json None on COMMAND error", test_run_json_returns_none_on_command_error_block),
        ("run_json None on bad JSON", test_run_json_returns_none_on_malformed_json),
        ("run_json None on timeout block", test_run_json_returns_none_on_timeout_block),
        ("run_json never raises", test_run_json_does_not_raise_on_any_input),
        ("run_json parses array", test_run_json_parses_json_array),
        ("run_text returns raw stdout", test_run_text_returns_raw_stdout),
        ("run_text does not append json", test_run_text_does_not_append_o_json),
        ("run_text forwards timeout/max", test_run_text_forwards_timeout_and_max_output),
        ("run_text default max=None", test_run_text_default_max_output_is_none),
        ("run_text empty on empty", test_run_text_returns_empty_on_empty_output),
        ("run_text empty on '(no output)'", test_run_text_returns_empty_on_no_output_sentinel),
        ("run_text empty on error block", test_run_text_returns_empty_on_error_block),
        ("run_text never raises", test_run_text_does_not_raise_on_any_input),
        ("run() signature unchanged", test_run_function_still_callable_and_signature_intact),
        ("run() simple echo works", test_run_function_returns_string_for_simple_local_command),
        ("capacity_forecast delegates", test_capacity_forecast_kubectl_helpers_delegate),
        ("predictive_scaling delegates", test_predictive_scaling_kubectl_json_delegate),
        ("insights_common json returns {}", test_insights_common_kubectl_json_returns_empty_dict_on_failure),
        ("insights_common text returns ''", test_insights_common_kubectl_text_returns_empty_on_failure),
        ("insights_common text max=0", test_insights_common_kubectl_text_passes_max_output_zero),
    ]
    passed = failed = 0
    for label, fn in tests:
        try:
            fn()
            print(f"  PASS  {label}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {label}\n        {e}")
            failed += 1
        except Exception as e:
            print(f"  ERROR {label}\n        {type(e).__name__}: {e}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(_run_all())
