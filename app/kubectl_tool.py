import json
import os
import shlex
import subprocess
import sys
from typing import Any, Dict, List, Optional, Union

_MAX_OUTPUT = int(os.getenv("K8S_AI_MAX_OUTPUT", "50000"))  # chars, not bytes

# Platform detection - pick the right shell at startup.
# Linux/macOS/pod: /bin/sh directly.
# Windows: WSL preferred, cmd.exe fallback (pipelines won't work without WSL).
# FIXME: the cmd.exe fallback is pretty fragile for anything beyond simple kubectl.

_IS_WINDOWS = sys.platform == "win32"

if _IS_WINDOWS:
    # Check whether WSL is available at startup (fast probe)
    try:
        _wsl_probe = subprocess.run(["wsl", "echo", "ok"], capture_output=True, text=True, timeout=5)
        _USE_WSL = _wsl_probe.returncode == 0 and "ok" in _wsl_probe.stdout
    except Exception:
        _USE_WSL = False
else:
    _USE_WSL = False


def _shell_args(cmd: str):
    """Return the argv list and any extra kwargs for subprocess.run."""
    if not _IS_WINDOWS:
        return ["/bin/sh", "-c", cmd], {}
    if _USE_WSL:
        return ["wsl", "-e", "/bin/sh", "-c", cmd], {}
    # Last-resort Windows fallback — only works for simple kubectl commands
    return cmd, {"shell": True}


def shquote(value):
    return shlex.quote(str(value))


_POSIX_NULL_REDIRECTS = (
    " 2>/dev/null",
    " 2> /dev/null",
    " &>/dev/null",
    " &> /dev/null",
    " >/dev/null",
    " > /dev/null",
)


def _strip_posix_null_redirects(cmd: str) -> str:
    """Drop POSIX 'silence stderr/stdout' redirects from a command string.

    subprocess.run(capture_output=True) already captures stderr separately and
    the error formatter only emits it on non-zero exit, so these redirects are
    a no-op on Linux/WSL. On Windows native (cmd.exe) /dev/null is interpreted
    as a literal path that doesn't exist — every kubectl command containing
    "2>/dev/null" therefore fails with EXIT_CODE 1 before kubectl even runs.
    Stripping them universally is safe and fixes ~100 commands across the app.
    """
    if "/dev/null" not in cmd:
        return cmd
    out = cmd
    for token in _POSIX_NULL_REDIRECTS:
        out = out.replace(token, "")
    return out


_KUBECTL_VERBS = (
    "alpha",
    "annotate",
    "api-resources",
    "api-versions",
    "apply",
    "attach",
    "auth",
    "autoscale",
    "certificate",
    "cluster-info",
    "completion",
    "config",
    "cordon",
    "cp",
    "create",
    "debug",
    "delete",
    "describe",
    "diff",
    "drain",
    "edit",
    "events",
    "exec",
    "explain",
    "expose",
    "get",
    "kustomize",
    "label",
    "logs",
    "patch",
    "plugin",
    "port-forward",
    "proxy",
    "replace",
    "rollout",
    "run",
    "scale",
    "set",
    "taint",
    "top",
    "uncordon",
    "version",
    "wait",
)


def _maybe_prefix_kubectl(cmd: str) -> str:
    """Let legacy helpers pass "get pods -o json" as shorthand for kubectl.

    Several visualization modules predate the `run_json` wrapper and call
    `run("get nodes -o json")` directly. Prefix only when the command starts
    with a kubectl subcommand so ordinary shell commands still run unchanged.
    """
    s = str(cmd or "").lstrip()
    if not s or s.startswith("kubectl "):
        return cmd
    first = s.split(None, 1)[0]
    if first in _KUBECTL_VERBS:
        return "kubectl " + s
    return cmd


def run(cmd, timeout=120, max_output=None):
    """Run a shell command and return its stdout (or a formatted error block).

    max_output:
        None      → use default cap (K8S_AI_MAX_OUTPUT env, default 50000 chars).
                    Intended for LLM-consumed output where context must be bounded.
        0 or < 0  → no truncation. Required for callers that json.loads() the
                    result, because large kubectl outputs (e.g. CRDs with huge
                    OpenAPI schemas like Prometheus Operator) otherwise get cut
                    mid-JSON and fail to parse.
        int > 0   → truncate stdout to that many characters.
    """
    limit = _MAX_OUTPUT if max_output is None else max_output
    should_truncate = limit and limit > 0
    cmd = _maybe_prefix_kubectl(str(cmd))
    # Strip POSIX-only "silence" redirects so the same commands work on Windows
    # native cmd.exe (where /dev/null is a non-existent path and would error).
    cmd = _strip_posix_null_redirects(cmd)
    try:
        args, extra = _shell_args(cmd)
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            # Force UTF-8 decoding. Windows defaults to cp1252 with text=True,
            # which can fail on non-ASCII bytes in large kubectl outputs (CRD
            # schemas often contain em-dashes / smart quotes), causing silent
            # data loss after the catch-all except below.
            encoding="utf-8",
            errors="replace",
            **extra,
        )

        stdout = (result.stdout or "").strip()
        stderr = (result.stderr or "").strip()

        if result.returncode != 0:
            if should_truncate and len(stderr) > limit:
                stderr = stderr[:limit] + "\n... [truncated]"
            if should_truncate and len(stdout) > limit:
                stdout = stdout[:limit] + "\n... [truncated]"
            return (
                f"COMMAND: {cmd}\n"
                f"EXIT_CODE: {result.returncode}\n"
                f"STDERR:\n{stderr if stderr else '(none)'}\n"
                f"STDOUT:\n{stdout if stdout else '(none)'}"
            )

        if not stdout:
            return "(no output)"
        if should_truncate and len(stdout) > limit:
            stdout = stdout[:limit] + f"\n... [truncated — output exceeded {limit} chars]"
        return stdout

    except subprocess.TimeoutExpired:
        return f"COMMAND: {cmd}\nERROR: command timed out after {timeout} seconds"

    except Exception as e:
        return f"COMMAND: {cmd}\nERROR: {str(e)}"


# ---------------------------------------------------------------------------
# Convenience wrappers consolidating the duplicated `_kubectl_json` /
# `_kubectl_text` helpers that previously lived in ~17 modules.
#
# These are additive — the existing `run()` function above is unchanged and
# remains the single source of truth for shell selection, WSL handling,
# UTF-8 forcing, and POSIX null-redirect stripping.
#
# Design notes:
#   - Accept either `List[str]` (args-list convention, e.g. ['get','pods','-A'])
#     or `str` (command-string convention, e.g. 'get pods -A' or
#     'kubectl get pods -A'). This covers both historical call styles.
#   - `run_json` auto-appends `-o json` unless the caller already requested
#     JSON output (in any spelling). This matches the two historical
#     conventions: some callers added `-o json` themselves, others expected
#     the wrapper to add it. Detecting the flag covers both.
#   - `run_json` passes `max_output=0` to `run()` so large CRD JSON responses
#     aren't truncated mid-document (which would make `json.loads` fail).
#   - All failure modes (non-zero exit, timeout, malformed JSON, empty
#     output, caller-supplied empty args) return `None` for `run_json` /
#     empty string for `run_text`. They never raise.
# ---------------------------------------------------------------------------


def _build_cmd(args: Union[List[str], str]) -> str:
    """Normalise an args-list or command-string into a kubectl command string.

    Accepts:
      - ['get', 'pods', '-A']          → "kubectl get pods -A"
      - 'get pods -A'                  → "kubectl get pods -A"
      - 'kubectl get pods -A'          → "kubectl get pods -A" (unchanged)
    """
    if isinstance(args, (list, tuple)):
        return "kubectl " + " ".join(shquote(str(a)) for a in args)
    s = str(args).strip()
    if not s:
        return "kubectl"
    if s.startswith("kubectl"):
        return s
    return "kubectl " + s


def _has_json_flag(cmd: str) -> bool:
    """Check whether a kubectl command string already requests JSON output."""
    return "-o json" in cmd or "-o=json" in cmd or "--output=json" in cmd or "--output json" in cmd or "-ojson" in cmd


def run_json(
    args: Union[List[str], str],
    timeout: int = 30,
) -> Optional[Dict[str, Any]]:
    """Run a kubectl command expecting JSON output; return parsed dict or None.

    Behaviour:
      - Accepts args-list or command-string (see `_build_cmd`).
      - If the caller did not already specify JSON output, `-o json` is
        appended automatically.
      - Uses `run(..., max_output=0)` to disable truncation (JSON must be
        complete to parse).
      - Returns `None` on: empty output, non-zero exit, timeout, JSON
        parse failure. Never raises.

    Examples:

        run_json(["get", "pods", "-A"])
        run_json(["get", "nodes", "-o", "json"])           # already JSON
        run_json("get pods -A")
        run_json("kubectl get deployments --all-namespaces -o json")
    """
    cmd = _build_cmd(args)
    if not _has_json_flag(cmd):
        cmd = cmd + " -o json"

    raw = run(cmd, timeout=timeout, max_output=0)
    if not raw:
        return None
    # `run()` returns formatted error blocks starting with "COMMAND:" on failure
    if raw.startswith("COMMAND:"):
        return None
    if raw == "(no output)":
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError, TypeError):
        return None


def run_text(
    args: Union[List[str], str],
    timeout: int = 15,
    max_output: Optional[int] = None,
) -> str:
    """Run a kubectl command; return raw stdout, or empty string on failure.

    Behaviour:
      - Accepts args-list or command-string (see `_build_cmd`).
      - Does NOT append `-o json` (use `run_json` for that).
      - Returns `""` on: empty output, non-zero exit, timeout. Never raises.
      - `max_output` is forwarded to `run()`: pass `0` for no truncation,
        `None` (default) for the module default, or a positive int for an
        explicit cap.

    Typical use: `kubectl top`, `kubectl describe`, `kubectl get ... -o wide`,
    or any command whose output you want as plain text.
    """
    cmd = _build_cmd(args)
    raw = run(cmd, timeout=timeout, max_output=max_output)
    if not raw:
        return ""
    if raw.startswith("COMMAND:"):
        return ""
    if raw == "(no output)":
        return ""
    return raw
