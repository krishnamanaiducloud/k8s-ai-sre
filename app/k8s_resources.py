"""
Kubernetes resource-quantity parsing & formatting.
==================================================

Canonical helpers for parsing and formatting K8s resource quantities
(CPU, memory, generic). Used across the codebase.

Unit conventions follow the Kubernetes API spec
(`k8s.io/apimachinery/pkg/api/resource/quantity.go`):

    Ki, Mi, Gi, Ti, Pi, Ei   → binary  (1024-based)
    K,  M,  G,  T,  P,  E    → decimal (1000-based)
    m   (lowercase)          → milli (1 / 1_000 — CPU)
    n   (lowercase)          → nano  (1 / 1_000_000_000 — CPU)
    bare number              → base unit (bytes for memory, cores for CPU)

All parsers are defensive: `None`, empty string, the sentinel
`"<unknown>"`, and any malformed input return `0.0` (never raise).

Note: `parse_mem_mib_binary_legacy` treats bare K/M/G as Ki/Mi/Gi
for callers that historically assumed binary semantics. New code should
prefer the spec-correct `parse_mem_bytes` / `parse_mem_mib`.
"""

from __future__ import annotations

from typing import Any, Tuple

# ---------------------------------------------------------------------------
# Suffix tables (ordered longest-first so "Ki" matches before "K")
# ---------------------------------------------------------------------------

# Binary suffixes — K8s spec: Ki = 1024, Mi = 2^20, Gi = 2^30, ...
_BIN_BYTES: Tuple[Tuple[str, int], ...] = (
    ("Ei", 1 << 60),
    ("Pi", 1 << 50),
    ("Ti", 1 << 40),
    ("Gi", 1 << 30),
    ("Mi", 1 << 20),
    ("Ki", 1 << 10),
)

# Decimal suffixes — K8s spec: K = 1000, M = 10^6, G = 10^9, ...
# Lowercase `k` is accepted because some callers (predictive_scaling) used it.
_DEC_BYTES: Tuple[Tuple[str, int], ...] = (
    ("E", 10**18),
    ("P", 10**15),
    ("T", 10**12),
    ("G", 10**9),
    ("M", 10**6),
    ("K", 10**3),
    ("k", 10**3),
)

# Legacy binary-equivalent mapping for K / M / G (and their lowercase k).
# Used by `parse_mem_mib_binary_legacy` to exactly match the historical
# behaviour of `finops._parse_mem` and `predictive_scaling._parse_mem`.
_LEGACY_BIN_BYTES: Tuple[Tuple[str, int], ...] = (
    ("Ei", 1 << 60),
    ("Pi", 1 << 50),
    ("Ti", 1 << 40),
    ("Gi", 1 << 30),
    ("Mi", 1 << 20),
    ("Ki", 1 << 10),
    # Bare suffixes treated as binary (legacy quirk)
    ("T", 1 << 40),
    ("G", 1 << 30),
    ("M", 1 << 20),
    ("K", 1 << 10),
    ("k", 1 << 10),
)


_MIB = 1 << 20  # 1 MiB in bytes


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _coerce(val: Any) -> str:
    """Coerce any input to a trimmed string. Returns '' for None/empty/sentinel."""
    if val is None:
        return ""
    s = str(val).strip()
    if not s or s == "<unknown>":
        return ""
    return s


def _match_suffix(s: str, table) -> float:
    """Iterate suffix table; on match, parse numeric prefix and multiply.

    Returns 0.0 on parse failure. Returns -1.0 as a sentinel when no suffix
    matched (the caller decides how to interpret a bare number).
    """
    for suf, mult in table:
        if s.endswith(suf):
            num_str = s[: -len(suf)]
            try:
                return float(num_str) * mult
            except ValueError:
                return 0.0
    return -1.0


# ---------------------------------------------------------------------------
# Memory parsers
# ---------------------------------------------------------------------------


def parse_mem_bytes(val: Any) -> float:
    """Parse a Kubernetes memory quantity into **bytes** (float).

    Examples:

        parse_mem_bytes("2Gi")        → 2_147_483_648.0   (binary)
        parse_mem_bytes("1024Mi")     → 1_073_741_824.0
        parse_mem_bytes("500M")       → 500_000_000.0     (decimal SI — K8s spec)
        parse_mem_bytes("500Mi")      → 524_288_000.0
        parse_mem_bytes("512")        → 512.0             (bare = bytes)
        parse_mem_bytes(None)         → 0.0
        parse_mem_bytes("<unknown>")  → 0.0
        parse_mem_bytes("garbage")    → 0.0
    """
    s = _coerce(val)
    if not s:
        return 0.0

    # Binary suffixes win (longest first, already ordered)
    v = _match_suffix(s, _BIN_BYTES)
    if v >= 0:
        return v

    # Decimal suffixes
    v = _match_suffix(s, _DEC_BYTES)
    if v >= 0:
        return v

    # Bare numeric = raw bytes (K8s convention)
    try:
        return float(s)
    except ValueError:
        return 0.0


def parse_mem_mib(val: Any) -> float:
    """Parse a Kubernetes memory quantity into **MiB** (float).

    Uses the K8s-spec-correct byte parser underneath, so `1G` is treated as
    decimal (≈ 953.67 MiB), not binary.
    """
    return parse_mem_bytes(val) / _MIB


def parse_mem_mib_binary_legacy(val: Any) -> float:
    """Parse memory → MiB using the **legacy binary-equivalent** convention.

    In this convention every suffix (Ki, Mi, Gi, Ti, K, M, G, T, k) is
    treated as binary: K == Ki (= 1024 bytes), M == Mi (= 2^20 bytes),
    G == Gi (= 2^30 bytes).

    This preserves the exact historical behaviour of
    `finops.py._parse_mem` and `predictive_scaling.py._parse_mem`.
    Bare numbers remain interpreted as bytes (divided by 1 MiB).

    New code should prefer `parse_mem_mib` for K8s-spec-correct behaviour.
    """
    s = _coerce(val)
    if not s:
        return 0.0

    # Suffix table yields bytes; divide to MiB at the end.
    v = _match_suffix(s, _LEGACY_BIN_BYTES)
    if v >= 0:
        return v / _MIB

    try:
        return float(s) / _MIB
    except ValueError:
        return 0.0


# ---------------------------------------------------------------------------
# CPU parsers
# ---------------------------------------------------------------------------


def parse_cpu_millis(val: Any) -> float:
    """Parse a Kubernetes CPU quantity into **millicores** (float).

    Examples:

        parse_cpu_millis("500m")      → 500.0
        parse_cpu_millis("2")         → 2000.0
        parse_cpu_millis("0.5")       → 500.0
        parse_cpu_millis("1000n")     → 0.001        (nanocores)
        parse_cpu_millis(None)        → 0.0
        parse_cpu_millis("<unknown>") → 0.0
    """
    s = _coerce(val)
    if not s:
        return 0.0

    if s.endswith("m"):
        try:
            return float(s[:-1])
        except ValueError:
            return 0.0

    if s.endswith("n"):
        # Nanocores → millicores: 1 nano = 1e-9 core = 1e-6 milli
        try:
            return float(s[:-1]) / 1_000_000.0
        except ValueError:
            return 0.0

    # "u" (micro) appears occasionally in kubectl top output on some versions
    if s.endswith("u"):
        try:
            return float(s[:-1]) / 1_000.0
        except ValueError:
            return 0.0

    try:
        return float(s) * 1000.0
    except ValueError:
        return 0.0


def parse_cpu_cores(val: Any) -> float:
    """Parse a Kubernetes CPU quantity into **cores** (float).

    Examples:

        parse_cpu_cores("500m")  → 0.5
        parse_cpu_cores("2")     → 2.0
        parse_cpu_cores("0.5")   → 0.5
    """
    return parse_cpu_millis(val) / 1000.0


# ---------------------------------------------------------------------------
# Generic resource parser (for `insights_common._parse_resource_qty` parity)
# ---------------------------------------------------------------------------


def parse_resource_qty(val: Any) -> float:
    """Generic Kubernetes resource parser.

    Returns:
      - For inputs ending in "m" (CPU milli-suffix): fractional **cores**.
        e.g. "500m" → 0.5.
      - For inputs ending in "Ki"/"Mi"/"Gi"/"Ti": **bytes** (binary).
        e.g. "2Gi" → 2_147_483_648.
      - For inputs ending in "k"/"M"/"G": **bytes** (decimal SI).
        e.g. "1G" → 1_000_000_000.
      - For bare numbers: float(value).

    This function is intentionally UNIT-AMBIGUOUS — its return value means
    different things depending on the suffix. It exists only as a
    compatibility shim for callers that already know what unit they expect
    per context. New code should use the explicit `parse_cpu_*` /
    `parse_mem_*` helpers.
    """
    s = _coerce(val)
    if not s:
        return 0.0

    if s.endswith("m"):
        try:
            return float(s[:-1]) / 1000.0
        except ValueError:
            return 0.0
    # Binary suffixes (longest-first so "Ki" matches before "K")
    if s.endswith("Ki"):
        try:
            return float(s[:-2]) * 1024.0
        except ValueError:
            return 0.0
    if s.endswith("Mi"):
        try:
            return float(s[:-2]) * 1024.0 * 1024.0
        except ValueError:
            return 0.0
    if s.endswith("Gi"):
        try:
            return float(s[:-2]) * 1024.0 * 1024.0 * 1024.0
        except ValueError:
            return 0.0
    if s.endswith("Ti"):
        try:
            return float(s[:-2]) * 1024.0 * 1024.0 * 1024.0 * 1024.0
        except ValueError:
            return 0.0
    # Decimal SI suffixes (k/M/G → bytes)
    _dec_si = {"k": 1_000, "M": 1_000_000, "G": 1_000_000_000}
    for suf, mult in _dec_si.items():
        if s.endswith(suf):
            try:
                return float(s[:-1]) * mult
            except ValueError:
                return 0.0
    try:
        return float(s)
    except (ValueError, TypeError):
        return 0.0


# ---------------------------------------------------------------------------
# Formatters (inverse of parsers — produce K8s-quantity-style strings)
# ---------------------------------------------------------------------------


def format_cpu_millis(millis: float) -> str:
    """Format a millicore value as a K8s CPU quantity.

    Examples:

        format_cpu_millis(500)    → "500m"
        format_cpu_millis(2000)   → "2"
        format_cpu_millis(1500)   → "1500m"
        format_cpu_millis(0)      → "0"
    """
    try:
        m = float(millis)
    except (ValueError, TypeError):
        return "0"
    if m <= 0:
        return "0"
    # Whole-core values → bare integer
    if m >= 1000 and m % 1000 == 0:
        return str(int(m / 1000))
    # Otherwise → millicore representation
    if m == int(m):
        return f"{int(m)}m"
    return f"{m:.3f}m".rstrip("0").rstrip(".") + "m" if "." in f"{m:.3f}" else f"{m}m"


def format_cpu_cores(cores: float) -> str:
    """Format a core value as a K8s CPU quantity. See `format_cpu_millis`."""
    try:
        return format_cpu_millis(float(cores) * 1000.0)
    except (ValueError, TypeError):
        return "0"


def format_mem_bytes(bytes_: float) -> str:
    """Format a byte count as a K8s memory quantity (binary-preferred).

    Picks the largest binary suffix for which the value is exact;
    falls back to `Mi` with one decimal place.

    Examples:

        format_mem_bytes(2_147_483_648)  → "2Gi"
        format_mem_bytes(536_870_912)    → "512Mi"
        format_mem_bytes(1_500_000_000)  → "1430.5Mi"
    """
    try:
        b = float(bytes_)
    except (ValueError, TypeError):
        return "0"
    if b <= 0:
        return "0"
    for suf, mult in _BIN_BYTES:  # already longest-first
        if b >= mult and b % mult == 0:
            return f"{int(b // mult)}{suf}"
    # Otherwise, approximate as MiB
    mib = b / _MIB
    if mib >= 1:
        return f"{mib:.1f}Mi"
    return f"{int(b)}"


def format_mem_mib(mib: float) -> str:
    """Format a MiB value as a K8s memory quantity. See `format_mem_bytes`."""
    try:
        return format_mem_bytes(float(mib) * _MIB)
    except (ValueError, TypeError):
        return "0"


# ---------------------------------------------------------------------------
# Entity-string helpers
# ---------------------------------------------------------------------------


def parse_entity(entity: str) -> Tuple[str, str, str]:
    """Parse a Kubernetes entity string 'ns/Kind/name' → ('ns', 'Kind', 'name').

    Returns ('', '', '') on None, empty, or malformed input (fewer than 2 slashes).

    Consolidates the identical `_parse_entity` helpers previously duplicated in
    `correlation_v2.py`, `decision_engine.py`, and `rca_bridge.py`.
    """
    if not entity:
        return ("", "", "")
    parts = entity.split("/", 2)
    if len(parts) != 3:
        return ("", "", "")
    return (parts[0], parts[1], parts[2])


# ---------------------------------------------------------------------------
# Time helpers — shared across multiple agent modules
# ---------------------------------------------------------------------------


def now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string.

    Consolidates the identical `_now_iso` one-liners previously duplicated
    in `insights_common.py`, `correlation_v2.py`, and `decision_engine.py`.
    """
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def iso_to_epoch(ts: str) -> float:
    """Convert an ISO-8601 timestamp string to a UNIX epoch float.

    Returns 0.0 on None, empty, or malformed input (never raises).
    Consolidates the identical `_iso_to_epoch` helpers previously duplicated
    in `decision_engine.py` and `node_storage_rca.py`.
    """
    if not ts:
        return 0.0
    try:
        from datetime import datetime

        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


# ---------------------------------------------------------------------------
# Public module surface (for `from k8s_resources import *` safety)
# ---------------------------------------------------------------------------

__all__ = [
    # Memory
    "parse_mem_bytes",
    "parse_mem_mib",
    "parse_mem_mib_binary_legacy",
    # CPU
    "parse_cpu_millis",
    "parse_cpu_cores",
    # Generic
    "parse_resource_qty",
    # Entity
    "parse_entity",
    # Formatters
    "format_cpu_millis",
    "format_cpu_cores",
    "format_mem_bytes",
    "format_mem_mib",
    # Time helpers
    "now_iso",
    "iso_to_epoch",
]
