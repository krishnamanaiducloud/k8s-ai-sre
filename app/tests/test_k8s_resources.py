"""
test_k8s_resources.py — Tests for the k8s_resources module.

Coverage:
  - Unit-conversion semantics of every parser/formatter.
  - Equivalence with the original per-module implementations.
  - `<unknown>` sentinel, empty/None inputs, malformed
    suffixes, and the K/Ki / M/Mi / G/Gi binary-vs-decimal split.

Run with:
    python -m pytest tests/test_k8s_resources.py -v   # if pytest installed
    python tests/test_k8s_resources.py                # standalone fallback

The standalone runner is intentional and matches the convention used by
all other test files in this repo (`test_phase_1_2.py`, etc.).
"""

from __future__ import annotations

import os
import sys

# Defensive UTF-8 stdout reconfigure for Windows cp1252 → matches the
# pattern used by test_phase_3_4 / test_phase_5_6 / test_node_storage_rca.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except Exception:
    pass

# Allow running from project root or tests/ directory
_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import k8s_resources as kr


#
# parse_cpu_millis
#
def test_cpu_millis_m_suffix():
    assert kr.parse_cpu_millis("500m") == 500.0
    assert kr.parse_cpu_millis("1m") == 1.0
    assert kr.parse_cpu_millis("0m") == 0.0
    assert kr.parse_cpu_millis("100m") == 100.0


def test_cpu_millis_bare_cores():
    assert kr.parse_cpu_millis("2") == 2000.0
    assert kr.parse_cpu_millis("1") == 1000.0
    assert kr.parse_cpu_millis("0.5") == 500.0
    assert kr.parse_cpu_millis("0.25") == 250.0
    assert kr.parse_cpu_millis("0") == 0.0


def test_cpu_millis_n_nano_suffix():
    # 1 nano core = 1e-9 cores = 1e-6 millicores
    assert abs(kr.parse_cpu_millis("1000000n") - 1.0) < 1e-9
    assert abs(kr.parse_cpu_millis("1000n") - 0.001) < 1e-9
    assert kr.parse_cpu_millis("0n") == 0.0


def test_cpu_millis_u_micro_suffix():
    # `kubectl top` on some k8s versions emits microcore units
    assert kr.parse_cpu_millis("1000u") == 1.0  # 1000 micro = 1 milli
    assert kr.parse_cpu_millis("500u") == 0.5


def test_cpu_millis_unknown_sentinel():
    assert kr.parse_cpu_millis("<unknown>") == 0.0


def test_cpu_millis_none_and_empty():
    assert kr.parse_cpu_millis(None) == 0.0
    assert kr.parse_cpu_millis("") == 0.0
    assert kr.parse_cpu_millis("   ") == 0.0


def test_cpu_millis_garbage():
    assert kr.parse_cpu_millis("garbage") == 0.0
    assert kr.parse_cpu_millis("abcm") == 0.0
    assert kr.parse_cpu_millis("xyzn") == 0.0


def test_cpu_millis_whitespace_tolerance():
    assert kr.parse_cpu_millis("  500m  ") == 500.0
    assert kr.parse_cpu_millis(" 2 ") == 2000.0


def test_cpu_millis_non_string_input():
    # Real kubectl JSON sometimes yields ints/floats already
    assert kr.parse_cpu_millis(2) == 2000.0
    assert kr.parse_cpu_millis(0.5) == 500.0


#
# parse_cpu_cores (millis / 1000)
#
def test_cpu_cores_basic():
    assert kr.parse_cpu_cores("500m") == 0.5
    assert kr.parse_cpu_cores("2") == 2.0
    assert kr.parse_cpu_cores("0.5") == 0.5


def test_cpu_cores_zero_cases():
    assert kr.parse_cpu_cores(None) == 0.0
    assert kr.parse_cpu_cores("<unknown>") == 0.0
    assert kr.parse_cpu_cores("") == 0.0


#
# parse_mem_bytes
#
def test_mem_bytes_binary_suffixes():
    # Spec: Ki=1024, Mi=2^20, Gi=2^30, Ti=2^40, Pi=2^50, Ei=2^60
    assert kr.parse_mem_bytes("1Ki") == 1024.0
    assert kr.parse_mem_bytes("1Mi") == 1024.0 * 1024
    assert kr.parse_mem_bytes("1Gi") == 1024.0**3
    assert kr.parse_mem_bytes("1Ti") == 1024.0**4
    assert kr.parse_mem_bytes("1Pi") == 1024.0**5
    assert kr.parse_mem_bytes("1Ei") == 1024.0**6
    assert kr.parse_mem_bytes("2Gi") == 2 * (1024**3)


def test_mem_bytes_decimal_suffixes():
    # Spec: K=10^3, M=10^6, G=10^9, T=10^12, P=10^15, E=10^18
    assert kr.parse_mem_bytes("1K") == 1000.0
    assert kr.parse_mem_bytes("1M") == 1_000_000.0
    assert kr.parse_mem_bytes("1G") == 1_000_000_000.0
    assert kr.parse_mem_bytes("1T") == 1_000_000_000_000.0
    assert kr.parse_mem_bytes("500M") == 500_000_000.0


def test_mem_bytes_lowercase_k_decimal():
    # `predictive_scaling._parse_mem` accepted lowercase `k` (legacy)
    assert kr.parse_mem_bytes("1k") == 1000.0


def test_mem_bytes_bare_number():
    assert kr.parse_mem_bytes("1024") == 1024.0
    assert kr.parse_mem_bytes("0") == 0.0
    assert kr.parse_mem_bytes("123456789") == 123456789.0


def test_mem_bytes_zero_and_unknown():
    assert kr.parse_mem_bytes("") == 0.0
    assert kr.parse_mem_bytes(None) == 0.0
    assert kr.parse_mem_bytes("<unknown>") == 0.0


def test_mem_bytes_garbage():
    assert kr.parse_mem_bytes("garbage") == 0.0
    assert kr.parse_mem_bytes("xMi") == 0.0


def test_mem_bytes_longest_suffix_wins():
    # "Mi" must match before "M" — verify ordering
    assert kr.parse_mem_bytes("1Mi") == 1024 * 1024
    assert kr.parse_mem_bytes("1M") == 1_000_000
    # Sanity: Mi != M
    assert kr.parse_mem_bytes("1Mi") != kr.parse_mem_bytes("1M")


#
# parse_mem_mib (spec-correct)
#
def test_mem_mib_basic():
    assert kr.parse_mem_mib("1Mi") == 1.0
    assert kr.parse_mem_mib("1024Mi") == 1024.0
    assert kr.parse_mem_mib("1Gi") == 1024.0
    assert kr.parse_mem_mib("1Ki") == 1 / 1024


def test_mem_mib_decimal_g_is_spec_correct():
    # Spec-correct: 1G = 10^9 bytes = 10^9 / 2^20 MiB ≈ 953.674 MiB
    expected = 1_000_000_000 / (1024 * 1024)
    assert abs(kr.parse_mem_mib("1G") - expected) < 1e-6


#
# parse_mem_mib_binary_legacy
#
def test_mem_mib_legacy_treats_bare_as_binary():
    # The whole point of "legacy": K==Ki, M==Mi, G==Gi, T==Ti
    assert kr.parse_mem_mib_binary_legacy("1Ki") == 1 / 1024
    assert kr.parse_mem_mib_binary_legacy("1K") == 1 / 1024
    assert kr.parse_mem_mib_binary_legacy("1Mi") == 1.0
    assert kr.parse_mem_mib_binary_legacy("1M") == 1.0
    assert kr.parse_mem_mib_binary_legacy("1Gi") == 1024.0
    assert kr.parse_mem_mib_binary_legacy("1G") == 1024.0
    assert kr.parse_mem_mib_binary_legacy("1Ti") == 1024.0 * 1024
    assert kr.parse_mem_mib_binary_legacy("1T") == 1024.0 * 1024


def test_mem_mib_legacy_lowercase_k():
    # predictive_scaling accepted lowercase `k` as binary (=1/1024 MiB)
    assert kr.parse_mem_mib_binary_legacy("1k") == 1 / 1024


def test_mem_mib_legacy_bare_bytes():
    # Bare number = bytes, divided into MiB
    assert kr.parse_mem_mib_binary_legacy("1048576") == 1.0
    assert kr.parse_mem_mib_binary_legacy("0") == 0.0


def test_mem_mib_legacy_zero_inputs():
    assert kr.parse_mem_mib_binary_legacy("") == 0.0
    assert kr.parse_mem_mib_binary_legacy(None) == 0.0
    assert kr.parse_mem_mib_binary_legacy("<unknown>") == 0.0


#
# parse_resource_qty (insights_common compat)
#
def test_resource_qty_cpu_milli():
    # "m" suffix → fractional cores
    assert kr.parse_resource_qty("500m") == 0.5
    assert kr.parse_resource_qty("100m") == 0.1


def test_resource_qty_memory_binary():
    assert kr.parse_resource_qty("2Gi") == 2 * 1024 * 1024 * 1024
    assert kr.parse_resource_qty("512Mi") == 512 * 1024 * 1024
    assert kr.parse_resource_qty("1Ki") == 1024
    assert kr.parse_resource_qty("1Ti") == 1024**4


def test_resource_qty_bare():
    assert kr.parse_resource_qty("100") == 100.0
    assert kr.parse_resource_qty("0") == 0.0


def test_resource_qty_zero_inputs():
    assert kr.parse_resource_qty("") == 0.0
    assert kr.parse_resource_qty(None) == 0.0
    assert kr.parse_resource_qty("<unknown>") == 0.0


def test_resource_qty_garbage():
    assert kr.parse_resource_qty("garbage") == 0.0
    assert kr.parse_resource_qty("abcMi") == 0.0


def test_resource_qty_decimal_si():
    """Decimal SI suffixes k/M/G → bytes (added for correlation_engine compat)."""
    assert kr.parse_resource_qty("1k") == 1_000
    assert kr.parse_resource_qty("1M") == 1_000_000
    assert kr.parse_resource_qty("1G") == 1_000_000_000
    assert kr.parse_resource_qty("500M") == 500_000_000
    assert kr.parse_resource_qty("2G") == 2_000_000_000


#
# Formatters
#
def test_format_cpu_millis_basic():
    assert kr.format_cpu_millis(500) == "500m"
    assert kr.format_cpu_millis(2000) == "2"
    assert kr.format_cpu_millis(1000) == "1"
    assert kr.format_cpu_millis(0) == "0"
    # 1500m is not a whole core → keeps milli form
    assert kr.format_cpu_millis(1500) == "1500m"


def test_format_cpu_millis_negative_or_garbage():
    assert kr.format_cpu_millis(-100) == "0"
    assert kr.format_cpu_millis(None) == "0"  # type: ignore[arg-type]


def test_format_cpu_cores_basic():
    assert kr.format_cpu_cores(0.5) == "500m"
    assert kr.format_cpu_cores(2) == "2"
    assert kr.format_cpu_cores(0) == "0"


def test_format_mem_bytes_picks_largest_exact_suffix():
    assert kr.format_mem_bytes(2 * 1024**3) == "2Gi"
    assert kr.format_mem_bytes(512 * 1024 * 1024) == "512Mi"
    assert kr.format_mem_bytes(1024) == "1Ki"


def test_format_mem_bytes_falls_back_to_mi():
    # 1.5 GB ≈ 1430.5 MiB — not exact in any binary suffix
    out = kr.format_mem_bytes(1_500_000_000)
    assert out.endswith("Mi")


def test_format_mem_bytes_zero():
    assert kr.format_mem_bytes(0) == "0"
    assert kr.format_mem_bytes(-100) == "0"


def test_format_mem_mib_basic():
    assert kr.format_mem_mib(1024) == "1Gi"
    assert kr.format_mem_mib(2048) == "2Gi"
    assert kr.format_mem_mib(1) == "1Mi"


#
# Round-trip tests (parse ∘ format == identity for "nice" values)
#
def test_roundtrip_mem_binary():
    for original_bytes in (1024, 1024 * 1024, 2 * 1024**3, 512 * 1024 * 1024):
        formatted = kr.format_mem_bytes(original_bytes)
        parsed = kr.parse_mem_bytes(formatted)
        assert parsed == original_bytes, f"roundtrip failed for {original_bytes}: '{formatted}' → {parsed}"


def test_roundtrip_cpu_millis():
    for original in (100, 500, 1000, 1500, 2000, 4000):
        formatted = kr.format_cpu_millis(original)
        parsed = kr.parse_cpu_millis(formatted)
        assert parsed == original, f"roundtrip failed for {original}m: '{formatted}' → {parsed}"


#
# Regression: byte-for-byte equivalence with the OLD implementations
# being replaced. If any of these fail, the migration broke a contract.
#
# --- Old finops._parse_cpu (verbatim copy) -----------------------------------
def _old_finops_parse_cpu(val):
    if not val or val == "<unknown>":
        return 0.0
    val = val.strip()
    if val.endswith("m"):
        return float(val[:-1])
    try:
        return float(val) * 1000
    except Exception:
        return 0.0


# --- Old finops._parse_mem (verbatim copy) -----------------------------------
def _old_finops_parse_mem(val):
    if not val or val == "<unknown>":
        return 0.0
    val = val.strip()
    mult = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1024 * 1024, "K": 1 / 1024, "M": 1, "G": 1024}
    for suffix, factor in mult.items():
        if val.endswith(suffix):
            try:
                return float(val[: -len(suffix)]) * factor
            except Exception:
                return 0.0
    try:
        return float(val) / (1024 * 1024)
    except Exception:
        return 0.0


# --- Old predictive_scaling._parse_cpu (verbatim copy) -----------------------
def _old_predictive_parse_cpu(s):
    if not s:
        return 0
    s = s.strip()
    if s.endswith("m"):
        return float(s[:-1])
    if s.endswith("n"):
        return float(s[:-1]) / 1e6
    try:
        return float(s) * 1000
    except ValueError:
        return 0


# --- Old predictive_scaling._parse_mem (verbatim copy) -----------------------
def _old_predictive_parse_mem(s):
    if not s:
        return 0
    s = s.strip()
    units = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1024 * 1024, "k": 1 / 1024, "M": 1, "G": 1024, "T": 1024 * 1024}
    for suffix, mult in units.items():
        if s.endswith(suffix):
            try:
                return float(s[: -len(suffix)]) * mult
            except ValueError:
                return 0
    try:
        return float(s) / (1024 * 1024)
    except ValueError:
        return 0


# --- Old capacity_forecast._parse_cpu (verbatim copy) ------------------------
def _old_capacity_parse_cpu(val):
    if not val:
        return 0.0
    val = val.strip()
    if val.endswith("m"):
        try:
            return float(val[:-1])
        except ValueError:
            return 0.0
    try:
        return float(val) * 1000
    except ValueError:
        return 0.0


# --- Old insights_common._parse_resource_qty (verbatim copy) -----------------
def _old_insights_parse_resource_qty(val):
    if not val:
        return 0.0
    s = str(val).strip()
    try:
        if s.endswith("m"):
            return float(s[:-1]) / 1000.0
        if s.endswith("Ki"):
            return float(s[:-2]) * 1024
        if s.endswith("Mi"):
            return float(s[:-2]) * 1024 * 1024
        if s.endswith("Gi"):
            return float(s[:-2]) * 1024 * 1024 * 1024
        if s.endswith("Ti"):
            return float(s[:-2]) * 1024 * 1024 * 1024 * 1024
        return float(s)
    except (ValueError, TypeError):
        return 0.0


# Comprehensive input set
_CPU_INPUTS = [
    "500m",
    "1",
    "2",
    "0.5",
    "0.25",
    "100m",
    "1000m",
    "0",
    "0m",
    "<unknown>",
    "",
    None,
    "garbage",
    "  500m  ",
]
_CPU_INPUTS_PRED = _CPU_INPUTS + ["1000n", "1000000n", "0n"]

# Inputs the OLD finops._parse_mem actually handled (Ki, Mi, Gi, Ti, K, M, G).
# It did NOT handle bare "T" or lowercase "k" — those would fall through to
# bare-parse, fail, and return 0. So we omit them here so the regression
# assertion stays "old == new".
_MEM_INPUTS_OLD_FINOPS = [
    "1Ki",
    "1Mi",
    "1Gi",
    "1Ti",
    "1K",
    "1M",
    "1G",
    "100",
    "1024",
    "0",
    "<unknown>",
    "",
    None,
    "garbage",
    "  1Mi  ",
]
# Inputs the OLD predictive_scaling._parse_mem actually handled
# (Ki, Mi, Gi, Ti, k, M, G, T). It did NOT handle uppercase "K" — that
# would fall through and return 0. So uppercase "K" is excluded here.
# (`parse_mem_mib_binary_legacy` is a strict SUPERSET that handles both
# K and k as 1024 bytes; the divergence is intentional and documented.)
_MEM_INPUTS_OLD_PREDICTIVE = [
    "1Ki",
    "1Mi",
    "1Gi",
    "1Ti",
    "1k",
    "1M",
    "1G",
    "1T",
    "100",
    "1024",
    "0",
    "<unknown>",
    "",
    None,
    "garbage",
    "  1Mi  ",
]

_RESOURCE_QTY_INPUTS = [
    "500m",
    "100m",
    "1Ki",
    "2Gi",
    "512Mi",
    "1Ti",
    "100",
    "0",
    "",
    None,
    "<unknown>",
    "garbage",
]


def test_regression_cpu_millis_matches_old_finops():
    for inp in _CPU_INPUTS:
        old = _old_finops_parse_cpu(inp)
        new = kr.parse_cpu_millis(inp)
        assert old == new, f"finops _parse_cpu mismatch for {inp!r}: old={old}, new={new}"


def test_regression_cpu_millis_matches_old_capacity():
    for inp in _CPU_INPUTS:
        old = _old_capacity_parse_cpu(inp)
        new = kr.parse_cpu_millis(inp)
        # capacity_forecast didn't have "<unknown>" sentinel — its old
        # impl returned 0.0 for that via the ValueError fallback. Verify.
        assert old == new, f"capacity _parse_cpu mismatch for {inp!r}: old={old}, new={new}"


def test_regression_cpu_millis_matches_old_predictive():
    for inp in _CPU_INPUTS_PRED:
        old = _old_predictive_parse_cpu(inp)
        new = kr.parse_cpu_millis(inp)
        # Old predictive returned `0` (int) for "<unknown>" via ValueError
        # path; new returns 0.0 (float). Compare numerically.
        assert float(old) == float(new), f"predictive _parse_cpu mismatch for {inp!r}: old={old}, new={new}"


def test_regression_mem_mib_legacy_matches_old_finops():
    for inp in _MEM_INPUTS_OLD_FINOPS:
        old = _old_finops_parse_mem(inp)
        new = kr.parse_mem_mib_binary_legacy(inp)
        assert old == new, f"finops _parse_mem mismatch for {inp!r}: old={old}, new={new}"


def test_regression_mem_mib_legacy_matches_old_predictive():
    for inp in _MEM_INPUTS_OLD_PREDICTIVE:
        old = _old_predictive_parse_mem(inp)
        new = kr.parse_mem_mib_binary_legacy(inp)
        assert float(old) == float(new), f"predictive _parse_mem mismatch for {inp!r}: old={old}, new={new}"


def test_superset_uppercase_K_for_predictive_callers():
    """Document the intentional behavioural EXPANSION: predictive_scaling
    callers can now pass uppercase 'K' and get the binary-equivalent
    result (1/1024 MiB) instead of 0. This is a strict superset —
    callers who weren't passing 'K' before see no change."""
    # Old predictive returned 0 for '1K' (uppercase) via bare-parse fail
    assert _old_predictive_parse_mem("1K") == 0
    # New always returns the binary-equivalent
    assert kr.parse_mem_mib_binary_legacy("1K") == 1 / 1024


def test_superset_lowercase_k_for_finops_callers():
    """Counterpart: finops callers can now pass lowercase 'k' and get the
    binary-equivalent result (1/1024 MiB) instead of 0."""
    assert _old_finops_parse_mem("1k") == 0.0
    assert kr.parse_mem_mib_binary_legacy("1k") == 1 / 1024


def test_regression_resource_qty_matches_old_insights():
    for inp in _RESOURCE_QTY_INPUTS:
        old = _old_insights_parse_resource_qty(inp)
        new = kr.parse_resource_qty(inp)
        assert old == new, f"insights _parse_resource_qty mismatch for {inp!r}: old={old}, new={new}"


#
# Verify the migrated module-level names still exist + still work
# (catches accidental delegate breakage)
#
def test_finops_delegates_still_callable():
    import finops

    assert finops._parse_cpu("500m") == 500.0
    assert finops._parse_mem("1Gi") == 1024.0
    assert finops._parse_cpu("<unknown>") == 0.0


def test_capacity_forecast_delegates_still_callable():
    import capacity_forecast

    assert capacity_forecast._parse_cpu("500m") == 500.0
    # _parse_mem intentionally NOT delegated — verify it still produces
    # the historical non-spec G result (1024/1.048576 ≈ 976.5625)
    expected_g = 1024 / 1.048576
    assert abs(capacity_forecast._parse_mem("1G") - expected_g) < 1e-9


def test_predictive_scaling_delegates_still_callable():
    import predictive_scaling

    assert predictive_scaling._parse_cpu("500m") == 500.0
    assert predictive_scaling._parse_mem("1Gi") == 1024.0
    # `n` (nano) suffix support preserved
    assert abs(predictive_scaling._parse_cpu("1000000n") - 1.0) < 1e-9


def test_insights_common_delegates_still_callable():
    import insights_common

    # _parse_resource_qty was NOT migrated as part of this phase (still
    # local) but k8s_resources.parse_resource_qty mirrors it; confirm
    # the local one still produces matching output.
    assert insights_common._parse_resource_qty("500m") == 0.5
    assert insights_common._parse_resource_qty("2Gi") == 2 * 1024 * 1024 * 1024


def test_resource_estimation_delegates_still_callable():
    import resource_estimation

    assert resource_estimation._parse_cpu_millis("500m") == 500.0
    assert resource_estimation._parse_cpu_millis("2") == 2000.0
    assert resource_estimation._parse_memory_mi("1Gi") == 1024.0
    assert resource_estimation._parse_memory_mi("512Mi") == 512.0
    assert resource_estimation._parse_cpu_millis("<unknown>") == 0.0


def test_multi_cluster_delegate_still_callable():
    import multi_cluster

    assert multi_cluster._parse_resource_value("500m") == 0.5
    assert multi_cluster._parse_resource_value("2Gi") == 2 * 1024 * 1024 * 1024
    assert multi_cluster._parse_resource_value("") == 0.0


def test_correlation_engine_parse_resource_quantity():
    import correlation_engine

    assert correlation_engine._parse_resource_quantity("500m") == 0.5
    assert correlation_engine._parse_resource_quantity("2Gi") == 2 * 1024 * 1024 * 1024
    assert correlation_engine._parse_resource_quantity("1G") == 1_000_000_000
    assert correlation_engine._parse_resource_quantity("1M") == 1_000_000
    assert correlation_engine._parse_resource_quantity("") == 0.0


#
# Standalone runner
#
def _run_all():
    tests = [
        ("cpu_millis m suffix", test_cpu_millis_m_suffix),
        ("cpu_millis bare cores", test_cpu_millis_bare_cores),
        ("cpu_millis n nano suffix", test_cpu_millis_n_nano_suffix),
        ("cpu_millis u micro suffix", test_cpu_millis_u_micro_suffix),
        ("cpu_millis <unknown> sentinel", test_cpu_millis_unknown_sentinel),
        ("cpu_millis None and empty", test_cpu_millis_none_and_empty),
        ("cpu_millis garbage input", test_cpu_millis_garbage),
        ("cpu_millis whitespace", test_cpu_millis_whitespace_tolerance),
        ("cpu_millis non-string input", test_cpu_millis_non_string_input),
        ("cpu_cores basic", test_cpu_cores_basic),
        ("cpu_cores zero cases", test_cpu_cores_zero_cases),
        ("mem_bytes binary suffixes", test_mem_bytes_binary_suffixes),
        ("mem_bytes decimal suffixes", test_mem_bytes_decimal_suffixes),
        ("mem_bytes lowercase k", test_mem_bytes_lowercase_k_decimal),
        ("mem_bytes bare number", test_mem_bytes_bare_number),
        ("mem_bytes zero/None/<unknown>", test_mem_bytes_zero_and_unknown),
        ("mem_bytes garbage input", test_mem_bytes_garbage),
        ("mem_bytes longest suffix wins", test_mem_bytes_longest_suffix_wins),
        ("mem_mib basic", test_mem_mib_basic),
        ("mem_mib decimal G is spec-correct", test_mem_mib_decimal_g_is_spec_correct),
        ("mem_mib_legacy bare as binary", test_mem_mib_legacy_treats_bare_as_binary),
        ("mem_mib_legacy lowercase k", test_mem_mib_legacy_lowercase_k),
        ("mem_mib_legacy bare bytes", test_mem_mib_legacy_bare_bytes),
        ("mem_mib_legacy zero inputs", test_mem_mib_legacy_zero_inputs),
        ("resource_qty cpu milli", test_resource_qty_cpu_milli),
        ("resource_qty memory binary", test_resource_qty_memory_binary),
        ("resource_qty bare number", test_resource_qty_bare),
        ("resource_qty zero inputs", test_resource_qty_zero_inputs),
        ("resource_qty garbage", test_resource_qty_garbage),
        ("resource_qty decimal SI k/M/G", test_resource_qty_decimal_si),
        ("format_cpu_millis basic", test_format_cpu_millis_basic),
        ("format_cpu_millis negative/garbage", test_format_cpu_millis_negative_or_garbage),
        ("format_cpu_cores basic", test_format_cpu_cores_basic),
        ("format_mem_bytes largest exact", test_format_mem_bytes_picks_largest_exact_suffix),
        ("format_mem_bytes falls back to Mi", test_format_mem_bytes_falls_back_to_mi),
        ("format_mem_bytes zero", test_format_mem_bytes_zero),
        ("format_mem_mib basic", test_format_mem_mib_basic),
        ("roundtrip mem binary", test_roundtrip_mem_binary),
        ("roundtrip cpu millis", test_roundtrip_cpu_millis),
        ("REGRESSION cpu_millis vs finops", test_regression_cpu_millis_matches_old_finops),
        ("REGRESSION cpu_millis vs capacity", test_regression_cpu_millis_matches_old_capacity),
        ("REGRESSION cpu_millis vs predictive", test_regression_cpu_millis_matches_old_predictive),
        ("REGRESSION mem_mib_legacy vs finops", test_regression_mem_mib_legacy_matches_old_finops),
        ("REGRESSION mem_mib_legacy vs predict", test_regression_mem_mib_legacy_matches_old_predictive),
        ("REGRESSION resource_qty vs insights", test_regression_resource_qty_matches_old_insights),
        ("SUPERSET uppercase K (predictive)", test_superset_uppercase_K_for_predictive_callers),
        ("SUPERSET lowercase k (finops)", test_superset_lowercase_k_for_finops_callers),
        ("DELEGATE finops still callable", test_finops_delegates_still_callable),
        ("DELEGATE capacity_forecast callable", test_capacity_forecast_delegates_still_callable),
        ("DELEGATE predictive_scaling callable", test_predictive_scaling_delegates_still_callable),
        ("DELEGATE insights_common callable", test_insights_common_delegates_still_callable),
        ("DELEGATE resource_estimation callable", test_resource_estimation_delegates_still_callable),
        ("DELEGATE multi_cluster callable", test_multi_cluster_delegate_still_callable),
        ("DELEGATE corr_engine parse_qty", test_correlation_engine_parse_resource_quantity),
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
