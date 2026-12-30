"""One-shot smoke check — imports every key module and exercises one public
call per module. Runs in a fresh process; no live cluster required.

Usage:
    python tests/_smoke_check.py

Exit 0 if every import + call succeeds, 1 otherwise.
"""

import os
import sys
import traceback

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)


def _ok(label):
    print(f"  OK    {label}")


def _bad(label, exc):
    print(f"  FAIL  {label}: {type(exc).__name__}: {exc}")


errors = []

# Plain imports — catches syntax errors, import-time crashes
for m in (
    "signal_bus",
    "cluster_state",
    "correlation_v2",
    "decision_engine",
    "rca_bridge",
    "service_mesh",
    "pod_scan",
    "event_stream",
):
    try:
        __import__(m)
        _ok(f"import {m}")
    except Exception as e:
        _bad(f"import {m}", e)
        traceback.print_exc()
        errors.append(m)

# Public-call probes
try:
    import signal_bus

    signal_bus.emit_quick("smoke", "event", "medium", "default/Pod/x", "smoke-test")
    n = len(signal_bus.recent(limit=1))
    _ok(f"signal_bus.emit_quick + recent ({n} signals visible)")
except Exception as e:
    _bad("signal_bus call", e)
    errors.append("signal_bus")

try:
    import correlation_v2

    hyps = correlation_v2.correlate(window_s=60)
    recent = correlation_v2.recent_hypotheses(since_s=60)
    _ok(f"correlation_v2.correlate / recent_hypotheses ({len(hyps)} new, {len(recent)} recent)")
except Exception as e:
    _bad("correlation_v2 call", e)
    errors.append("correlation_v2")

try:
    import decision_engine

    s = decision_engine.stats()
    _ok(f"decision_engine.stats ({len(s)} keys)")
except Exception as e:
    _bad("decision_engine call", e)
    errors.append("decision_engine")

try:
    import rca_bridge

    s = rca_bridge.stats()
    flag = s.get("llm_enabled")
    sz = s.get("llm_cache_size")
    _ok(f"rca_bridge.stats (llm_enabled={flag}, cache_size={sz})")
except Exception as e:
    _bad("rca_bridge call", e)
    errors.append("rca_bridge")

try:
    import service_mesh

    sm = service_mesh.get_summary()
    _ok(f"service_mesh.get_summary (scanned={sm.get('scanned')})")
except Exception as e:
    _bad("service_mesh call", e)
    errors.append("service_mesh")

try:
    import cluster_state

    cs = cluster_state.stats()
    _ok(f"cluster_state.stats (entries={cs.get('entries')}, hits={cs.get('hits')}, misses={cs.get('misses')})")
except Exception as e:
    _bad("cluster_state call", e)
    errors.append("cluster_state")

print()
if errors:
    print(f"FAIL: {len(errors)} module(s) broken: {', '.join(errors)}")
    sys.exit(1)
print("PASS: all imports + calls succeeded")
sys.exit(0)
