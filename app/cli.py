#!/usr/bin/env python3
import datetime
import json
import os
import sys
from agent import analyze
from incident_store import IncidentStore, detect_deployment_mode, detect_storage_path
import prometheus_query as prom
import rag_store
from chat_history import ChatHistory, history_scope
import trivy_scanner
import synthetic_monitor
import loki_client
import trace_client

# Import readline for command history (Linux/macOS)
# For Windows, use pyreadline3 if available
try:
    import readline

    READLINE_AVAILABLE = True
except ImportError:
    try:
        import pyreadline3 as readline

        READLINE_AVAILABLE = True
    except ImportError:
        READLINE_AVAILABLE = False
        print("Note: Install 'pyreadline3' (Windows) or 'readline' (Linux/macOS) for command history support")


def setup_history():
    """Set up command history file and readline configuration."""
    if not READLINE_AVAILABLE:
        return None

    # History file location
    history_file = os.path.expanduser("~/.k8s_ai_history")

    # Set history length
    readline.set_history_length(1000)

    # Enable tab completion (optional)
    readline.parse_and_bind("tab: complete")

    # Load existing history
    if os.path.exists(history_file):
        try:
            readline.read_history_file(history_file)
        except Exception as e:
            print(f"Warning: Could not load history: {e}")

    return history_file


def save_history(history_file):
    """Save command history to file."""
    if not READLINE_AVAILABLE or not history_file:
        return

    try:
        readline.write_history_file(history_file)
    except Exception as e:
        print(f"Warning: Could not save history: {e}")


_HELP = """
┌┐
│              Kubernetes AI SRE Assistant                     │
├┤
│  ANALYSIS                                                    │
│  cluster health         Analyze overall cluster health       │
│  node status            Check node-level issues              │
│  deep analysis          Comprehensive cluster RCA            │
│  analyze <pod-name>     Deep dive into a specific pod        │
│                                                              │
│  KNOWLEDGE BASE (RAG / Confluence SOPs)                      │
│  sop <query>            Search SOPs/runbooks by keyword      │
│  sync-confluence        Re-index all Confluence pages        │
│  rag-stats              Show RAG vector store statistics     │
│                                                              │
│  CHAT HISTORY                                                 │
│  chat-history           Show last 10 conversation turns      │
│  chat-history <N>       Show last N conversation turns       │
│  clear-history          Clear all chat history               │
│                                                              │
│  INCIDENT HISTORY                                            │
│  incidents              List recent 20 incidents             │
│  incidents <N>          List last N incidents                │
│  incident <id>          Show full incident by ID             │
│  search <keyword>       Search incidents by keyword          │
│  stats                  Incident statistics summary          │
│                                                              │
│  SYNTHETIC MONITORING                                        │
│  synthetic list         List all probes + live status        │
│  synthetic add <n> <u>  Add HTTP probe (name, url)           │
│  synthetic run <id>     Run probe immediately                │
│  synthetic slo <id>     Show SLO + error budget (24h)        │
│  synthetic del <id>     Remove probe                         │
│                                                              │
│  LOG ANALYTICS (Loki)                                        │
│  loki status            Check Loki connectivity              │
│  loki errors <ns>       Search error logs in namespace       │
│  loki pod <ns> <pod>    Fetch logs for specific pod          │
│  loki search <text>     Free-text search across cluster      │
│                                                              │
│  DISTRIBUTED TRACING                                         │
│  trace status           Check Jaeger/Tempo connectivity      │
│  trace services         List all traced services             │
│  trace slow <service>   Show slowest traces for service      │
│  trace errors <service> Show error traces for service        │
│  trace bottleneck <svc> Identify bottleneck operation        │
│                                                              │
│  SECURITY (Trivy)                                            │
│  trivy <image:tag>      Scan image for CVEs                  │
│  sbom <image:tag>       Generate Software Bill of Materials  │
│  trivy-status           Check if Trivy is installed          │
│                                                              │
│  OBSERVABILITY                                               │
│  observability          All integrations status              │
│  prometheus             Check Prometheus connectivity        │
│  deployment mode        Show current deployment mode         │
│                                                              │
│  GENERAL                                                     │
│  clear / cls            Clear screen                         │
│  help / ?               Show this help                       │
│  exit / quit / q        Exit                                 │
└┘
"""


def _print_incidents(rows):
    if not rows:
        print("  (no incidents recorded)")
        return
    print(f"\n  {'ID':>4}  {'Severity':<10}  {'Category':<14}  {'Timestamp':<26}  Question")
    print(f"  {'─' * 4}  {'─' * 10}  {'─' * 14}  {'─' * 26}  {'─' * 40}")
    for r in rows:
        q = (r["question"] or "")[:60]
        print(f"  {r['id']:>4}  {r.get('severity', '?'):<10}  {r.get('category', '?'):<14}  {r.get('ts', ''):<26}  {q}")
    print()


def _handle_builtin(q: str) -> bool:
    """
    Handle built-in CLI commands. Returns True if handled, False to fall through to AI.
    """
    ql = q.lower().strip()

    # ---- incidents list ----
    if ql == "incidents" or ql.startswith("incidents "):
        parts = ql.split()
        limit = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 20
        rows = IncidentStore.get().list_recent(limit)
        _print_incidents(rows)
        return True

    # ---- incident detail ----
    if ql.startswith("incident "):
        parts = ql.split()
        if len(parts) == 2 and parts[1].isdigit():
            inc = IncidentStore.get().get_by_id(int(parts[1]))
            if not inc:
                print(f"  Incident #{parts[1]} not found.\n")
                return True
            print(f"\n{'═' * 60}")
            print(f"  Incident #{inc['id']}  |  {inc['ts']}")
            print(f"  Severity : {inc.get('severity', '?')}   Category: {inc.get('category', '?')}")
            print(f"  Question : {inc.get('question', '')}")
            print(f"{'─' * 60}")
            blast = inc.get("blast_radius") or {}
            if blast.get("cascading_risk"):
                print(f"  Blast Risk     : {blast['cascading_risk']}")
                print(f"  Failing pods   : {', '.join(blast.get('directly_failing_pods', [])) or 'none'}")
                print(f"  At-risk pods   : {', '.join(blast.get('at_risk_pods_on_same_node', [])) or 'none'}")
                print(f"  Affected nodes : {', '.join(blast.get('affected_nodes', [])) or 'none'}")
                print(f"{'─' * 60}")
            if inc.get("alert_groups"):
                print("  Alert Groups:")
                for ag in inc["alert_groups"]:
                    print(
                        f"    [{ag.get('priority', '?')}] {ag.get('title', '?')} ({ag.get('member_count', 0)} affected)"
                    )
                print(f"{'─' * 60}")
            print(f"\n{inc.get('response', '(no response)')}\n")
            print(f"{'═' * 60}\n")
        return True

    # ---- search ----
    if ql.startswith("search "):
        keyword = q[7:].strip()
        if keyword:
            rows = IncidentStore.get().search(keyword)
            print(f"\n  Results for '{keyword}':")
            _print_incidents(rows)
        return True

    # ---- stats ----
    if ql == "stats":
        s = IncidentStore.get().stats()
        print(f"\n  Total incidents    : {s['total_incidents']}")
        print(f"  Deployment mode    : {s['deployment_mode']}")
        print(f"  Storage path       : {s['storage_path']}")
        if s["by_severity"]:
            print("\n  By Severity:")
            for sev, cnt in sorted(s["by_severity"].items()):
                print(f"    {sev:<12} {cnt}")
        if s["by_category"]:
            print("\n  By Category:")
            for cat, cnt in s["by_category"].items():
                print(f"    {cat:<16} {cnt}")
        if s["top_alert_types"]:
            print("\n  Top Alert Types:")
            for a in s["top_alert_types"][:5]:
                print(f"    [{a.get('priority', '?')}] {a.get('title', '?')} — {a.get('cnt', 0)}x")
        print()
        return True

    # ---- prometheus ----
    if ql == "prometheus":
        available = prom.is_available()
        status = "✓ reachable" if available else "✗ not reachable"
        print(f"\n  Prometheus : {status}")
        print(f"  URL        : {prom.PROMETHEUS_URL}\n")
        if available:
            try:
                metrics = prom.fetch_node_metrics()
                summary = prom.summarize_metrics(metrics)
                if summary.get("node_disk_percent"):
                    print("  Top disk usage by node:")
                    for label, val in summary["node_disk_percent"][:5]:
                        print(f"    {label:<30} {val}%")
                print()
            except Exception:
                pass
        return True

    # ---- deployment mode ----
    if ql in ("deployment mode", "mode"):
        mode = detect_deployment_mode()
        path = detect_storage_path()
        print(f"\n  Deployment mode : {mode}")
        print(f"  Storage path    : {path}\n")
        return True

    # ---- synthetic monitoring ----
    if ql == "synthetic list" or ql == "synthetic":
        probes = synthetic_monitor.list_probes()
        if not probes:
            print("  No probes configured.  Use: synthetic add <name> <url>\n")
            return True
        print(f"\n  {'ID':>3}  {'Name':<28} {'Type':<6} {'Interval':>8}  {'SLO':>6}  {'Status':<10}  URL")
        print(f"  {'─' * 3}  {'─' * 28} {'─' * 6} {'─' * 8}  {'─' * 6}  {'─' * 10}  {'─' * 40}")
        for p in probes:
            s = synthetic_monitor.get_probe_status(p["id"])
            latest = s.get("latest") or {}
            status_str = (latest.get("status") or "no data").upper()
            slo = s.get("slo_24h", {})
            avail = f"{slo.get('availability_pct', 0):.1f}%" if slo.get("availability_pct") is not None else "N/A"
            print(
                f"  {p['id']:>3}  {p['name']:<28} {p['probe_type']:<6} {p['interval_sec']:>7}s  "
                f"{avail:>6}  {status_str:<10}  {p['url'][:50]}"
            )
        print()
        return True

    if ql.startswith("synthetic add "):
        parts = q.split(None, 3)
        if len(parts) < 4:
            print(
                "  Usage: synthetic add <name> <url>\n  Example: synthetic add my-api https://api.example.com/health\n"
            )
            return True
        name, url = parts[2], parts[3]
        probe_id = synthetic_monitor.add_probe(name=name, url=url)
        print(f"  Probe #{probe_id} '{name}' added. Running initial check...\n")
        probe = synthetic_monitor.get_probe(probe_id)
        result = synthetic_monitor.run_probe(probe)
        status_str = result.get("status", "?").upper()
        latency = f"{result.get('latency_ms', 0):.0f}ms" if result.get("latency_ms") else "N/A"
        err = f"  Error: {result['error']}" if result.get("error") else ""
        print(f"  [{status_str}] {url}  {latency}{err}\n")
        return True

    if ql.startswith("synthetic run "):
        parts = ql.split()
        if len(parts) < 3 or not parts[2].isdigit():
            print("  Usage: synthetic run <probe-id>\n")
            return True
        probe_id = int(parts[2])
        probe = synthetic_monitor.get_probe(probe_id)
        if not probe:
            print(f"  Probe #{probe_id} not found.\n")
            return True
        result = synthetic_monitor.run_probe(probe)
        status_str = result.get("status", "?").upper()
        latency = f"{result.get('latency_ms', 0):.0f}ms" if result.get("latency_ms") else "N/A"
        print(f"\n  [{status_str}] {probe['name']}  {probe['url']}  {latency}")
        if result.get("error"):
            print(f"  Error: {result['error']}")
        if result.get("cert_days_left") is not None:
            print(f"  TLS cert expires in: {result['cert_days_left']} days")
        print()
        return True

    if ql.startswith("synthetic slo "):
        parts = ql.split()
        if len(parts) < 3 or not parts[2].isdigit():
            print("  Usage: synthetic slo <probe-id>\n")
            return True
        probe_id = int(parts[2])
        slo = synthetic_monitor.compute_slo(probe_id, window_hours=24)
        if slo.get("error"):
            print(f"  {slo['error']}\n")
            return True
        breach = slo.get("budget_exhausted", False)
        status_icon = "✗ BREACH" if breach else "✓ OK"
        print(f"\n  SLO Report (24h): {slo.get('probe_name')}")
        print(f"  URL         : {slo.get('probe_url')}")
        print(f"  Availability: {slo.get('availability_pct')}%  (target: {slo.get('slo_target_pct')}%)  {status_icon}")
        print(
            f"  Error budget: {slo.get('error_budget_pct', 0):.3f}%  ({slo.get('error_budget_min', 0):.0f} min {'remaining' if not breach else 'OVERDRAWN'})"
        )
        print(
            f"  Checks      : {slo.get('total_checks')} total  up={slo.get('up_checks')}  down={slo.get('down_checks')}  degraded={slo.get('degraded_checks')}"
        )
        print(f"  P50={slo.get('p50_ms', 'N/A')}ms  P95={slo.get('p95_ms', 'N/A')}ms  P99={slo.get('p99_ms', 'N/A')}ms")
        print()
        return True

    if ql.startswith("synthetic del "):
        parts = ql.split()
        if len(parts) < 3 or not parts[2].isdigit():
            print("  Usage: synthetic del <probe-id>\n")
            return True
        removed = synthetic_monitor.remove_probe(int(parts[2]))
        print(f"  Probe #{parts[2]} {'removed' if removed else 'not found'}.\n")
        return True

    # ---- loki ----
    if ql == "loki status":
        conn = loki_client.test_connection()
        if conn.get("available"):
            print(f"\n  Loki : ✓ connected  {loki_client.LOKI_URL}\n")
        else:
            print("\n  Loki : ✗ not available")
            print(f"  Reason: {conn.get('reason', 'unknown')}")
            print("  Set: export LOKI_URL=http://loki.monitoring:3100\n")
        return True

    if ql.startswith("loki errors "):
        ns = q.split(None, 2)[2].strip() if len(q.split(None, 2)) >= 3 else ""
        if not ns:
            print("  Usage: loki errors <namespace>\n")
            return True
        if not loki_client.is_available():
            print("  Loki not configured. Set LOKI_URL.\n")
            return True
        print(f"\n  Fetching error logs for namespace '{ns}' (last 1h)...\n")
        lines = loki_client.query_namespace_errors(ns, hours=1, limit=50)
        if not lines:
            print("  No error logs found.\n")
            return True
        for entry in lines[:30]:
            labels = entry.get("stream_labels", {})
            pod = labels.get("pod", labels.get("container", ""))
            ts = entry.get("ts", "")[:19]
            print(f"  [{ts}] {pod:<35} {entry['line'][:100]}")
        print()
        return True

    if ql.startswith("loki pod "):
        parts = q.split()
        if len(parts) < 4:
            print("  Usage: loki pod <namespace> <pod-name>\n")
            return True
        ns, pod = parts[2], parts[3]
        if not loki_client.is_available():
            print("  Loki not configured. Set LOKI_URL.\n")
            return True
        print(f"\n  Fetching logs for {ns}/{pod} (last 1h errors)...\n")
        lines = loki_client.query_pod_logs(ns, pod, hours=1, limit=50, level_filter="error")
        if not lines:
            print("  No logs found.\n")
            return True
        for entry in lines[:30]:
            ts = entry.get("ts", "")[:19]
            print(f"  [{ts}]  {entry['line'][:110]}")
        print()
        return True

    if ql.startswith("loki search "):
        search_term = q[12:].strip()
        if not search_term:
            print("  Usage: loki search <text>\n")
            return True
        if not loki_client.is_available():
            print("  Loki not configured. Set LOKI_URL.\n")
            return True
        print(f"\n  Searching logs for '{search_term}' (last 1h)...\n")
        lines = loki_client.search_logs(search_term, hours=1, limit=50)
        if not lines:
            print("  No matching logs found.\n")
            return True
        for entry in lines[:30]:
            labels = entry.get("stream_labels", {})
            pod = labels.get("pod", labels.get("namespace", ""))
            ts = entry.get("ts", "")[:19]
            print(f"  [{ts}] {pod:<35} {entry['line'][:100]}")
        print()
        return True

    # ---- distributed tracing ----
    if ql == "trace status":
        conn = trace_client.test_connection()
        if conn.get("available"):
            print(f"\n  Tracing : ✓ connected  backend={conn.get('backend')}  {conn.get('url')}\n")
        else:
            print("\n  Tracing : ✗ not available")
            print(f"  Reason: {conn.get('reason', 'unknown')}")
            print("  Set: JAEGER_URL=http://jaeger-query.tracing:16686")
            print("  Or:  TEMPO_URL=http://tempo.monitoring:3200\n")
        return True

    if ql == "trace services":
        if not trace_client.is_available():
            print("  Tracing not configured.\n")
            return True
        services = trace_client.get_services()
        if not services:
            print("  No services found in tracing backend.\n")
            return True
        print(f"\n  Traced services ({len(services)}):")
        for s in services:
            print(f"    - {s}")
        print()
        return True

    if ql.startswith("trace slow ") or ql.startswith("trace errors ") or ql.startswith("trace bottleneck "):
        parts = ql.split(None, 2)
        if len(parts) < 3:
            print("  Usage: trace slow|errors|bottleneck <service>\n")
            return True
        cmd, service = parts[1], parts[2].strip()
        if not trace_client.is_available():
            print("  Tracing not configured.\n")
            return True
        if cmd == "bottleneck":
            bn = trace_client.find_bottleneck(service)
            if bn.get("error"):
                print(f"  {bn['error']}\n")
                return True
            print(f"\n  Bottleneck for {service}:")
            print(f"  Operation : {bn.get('bottleneck_operation')}")
            print(f"  Avg       : {bn.get('avg_duration_ms')}ms")
            print(f"  P99       : {bn.get('p99_ms')}ms")
            print(f"  Samples   : {bn.get('sample_count')}")
            if bn.get("sample_trace_id"):
                print(f"  Sample ID : {bn['sample_trace_id']}")
            print()
            return True
        traces = (
            trace_client.get_slow_traces(service, limit=10)
            if cmd == "slow"
            else trace_client.get_error_traces(service, limit=10)
        )
        if not traces:
            print(f"  No {cmd} traces found for '{service}'.\n")
            return True
        label = "Slowest" if cmd == "slow" else "Error"
        print(f"\n  {label} traces for {service} ({len(traces)}):")
        print(f"  {'Trace ID':<18} {'Root Operation':<35} {'Duration':>10}  {'Spans':>6}  {'Errors':>6}")
        print(f"  {'─' * 18} {'─' * 35} {'─' * 10}  {'─' * 6}  {'─' * 6}")
        for t in traces:
            err_flag = " ←ERR" if t.get("has_errors") else ""
            print(
                f"  {str(t.get('trace_id', ''))[:16]:<18} {str(t.get('root_operation', ''))[:35]:<35} "
                f"{t.get('duration_ms', 0):>9.0f}ms  {t.get('span_count', 0):>6}  "
                f"{t.get('error_count', 0):>6}{err_flag}"
            )
        print()
        return True

    # ---- observability status ----
    if ql in ("observability", "observability status"):
        print("\n  Observability Integration Status\n")
        # Synthetic
        probes = synthetic_monitor.list_probes()
        up = sum(
            1 for p in probes if (synthetic_monitor.get_probe_status(p["id"]).get("latest") or {}).get("status") == "up"
        )
        print(f"  Synthetic  : {'✓' if probes else '○'}  {up}/{len(probes)} probes up")
        # Loki
        loki_conn = loki_client.test_connection()
        loki_icon = "✓" if loki_conn.get("available") else "✗"
        loki_detail = loki_client.LOKI_URL or "LOKI_URL not set"
        print(f"  Loki       : {loki_icon}  {loki_detail}")
        # Tracing
        trace_conn = trace_client.test_connection()
        trace_icon = "✓" if trace_conn.get("available") else "✗"
        trace_detail = trace_conn.get("url") or "JAEGER_URL / TEMPO_URL not set"
        print(f"  Tracing    : {trace_icon}  {trace_detail}")
        # Trivy
        trivy_icon = "✓" if trivy_scanner.is_available() else "✗"
        print(f"  Trivy      : {trivy_icon}")
        # Prometheus
        prom_available = prom.is_available()
        prom_icon = "✓" if prom_available else "✗"
        print(f"  Prometheus : {prom_icon}  {prom.PROMETHEUS_URL}")
        # Alertmanager
        try:
            from alertmanager_webhook import SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL, PAGERDUTY_KEY, AUTO_RCA_ENABLED

            am_channels = []
            if SLACK_WEBHOOK_URL:
                am_channels.append("Slack")
            if TEAMS_WEBHOOK_URL:
                am_channels.append("Teams")
            if PAGERDUTY_KEY:
                am_channels.append("PagerDuty")
            am_str = ", ".join(am_channels) if am_channels else "no channels configured"
            print(
                f"  Alertmgr   : {'✓' if AUTO_RCA_ENABLED else '○'}  auto-RCA={'on' if AUTO_RCA_ENABLED else 'off'}  {am_str}"
            )
        except Exception:
            pass
        print()
        return True

    # ---- trivy image scan ----
    if ql.startswith("trivy ") and not ql.startswith("trivy-"):
        image = q[6:].strip()
        if not image:
            print("  Usage: trivy <image:tag>\n  Example: trivy nginx:1.25\n")
            return True
        if not trivy_scanner.is_available():
            print(
                "  Trivy is not installed.\n"
                "  Install (Linux/WSL):\n"
                "    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh "
                "| sh -s -- -b /usr/local/bin\n"
                "  Or: sudo apt install trivy\n"
            )
            return True
        print(f"\n  Scanning {image} for vulnerabilities (this may take 30-60s)...\n")
        try:
            scan = trivy_scanner.scan_image(image)
            if scan.get("error"):
                print(f"  Scan error: {scan['error']}\n")
                return True
            summary = scan.get("summary", {})
            by_sev = scan.get("by_severity", {})
            total = summary.get("total", 0)
            all_vulns = scan.get("vulnerabilities", [])
            fixable = len([v for v in all_vulns if v.get("fixed_version")])
            print(f"  Image   : {image}")
            print(
                f"  Total   : {total}  "
                f"(CRITICAL={summary.get('critical', 0)}, "
                f"HIGH={summary.get('high', 0)}, "
                f"MEDIUM={summary.get('medium', 0)}, "
                f"LOW={summary.get('low', 0)})"
            )
            print(f"  Fixable : {fixable}/{total}\n")
            crits = by_sev.get("CRITICAL", [])
            highs = by_sev.get("HIGH", [])
            if crits:
                print(f"  {'CVE ID':<20} {'Package':<20} {'Installed':<15} {'Fixed In':<15} {'CVSS'}")
                print(f"  {'─' * 20} {'─' * 20} {'─' * 15} {'─' * 15} {'─' * 6}")
                for v in crits[:10]:
                    score = f"{v['cvss_score']:.1f}" if v.get("cvss_score") else "N/A"
                    fixed = v.get("fixed_version") or "(no fix)"
                    installed = v.get("installed_version", "?")
                    print(f"  [CRITICAL] {v['cve_id']:<18} {v['package']:<20} {installed:<15} {fixed:<15} {score}")
                    if v.get("title"):
                        print(f"    └─ {v['title']}")
            if highs:
                print()
                for v in highs[:5]:
                    score = f"{v['cvss_score']:.1f}" if v.get("cvss_score") else "N/A"
                    fixed = v.get("fixed_version") or "(no fix)"
                    installed = v.get("installed_version", "?")
                    print(f"  [HIGH]     {v['cve_id']:<18} {v['package']:<20} {installed:<15} {fixed:<15} {score}")
            print()
        except Exception as exc:
            print(f"  Trivy scan failed: {exc}\n")
        return True

    # ---- sbom ----
    if ql.startswith("sbom "):
        image = q[5:].strip()
        if not image:
            print("  Usage: sbom <image:tag>\n  Example: sbom nginx:1.25\n")
            return True
        if not trivy_scanner.is_available():
            print("  Trivy is not installed. See 'trivy-status' for install instructions.\n")
            return True
        print(f"\n  Generating SBOM for {image} (CycloneDX format)...\n")
        try:
            sbom = trivy_scanner.get_sbom(image)
            if sbom.get("error"):
                print(f"  SBOM error: {sbom['error']}\n")
                return True
            total = sbom.get("total_components", 0)
            by_type = sbom.get("by_type", {})
            licenses = sbom.get("licenses_summary", [])
            print(f"  Image      : {image}")
            print(f"  Format     : {sbom.get('format', 'cyclonedx')}")
            print(f"  Components : {total}")
            print(f"  By type    : {', '.join(f'{k}={v}' for k, v in sorted(by_type.items()))}")
            print(f"  Licenses   : {len(licenses)}")
            # Highlight risky licenses
            risky = [
                license_name
                for license_name in licenses
                if any(r in license_name.upper() for r in ("GPL", "AGPL", "LGPL"))
            ]
            if risky:
                print(f"\n  ⚠ Copyleft licenses (legal review required): {', '.join(risky)}")
            unknown = [
                license_name for license_name in licenses if "NOASSERTION" in license_name or license_name == "NONE"
            ]
            if unknown:
                print(f"  ⚠ Unknown/undeclared licenses: {len(unknown)} packages")
            print(f"\n  {'Name':<30} {'Version':<20} {'Type':<12} {'Licenses'}")
            print(f"  {'─' * 30} {'─' * 20} {'─' * 12} {'─' * 30}")
            for comp in sbom.get("components", [])[:25]:
                lic_str = ", ".join(comp.get("licenses", [])) or "NOASSERTION"
                print(f"  {comp['name']:<30} {comp['version']:<20} {comp['type']:<12} {lic_str}")
            print()
        except Exception as exc:
            print(f"  SBOM generation failed: {exc}\n")
        return True

    # ---- trivy-status ----
    if ql == "trivy-status":
        if trivy_scanner.is_available():
            try:
                import subprocess

                ver = subprocess.run(["trivy", "--version"], capture_output=True, text=True, timeout=5)
                ver_str = ver.stdout.strip().splitlines()[0] if ver.stdout else "(version unknown)"
            except Exception:
                ver_str = "(version unknown)"
            print(f"\n  Trivy : ✓ installed  {ver_str}")
            print("  Usage : trivy <image:tag>  or  sbom <image:tag>\n")
        else:
            print(
                "\n  Trivy : ✗ not installed\n"
                "  Install (Linux/WSL):\n"
                "    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh "
                "| sh -s -- -b /usr/local/bin\n"
                "  Or: sudo apt install trivy\n"
                "  Docs : https://trivy.dev/latest/getting-started/installation/\n"
            )
        return True

    # ---- sop search ----
    if ql.startswith("sop "):
        query = q[4:].strip()
        if not query:
            print("  Usage: sop <search query>\n")
            return True
        if not rag_store.is_available():
            print("  RAG is not available. Install: pip install sentence-transformers\n")
            return True
        print(f"\n  Searching SOPs for: '{query}'")
        hits = rag_store.retrieve(query, k=5)
        if not hits:
            print("  No relevant SOPs found. Run 'sync-confluence' to index your Confluence pages.\n")
            return True
        for i, h in enumerate(hits, 1):
            print(f"\n  [{i}] {h['title']}  (score: {h['score']:.2f})")
            print(f"      {h['url']}")
            snippet = h["text"][:300].replace("\n", " ")
            print(f"      {snippet}...")
        print()
        return True

    # ---- sync-confluence ----
    if ql in ("sync-confluence", "sync confluence", "index confluence"):
        if not rag_store.is_available():
            print("  RAG is not available. Install: pip install sentence-transformers\n")
            return True
        from confluence_loader import ConfluenceLoader

        if not ConfluenceLoader.is_configured():
            print(
                "  Confluence is not configured (passive mode).\n"
                "  To enable, set these environment variables:\n"
                "    CONFLUENCE_URL    https://yourco.atlassian.net/wiki\n"
                "    CONFLUENCE_USER   your-email@company.com\n"
                "    CONFLUENCE_TOKEN  your-api-token\n"
                "  Optionally:\n"
                "    CONFLUENCE_SPACES  OPS,SRE      (space keys to index)\n"
                "    CONFLUENCE_LABELS  sop,runbook  (label filter)\n"
            )
            return True
        print("  Starting Confluence sync...")
        try:
            loader = ConfluenceLoader()
            if not loader.test_connection():
                print("  Confluence connection failed. Verify your URL, user, and token.\n")
                return True
            print("  Connected to Confluence. Loading pages...")
            docs = loader.load_all()
            if not docs:
                print("  No pages loaded. Check CONFLUENCE_SPACES or CONFLUENCE_LABELS env vars.\n")
                return True
            print(f"  Loaded {len(docs)} chunks. Wiping old index...")
            rag_store.delete_all()
            print("  Embedding and indexing...")
            n = rag_store.index_documents(docs)
            print(f"  Done. {n} chunks indexed into RAG store.\n")
        except Exception as exc:
            print(f"  Sync failed: {exc}\n")
        return True

    # ---- rag-stats ----
    if ql in ("rag-stats", "rag stats"):
        if not rag_store.is_available():
            print("  RAG is not available. Install: pip install sentence-transformers\n")
            return True
        s = rag_store.get_stats()
        if "error" in s:
            print(f"  RAG error: {s['error']}\n")
        else:
            print(f"\n  RAG collection : {s['collection']}")
            print(f"  Store path     : {s['store_path']}")
            print(f"  Total chunks   : {s['total_chunks']}")
            print(f"  Embed model    : {s['model']}\n")
        return True

    # ---- chat-history ----
    if ql == "chat-history" or ql.startswith("chat-history "):
        parts = ql.split()
        n = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 10
        turns = ChatHistory.get().get_recent(n)
        if not turns:
            print("  No conversation history yet.\n")
            return True
        print(f"\n  Last {len(turns)} conversation turns:\n")
        for t in turns:
            ts = datetime.datetime.fromtimestamp(t["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
            print(f"  [{ts}] ({t['intent']})")
            print(f"  Q: {t['question']}")
            print(f"  A: {t['response_summary']}")
            print(f"  {'─' * 60}")
        print()
        return True

    # ---- clear-history ----
    if ql in ("clear-history", "clear history"):
        ChatHistory.get().clear()
        print("  Chat history cleared.\n")
        return True

    return False


@history_scope("local-cli")
def main():
    print("\nKubernetes AI SRE Assistant")
    mode = detect_deployment_mode()
    print(f"Mode: {mode}  |  Storage: {detect_storage_path()}")
    if READLINE_AVAILABLE:
        print("Use ↑/↓ arrows to navigate history  |  Type 'help' for commands\n")
    else:
        print("Type 'help' for commands\n")

    history_file = setup_history()

    while True:
        try:
            q = input("k8s-ai > ").strip()

            if q.lower() in ["exit", "quit", "q"]:
                print("Exiting...")
                break

            if not q:
                continue

            if q.lower() in ["clear", "cls"]:
                os.system("cls" if os.name == "nt" else "clear")
                continue

            if q.lower() in ["help", "?"]:
                print(_HELP)
                continue

            if _handle_builtin(q):
                continue

            result = analyze(q)
            print("\n" + result + "\n")

        except KeyboardInterrupt:
            print("\nExiting...")
            break
        except EOFError:
            print("\nExiting...")
            break
        except Exception as e:
            print(f"\nError: {e}\n")
            continue

    save_history(history_file)


if __name__ == "__main__":
    main()
