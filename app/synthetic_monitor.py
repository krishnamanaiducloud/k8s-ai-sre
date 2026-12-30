"""
Synthetic monitoring engine — proactive HTTP/HTTPS/TCP/DNS/K8s-service health checks
with SLO tracking, error budget calculation, and SQLite-backed result history.

Passive: never raises on import.  All network calls are best-effort.
"""

import json
import logging
import os
import re
import socket
import sqlite3
import ssl
import threading
import time
import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

try:
    import requests as _req
    import urllib3 as _urllib3

    _urllib3.disable_warnings(_urllib3.exceptions.InsecureRequestWarning)
    _REQUESTS_OK = True
except ImportError:

    class _MissingRequestsExceptions:
        class RequestException(Exception):
            pass

        class SSLError(RequestException):
            pass

        class ConnectionError(RequestException):
            pass

        class Timeout(RequestException):
            pass

    def _missing_requests_request(*args, **kwargs):
        raise RuntimeError("requests library not available")

    _missing_requests_request._missing_requests = True  # type: ignore[attr-defined]

    class _MissingRequestsModule:
        exceptions = _MissingRequestsExceptions
        request = staticmethod(_missing_requests_request)

    _req = _MissingRequestsModule()
    _REQUESTS_OK = False

log = logging.getLogger(__name__)

_DB_PATH = os.environ.get("SYNTHETIC_DB", "/data/synthetic.db")
_DEFAULT_INTERVAL = 60  # seconds
_DEFAULT_TIMEOUT = 10  # seconds
_DEFAULT_SLO_PCT = 99.0  # availability target %
_DEFAULT_LATENCY_SLO = 2000  # ms
_RESPONSE_SAMPLE_LIMIT = int(os.environ.get("SYNTHETIC_RESPONSE_SAMPLE_LIMIT", "1200"))


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------


def _get_db(path: str = _DB_PATH) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    _init_db(conn)
    return conn


def _init_db(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS probes (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        name            TEXT    NOT NULL,
        url             TEXT    NOT NULL,
        probe_type      TEXT    NOT NULL DEFAULT 'http',
        method          TEXT    NOT NULL DEFAULT 'GET',
        expected_status INTEGER          DEFAULT 200,
        body_regex      TEXT             DEFAULT NULL,
        timeout_sec     INTEGER          DEFAULT 10,
        interval_sec    INTEGER          DEFAULT 60,
        slo_target_pct  REAL             DEFAULT 99.0,
        slo_latency_ms  INTEGER          DEFAULT 2000,
        enabled         INTEGER          DEFAULT 1,
        tags            TEXT             DEFAULT '',
        headers         TEXT             DEFAULT '{}',
        ssl_verify      INTEGER          DEFAULT 1,
        request_body    TEXT             DEFAULT NULL,
        expected_text   TEXT             DEFAULT NULL,
        expected_header TEXT             DEFAULT NULL,
        follow_redirects INTEGER         DEFAULT 1,
        created_at      TEXT             DEFAULT (datetime('now'))
    );

    -- migration: add ssl_verify if it does not exist yet
    -- (no-op on fresh DBs; safe to run on existing ones)


    CREATE TABLE IF NOT EXISTS probe_results (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        probe_id        INTEGER NOT NULL,
        ts              TEXT    DEFAULT (datetime('now')),
        status          TEXT    NOT NULL,
        latency_ms      REAL,
        http_status     INTEGER,
        error_msg       TEXT,
        cert_days_left  INTEGER,
        response_bytes  INTEGER,
        response_sample TEXT,
        assertion_results TEXT DEFAULT '{}',
        FOREIGN KEY (probe_id) REFERENCES probes(id)
    );

    CREATE INDEX IF NOT EXISTS idx_results_probe_ts ON probe_results(probe_id, ts);
    """)
    for table, column, ddl in [
        ("probes", "ssl_verify", "ALTER TABLE probes ADD COLUMN ssl_verify INTEGER DEFAULT 1"),
        ("probes", "request_body", "ALTER TABLE probes ADD COLUMN request_body TEXT DEFAULT NULL"),
        ("probes", "expected_text", "ALTER TABLE probes ADD COLUMN expected_text TEXT DEFAULT NULL"),
        ("probes", "expected_header", "ALTER TABLE probes ADD COLUMN expected_header TEXT DEFAULT NULL"),
        ("probes", "follow_redirects", "ALTER TABLE probes ADD COLUMN follow_redirects INTEGER DEFAULT 1"),
        ("probe_results", "response_bytes", "ALTER TABLE probe_results ADD COLUMN response_bytes INTEGER"),
        ("probe_results", "response_sample", "ALTER TABLE probe_results ADD COLUMN response_sample TEXT"),
        (
            "probe_results",
            "assertion_results",
            "ALTER TABLE probe_results ADD COLUMN assertion_results TEXT DEFAULT '{}'",
        ),
    ]:
        try:
            existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
            if column not in existing:
                conn.execute(ddl)
        except Exception:
            pass
    conn.commit()


_db_lock = threading.Lock()
_db_conn: Optional[sqlite3.Connection] = None


def _db() -> sqlite3.Connection:
    global _db_conn
    if _db_conn is None:
        try:
            _db_conn = _get_db()
        except Exception as exc:
            log.warning("synthetic_monitor: DB init failed: %s", exc)
            _db_conn = _get_db(":memory:")
    return _db_conn


# ---------------------------------------------------------------------------
# Probe CRUD
# ---------------------------------------------------------------------------


def _is_local_host(host: str) -> bool:
    host = (host or "").strip().lower().strip("[]")
    if host in {"localhost", "host.docker.internal"}:
        return True
    if host.endswith(".local") or host.endswith(".svc") or host.endswith(".svc.cluster.local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return bool(ip.is_loopback or ip.is_private or ip.is_link_local)
    except ValueError:
        return False


def _split_bare_host_port(value: str) -> Tuple[str, Optional[int]]:
    parsed = urlparse(f"//{value}")
    port = None
    try:
        port = parsed.port
    except ValueError:
        port = None
    return parsed.hostname or "", port


def _default_http_scheme(value: str, probe_type: str) -> str:
    if (probe_type or "").lower() == "https":
        return "https"
    host, port = _split_bare_host_port(value)
    if port == 80:
        return "http"
    if port == 443:
        return "https"
    return "http" if _is_local_host(host) else "https"


def normalize_probe_url(url: str, probe_type: str = "http") -> str:
    """Normalize and validate user-entered probe targets.

    HTTP probes accept natural inputs like `google.com`, `www.google.com`, or
    `localhost:8080/health`. Public hosts default to HTTPS; local/private and
    Kubernetes service names default to HTTP unless port 443 is supplied.
    """
    raw = str(url or "").strip()
    ptype = (probe_type or "http").lower().strip()
    if not raw:
        raise ValueError("URL/target is required")
    if any(ch.isspace() for ch in raw):
        raise ValueError("URL/target must not contain spaces")

    if ptype == "dns":
        host = raw.replace("dns://", "", 1).strip().strip("/")
        if not host or "://" in host or "/" in host:
            raise ValueError("DNS probes should be a hostname, e.g. google.com")
        return host

    if ptype == "tcp":
        target = raw.replace("tcp://", "", 1).strip().strip("/")
        if not target or "://" in target:
            raise ValueError("TCP probes should be host:port, e.g. google.com:443")
        return target

    if raw.startswith("//"):
        raw = "https:" + raw
    elif "://" not in raw:
        raw = f"{_default_http_scheme(raw, ptype)}://{raw}"

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError("HTTP probes must use http:// or https://")
    if not parsed.hostname:
        raise ValueError("HTTP probe URL must include a host")
    return raw


def add_probe(
    name: str,
    url: str,
    probe_type: str = "http",
    method: str = "GET",
    expected_status: int = 200,
    body_regex: Optional[str] = None,
    timeout_sec: int = _DEFAULT_TIMEOUT,
    interval_sec: int = _DEFAULT_INTERVAL,
    slo_target_pct: float = _DEFAULT_SLO_PCT,
    slo_latency_ms: int = _DEFAULT_LATENCY_SLO,
    tags: str = "",
    headers: Optional[Dict] = None,
    ssl_verify: bool = True,
    request_body: Optional[str] = None,
    expected_text: Optional[str] = None,
    expected_header: Optional[str] = None,
    follow_redirects: bool = True,
) -> int:
    """Add a new probe. Returns the new probe ID."""
    url = normalize_probe_url(url, probe_type)
    with _db_lock:
        cur = _db().execute(
            """INSERT INTO probes
               (name, url, probe_type, method, expected_status, body_regex,
                timeout_sec, interval_sec, slo_target_pct, slo_latency_ms,
                tags, headers, ssl_verify, request_body, expected_text,
                expected_header, follow_redirects)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                name,
                url,
                probe_type,
                method,
                expected_status,
                body_regex,
                timeout_sec,
                interval_sec,
                slo_target_pct,
                slo_latency_ms,
                tags,
                json.dumps(headers or {}),
                int(ssl_verify),
                request_body,
                expected_text,
                expected_header,
                int(follow_redirects),
            ),
        )
        _db().commit()
        return cur.lastrowid


def update_probe(
    probe_id: int,
    name: Optional[str] = None,
    url: Optional[str] = None,
    probe_type: Optional[str] = None,
    method: Optional[str] = None,
    expected_status: Optional[int] = None,
    body_regex: Optional[str] = None,
    timeout_sec: Optional[int] = None,
    interval_sec: Optional[int] = None,
    slo_target_pct: Optional[float] = None,
    slo_latency_ms: Optional[int] = None,
    tags: Optional[str] = None,
    headers: Optional[Dict] = None,
    ssl_verify: Optional[bool] = None,
    request_body: Optional[str] = None,
    expected_text: Optional[str] = None,
    expected_header: Optional[str] = None,
    follow_redirects: Optional[bool] = None,
    enabled: Optional[bool] = None,
) -> bool:
    """Update an existing probe. Only provided (non-None) fields are changed."""
    if url is not None:
        url = normalize_probe_url(url, probe_type or (get_probe(probe_id) or {}).get("probe_type", "http"))
    fields, vals = [], []
    skip_field = object()

    def add_field(column: str, value) -> None:
        if value is skip_field:
            return
        fields.append(f"{column}=?")
        vals.append(value)

    add_field("name", name if name is not None else skip_field)
    add_field("url", url if url is not None else skip_field)
    add_field("probe_type", probe_type if probe_type is not None else skip_field)
    add_field("method", method.upper() if method is not None else skip_field)
    add_field("expected_status", expected_status if expected_status is not None else skip_field)
    add_field("body_regex", (body_regex or None) if body_regex is not None else skip_field)
    add_field("timeout_sec", timeout_sec if timeout_sec is not None else skip_field)
    add_field("interval_sec", interval_sec if interval_sec is not None else skip_field)
    add_field("slo_target_pct", slo_target_pct if slo_target_pct is not None else skip_field)
    add_field("slo_latency_ms", slo_latency_ms if slo_latency_ms is not None else skip_field)
    add_field("tags", tags if tags is not None else skip_field)
    add_field("headers", json.dumps(headers) if headers is not None else skip_field)
    add_field("ssl_verify", int(ssl_verify) if ssl_verify is not None else skip_field)
    add_field("request_body", (request_body or None) if request_body is not None else skip_field)
    add_field("expected_text", (expected_text or None) if expected_text is not None else skip_field)
    add_field("expected_header", (expected_header or None) if expected_header is not None else skip_field)
    add_field("follow_redirects", int(follow_redirects) if follow_redirects is not None else skip_field)
    add_field("enabled", int(enabled) if enabled is not None else skip_field)
    if not fields:
        return False
    vals.append(probe_id)
    with _db_lock:
        cur = _db().execute(f"UPDATE probes SET {', '.join(fields)} WHERE id=?", vals)
        _db().commit()
        return cur.rowcount > 0


def remove_probe(probe_id: int) -> bool:
    with _db_lock:
        _db().execute("DELETE FROM probe_results WHERE probe_id=?", (probe_id,))
        cur = _db().execute("DELETE FROM probes WHERE id=?", (probe_id,))
        _db().commit()
        return cur.rowcount > 0


def clear_probe_history(probe_id: int) -> Optional[int]:
    """Delete stored check results for an existing probe and return the count."""
    if not get_probe(probe_id):
        return None
    with _db_lock:
        cur = _db().execute("DELETE FROM probe_results WHERE probe_id=?", (probe_id,))
        _db().commit()
        return cur.rowcount


def list_probes(enabled_only: bool = False) -> List[Dict]:
    q = "SELECT * FROM probes"
    if enabled_only:
        q += " WHERE enabled=1"
    q += " ORDER BY id"
    return [dict(r) for r in _db().execute(q).fetchall()]


def get_probe(probe_id: int) -> Optional[Dict]:
    row = _db().execute("SELECT * FROM probes WHERE id=?", (probe_id,)).fetchone()
    return dict(row) if row else None


def toggle_probe(probe_id: int, enabled: bool) -> None:
    with _db_lock:
        _db().execute("UPDATE probes SET enabled=? WHERE id=?", (int(enabled), probe_id))
        _db().commit()


# ---------------------------------------------------------------------------
# Probe runners
# ---------------------------------------------------------------------------


def _safe_json_loads(raw, default):
    try:
        if isinstance(raw, str):
            return json.loads(raw or "{}")
        return raw if raw is not None else default
    except Exception:
        return default


def _response_sample(resp) -> str:
    try:
        text = resp.text or ""
        if len(text) > _RESPONSE_SAMPLE_LIMIT:
            return text[:_RESPONSE_SAMPLE_LIMIT] + "\n...[truncated]"
        return text
    except Exception:
        return ""


def _add_assertion(assertions: List[Dict], name: str, passed: bool, detail: str = "") -> None:
    assertions.append({"name": name, "passed": bool(passed), "detail": detail})


def _header_assertion(expected: str, headers: Dict) -> Tuple[bool, str]:
    if ":" in expected:
        key, want = expected.split(":", 1)
    elif "=" in expected:
        key, want = expected.split("=", 1)
    else:
        key, want = expected, ""
    key = key.strip()
    want = want.strip()
    actual = ""
    for hk, hv in headers.items():
        if hk.lower() == key.lower():
            actual = str(hv)
            break
    if not actual:
        return False, f"Header {key} not present"
    if want and actual != want:
        return False, f"Header {key}={actual!r}, expected {want!r}"
    return True, f"Header {key} present"


def _evaluate_http_assertions(probe: Dict, resp, result: Dict) -> None:
    assertions: List[Dict] = []
    expected = int(probe.get("expected_status", 200) or 200)
    _add_assertion(
        assertions,
        "status_code",
        resp.status_code == expected,
        f"HTTP {resp.status_code}, expected {expected}",
    )

    regex = probe.get("body_regex")
    if regex:
        try:
            matched = bool(re.search(regex, resp.text or "", re.IGNORECASE))
            _add_assertion(
                assertions, "body_regex", matched, f"Regex {regex!r} {'matched' if matched else 'not matched'}"
            )
        except re.error as exc:
            _add_assertion(assertions, "body_regex", False, f"Invalid regex: {exc}")

    expected_text = probe.get("expected_text")
    if expected_text:
        matched = expected_text in (resp.text or "")
        _add_assertion(
            assertions, "body_contains", matched, f"Text {expected_text!r} {'found' if matched else 'not found'}"
        )

    expected_header = probe.get("expected_header")
    if expected_header:
        passed, detail = _header_assertion(expected_header, dict(resp.headers or {}))
        _add_assertion(assertions, "header", passed, detail)

    result["assertion_results"] = assertions
    for assertion in assertions:
        if not assertion.get("passed"):
            result["status"] = "down"
            result["error"] = assertion.get("detail") or f"Assertion failed: {assertion.get('name')}"
            break


def _run_http_probe(probe: Dict) -> Dict:
    """HTTP/HTTPS probe — checks status, latency, body regex, TLS cert expiry."""
    if not _REQUESTS_OK and getattr(getattr(_req, "request", None), "_missing_requests", False):
        return {"status": "unknown", "error": "requests library not available"}

    url = probe["url"]
    method = probe.get("method", "GET").upper()
    timeout = probe.get("timeout_sec", _DEFAULT_TIMEOUT)
    headers = _safe_json_loads(probe.get("headers"), {})
    ssl_verify = bool(probe.get("ssl_verify", 1))
    request_body = probe.get("request_body")
    follow_redirects = bool(probe.get("follow_redirects", 1))
    result: Dict = {
        "status": "up",
        "error": None,
        "tls_warning": None,
        "cert_days_left": None,
        "response_bytes": None,
        "response_sample": "",
        "assertion_results": [],
    }

    t0 = time.monotonic()
    try:
        resp = _req.request(
            method,
            url,
            headers=headers,
            timeout=timeout,
            data=request_body if request_body and method not in ("GET", "HEAD") else None,
            verify=ssl_verify,
            allow_redirects=follow_redirects,
        )
        result["latency_ms"] = (time.monotonic() - t0) * 1000
        result["http_status"] = resp.status_code
        result["response_bytes"] = len(resp.content or b"")
        result["response_sample"] = _response_sample(resp)
        _evaluate_http_assertions(probe, resp, result)

        # TLS certificate expiry check
        if url.startswith("https://"):
            result["cert_days_left"] = _check_cert_expiry(url, ssl_verify=ssl_verify)
            if result["cert_days_left"] is not None and result["cert_days_left"] < 14:
                result["status"] = "degraded"
                result["error"] = result.get("error") or f"TLS cert expires in {result['cert_days_left']} days"

        # Latency SLO check
        slo_ms = probe.get("slo_latency_ms", _DEFAULT_LATENCY_SLO)
        if result["status"] == "up" and result["latency_ms"] > slo_ms:
            result["status"] = "degraded"
            result["error"] = f"Latency {result['latency_ms']:.0f}ms > SLO {slo_ms}ms"

    except _req.exceptions.SSLError as exc:
        # Auto-retry with verify=False when CA bundle is missing
        if ssl_verify:
            log.warning("synthetic_monitor: SSL verify failed for %s, retrying with verify=False: %s", url, exc)
            try:
                t1 = time.monotonic()
                resp = _req.request(
                    method,
                    url,
                    headers=headers,
                    timeout=timeout,
                    data=request_body if request_body and method not in ("GET", "HEAD") else None,
                    verify=False,
                    allow_redirects=follow_redirects,
                )
                result["latency_ms"] = (time.monotonic() - t1) * 1000
                result["http_status"] = resp.status_code
                result["ssl_fallback"] = True
                result["tls_warning"] = (
                    "SSL verification failed, but the endpoint responded using an unverified retry. "
                    "Install CA certificates or disable SSL verification for this probe if this is expected."
                )
                result["response_bytes"] = len(resp.content or b"")
                result["response_sample"] = _response_sample(resp)
                _evaluate_http_assertions(probe, resp, result)

                if url.startswith("https://"):
                    result["cert_days_left"] = _check_cert_expiry(url, ssl_verify=False)
                    if result["cert_days_left"] is not None and result["cert_days_left"] < 14:
                        result["status"] = "degraded"
                        result["error"] = result.get("error") or f"TLS cert expires in {result['cert_days_left']} days"

                slo_ms = probe.get("slo_latency_ms", _DEFAULT_LATENCY_SLO)
                if result["status"] == "up" and result["latency_ms"] > slo_ms:
                    result["status"] = "degraded"
                    result["error"] = f"Latency {result['latency_ms']:.0f}ms > SLO {slo_ms}ms"

                return result
            except Exception as retry_exc:
                log.warning("synthetic_monitor: SSL fallback also failed for %s: %s", url, retry_exc)

        result["latency_ms"] = (time.monotonic() - t0) * 1000
        result["status"] = "down"
        result["error"] = f"SSL error: {exc}"
    except _req.exceptions.ConnectionError as exc:
        result["latency_ms"] = (time.monotonic() - t0) * 1000
        result["status"] = "down"
        result["error"] = f"Connection error: {exc}"
    except _req.exceptions.Timeout:
        result["latency_ms"] = timeout * 1000
        result["status"] = "down"
        result["error"] = f"Timeout after {timeout}s"
    except Exception as exc:
        result["latency_ms"] = (time.monotonic() - t0) * 1000
        result["status"] = "down"
        result["error"] = str(exc)

    return result


def _run_tcp_probe(probe: Dict) -> Dict:
    """TCP connectivity probe — parses host:port from url."""
    url = probe["url"]
    timeout = probe.get("timeout_sec", _DEFAULT_TIMEOUT)
    result: Dict = {"status": "up", "error": None, "http_status": None, "cert_days_left": None}

    parsed = urlparse(url if "://" in url else f"tcp://{url}")
    host = parsed.hostname
    port = parsed.port or 80

    t0 = time.monotonic()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        result["latency_ms"] = (time.monotonic() - t0) * 1000
    except socket.timeout:
        result["latency_ms"] = timeout * 1000
        result["status"] = "down"
        result["error"] = f"TCP timeout connecting to {host}:{port}"
    except Exception as exc:
        result["latency_ms"] = (time.monotonic() - t0) * 1000
        result["status"] = "down"
        result["error"] = str(exc)

    return result


def _run_dns_probe(probe: Dict) -> Dict:
    """DNS resolution probe — resolves probe.url as a hostname."""
    hostname = probe["url"].replace("dns://", "").strip().rstrip("/")
    timeout = probe.get("timeout_sec", _DEFAULT_TIMEOUT)
    result: Dict = {"status": "up", "error": None, "http_status": None, "cert_days_left": None}

    t0 = time.monotonic()
    try:
        socket.setdefaulttimeout(timeout)
        addrs = socket.getaddrinfo(hostname, None)
        result["latency_ms"] = (time.monotonic() - t0) * 1000
        if not addrs:
            result["status"] = "down"
            result["error"] = f"DNS: no records for {hostname}"
    except socket.gaierror as exc:
        result["latency_ms"] = (time.monotonic() - t0) * 1000
        result["status"] = "down"
        result["error"] = f"DNS resolution failed: {exc}"
    except Exception as exc:
        result["latency_ms"] = (time.monotonic() - t0) * 1000
        result["status"] = "down"
        result["error"] = str(exc)
    finally:
        socket.setdefaulttimeout(None)

    return result


def _parse_cert_notafter(der: bytes) -> str:
    """Extract notAfter string from DER-encoded certificate bytes.

    Tries the `cryptography` library first (widely available), then falls back
    to an `openssl` subprocess (available in the Linux container image).
    Returns a string in strptime-compatible format or empty string on failure.
    """
    try:
        from cryptography import x509 as _x509

        cert = _x509.load_der_x509_certificate(der)
        try:
            dt = cert.not_valid_after_utc
        except AttributeError:
            dt = cert.not_valid_after.replace(tzinfo=timezone.utc)
        return dt.strftime("%b %d %H:%M:%S %Y GMT")
    except ImportError:
        pass
    except Exception:
        return ""
    try:
        import subprocess
        import tempfile
        import os as _os

        with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as f:
            f.write(der)
            tmp = f.name
        try:
            out = subprocess.check_output(
                ["openssl", "x509", "-inform", "DER", "-noout", "-enddate", "-in", tmp],
                timeout=5,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            return out.split("=", 1)[-1].strip()
        finally:
            _os.unlink(tmp)
    except Exception:
        return ""


def _check_cert_expiry(url: str, ssl_verify: bool = True) -> Optional[int]:
    """Returns days until TLS certificate expires for the given HTTPS URL.

    When ssl_verify=False (self-signed / internal certs) the chain is not
    verified but the raw DER cert is still fetched and decoded for expiry.
    """
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port or 443

        if ssl_verify:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
                s.settimeout(5)
                s.connect((host, port))
                expiry_str = (s.getpeercert() or {}).get("notAfter", "")
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
                s.settimeout(5)
                s.connect((host, port))
                der = s.getpeercert(binary_form=True)
            if not der:
                return None
            expiry_str = _parse_cert_notafter(der)

        if not expiry_str:
            return None
        expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        return max(0, (expiry - now).days)
    except Exception:
        return None


def run_probe(probe: Dict, persist: bool = True) -> Dict:
    """
    Execute a single probe and persist the result.
    Returns the result dict with keys: status, latency_ms, http_status, error, cert_days_left.
    """
    probe = dict(probe or {})
    ptype = probe.get("probe_type", "http").lower()
    try:
        probe["url"] = normalize_probe_url(probe.get("url", ""), ptype)
    except Exception as exc:
        result = {
            "status": "down",
            "latency_ms": None,
            "http_status": None,
            "error": str(exc),
            "cert_days_left": None,
        }
        result["probe_id"] = probe.get("id", 0)
        result["probe_name"] = probe.get("name", "preview")
        result["url"] = probe.get("url", "")
        result["ts"] = _utc_now_iso()
        return result
    try:
        if ptype in ("http", "https"):
            result = _run_http_probe(probe)
        elif ptype == "tcp":
            result = _run_tcp_probe(probe)
        elif ptype == "dns":
            result = _run_dns_probe(probe)
        else:
            result = _run_http_probe(probe)
    except Exception as exc:
        result = {"status": "down", "latency_ms": None, "http_status": None, "error": str(exc), "cert_days_left": None}

    result["probe_id"] = probe.get("id", 0)
    result["probe_name"] = probe.get("name", "preview")
    result["url"] = probe.get("url", "")
    result["ts"] = _utc_now_iso()

    # Persist
    try:
        if not persist or not probe.get("id"):
            return result
        with _db_lock:
            _db().execute(
                """INSERT INTO probe_results
                   (probe_id, ts, status, latency_ms, http_status, error_msg, cert_days_left,
                    response_bytes, response_sample, assertion_results)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    probe.get("id"),
                    result["ts"],
                    result["status"],
                    result.get("latency_ms"),
                    result.get("http_status"),
                    result.get("error"),
                    result.get("cert_days_left"),
                    result.get("response_bytes"),
                    result.get("response_sample"),
                    json.dumps(result.get("assertion_results") or []),
                ),
            )
            _db().commit()
        # Prune old results (keep 7 days)
        cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        with _db_lock:
            _db().execute("DELETE FROM probe_results WHERE ts < ?", (cutoff,))
            _db().commit()
    except Exception as exc:
        log.warning("synthetic_monitor: failed to persist result: %s", exc)

    return result


def run_all_probes() -> List[Dict]:
    """Run all enabled probes and return results."""
    return [run_probe(p) for p in list_probes(enabled_only=True)]


# ---------------------------------------------------------------------------
# SLO / Error Budget
# ---------------------------------------------------------------------------


def compute_slo(probe_id: int, window_hours: int = 24) -> Dict:
    """
    Compute SLO metrics for a probe over the given window.

    Returns:
        availability_pct   float  — percentage of 'up' results
        error_budget_pct   float  — remaining error budget as % of window
        error_budget_min   float  — remaining error budget in minutes
        p50_ms / p95_ms / p99_ms float — latency percentiles
        total_checks       int
        down_checks        int
        degraded_checks    int
        slo_target_pct     float  — configured target
        slo_met            bool
    """
    probe = get_probe(probe_id)
    if not probe:
        return {"error": f"Probe {probe_id} not found"}

    cutoff = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
    rows = (
        _db()
        .execute(
            "SELECT status, latency_ms FROM probe_results WHERE probe_id=? AND ts>=? ORDER BY ts",
            (probe_id, cutoff),
        )
        .fetchall()
    )

    if not rows:
        latency_target = int(probe.get("slo_latency_ms", _DEFAULT_LATENCY_SLO) or _DEFAULT_LATENCY_SLO)
        return {
            "probe_id": probe_id,
            "probe_name": probe["name"],
            "probe_url": probe["url"],
            "window_hours": window_hours,
            "total_checks": 0,
            "up_checks": 0,
            "down_checks": 0,
            "degraded_checks": 0,
            "availability_pct": None,
            "slo_target_pct": probe.get("slo_target_pct", _DEFAULT_SLO_PCT),
            "slo_met": None,
            "error_budget_pct": None,
            "error_budget_min": None,
            "budget_exhausted": False,
            "latency_slo_ms": latency_target,
            "latency_slo_met": None,
            "latency_breached": False,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "error": "No data in window",
        }

    total = len(rows)
    up = sum(1 for r in rows if r["status"] == "up")
    down = sum(1 for r in rows if r["status"] == "down")
    degraded = sum(1 for r in rows if r["status"] == "degraded")
    avail = (up / total) * 100

    target = probe.get("slo_target_pct", _DEFAULT_SLO_PCT)
    latency_target = int(probe.get("slo_latency_ms", _DEFAULT_LATENCY_SLO) or _DEFAULT_LATENCY_SLO)
    allowed_downtime_pct = 100 - target
    actual_downtime_pct = 100 - avail
    budget_remaining_pct = allowed_downtime_pct - actual_downtime_pct
    budget_min = budget_remaining_pct / 100 * window_hours * 60

    latencies = sorted([r["latency_ms"] for r in rows if r["latency_ms"] is not None])

    def percentile(arr, p):
        if not arr:
            return None
        idx = int(len(arr) * p / 100)
        return arr[min(idx, len(arr) - 1)]

    p50_ms = percentile(latencies, 50)
    p95_ms = percentile(latencies, 95)
    p99_ms = percentile(latencies, 99)
    latency_breached = p99_ms is not None and p99_ms > latency_target

    return {
        "probe_id": probe_id,
        "probe_name": probe["name"],
        "probe_url": probe["url"],
        "window_hours": window_hours,
        "total_checks": total,
        "up_checks": up,
        "down_checks": down,
        "degraded_checks": degraded,
        "availability_pct": round(avail, 4),
        "slo_target_pct": target,
        "slo_met": avail >= target,
        "error_budget_pct": round(budget_remaining_pct, 4),
        "error_budget_min": round(budget_min, 1),
        "budget_exhausted": budget_remaining_pct < 0,
        "latency_slo_ms": latency_target,
        "latency_slo_met": not latency_breached,
        "latency_breached": latency_breached,
        "p50_ms": p50_ms,
        "p95_ms": p95_ms,
        "p99_ms": p99_ms,
    }


def _decode_result_row(row) -> Optional[Dict]:
    if not row:
        return None
    result = dict(row)
    raw = result.get("assertion_results")
    if isinstance(raw, str):
        try:
            result["assertion_results"] = json.loads(raw or "[]")
        except Exception:
            result["assertion_results"] = []
    return result


def _decode_probe(probe: Optional[Dict]) -> Optional[Dict]:
    if not probe:
        return None
    if isinstance(probe.get("headers"), str):
        probe["headers"] = _safe_json_loads(probe.get("headers"), {})
    probe["ssl_verify"] = bool(probe.get("ssl_verify", 1))
    probe["follow_redirects"] = bool(probe.get("follow_redirects", 1))
    return probe


def get_probe_status(probe_id: int) -> Dict:
    """Latest result + SLO summary for one probe."""
    row = (
        _db()
        .execute(
            "SELECT * FROM probe_results WHERE probe_id=? ORDER BY ts DESC LIMIT 1",
            (probe_id,),
        )
        .fetchone()
    )
    slo = compute_slo(probe_id, window_hours=24)
    probe = _decode_probe(get_probe(probe_id))
    return {
        "probe": probe,
        "latest": _decode_result_row(row),
        "slo_24h": slo,
    }


def get_all_status() -> List[Dict]:
    """Status summary for every probe."""
    return [get_probe_status(p["id"]) for p in list_probes()]


def probe_window_counts(probe_id: int, windows: List[int], now: float) -> Dict[int, tuple[int, int]]:
    """Count checks and successful checks from one snapshot, without loading response bodies."""
    durations = list(dict.fromkeys(windows))
    if not durations:
        return {}
    # Timestamps can be SQLite UTC strings or ISO 8601 with offsets. Keep the
    # index on (probe_id, ts) useful and compare the exact boundaries in UTC.
    earliest = datetime.fromtimestamp(now - max(durations), timezone.utc) - timedelta(days=1)
    columns = ", ".join(
        "COUNT(CASE WHEN observed >= julianday(?, 'unixepoch') THEN 1 END), "
        "COUNT(CASE WHEN observed >= julianday(?, 'unixepoch') AND status = 'up' THEN 1 END)"
        for _ in durations
    )
    cutoffs = [now - seconds for seconds in durations for _ in range(2)]
    counts = _db().execute(
        f"SELECT {columns} FROM (SELECT julianday(ts) AS observed, status FROM probe_results "
        "WHERE probe_id = ? AND ts >= ?) WHERE observed <= julianday(?, 'unixepoch')",
        (*cutoffs, probe_id, earliest.date().isoformat(), now),
    ).fetchone()
    return {seconds: (counts[2 * i], counts[2 * i + 1]) for i, seconds in enumerate(durations)}


def get_probe_history(probe_id: int, limit: int = 100) -> List[Dict]:
    rows = (
        _db()
        .execute(
            "SELECT * FROM probe_results WHERE probe_id=? ORDER BY ts DESC LIMIT ?",
            (probe_id, limit),
        )
        .fetchall()
    )
    return [_decode_result_row(r) for r in rows]


# ---------------------------------------------------------------------------
# Postman-compatible helpers
# ---------------------------------------------------------------------------


def preview_probe(config: Dict) -> Dict:
    """Run an unsaved Postman-style request config without persisting results."""
    probe = {
        "id": 0,
        "name": config.get("name") or "Preview",
        "url": config.get("url") or "",
        "probe_type": config.get("probe_type", "http"),
        "method": (config.get("method") or "GET").upper(),
        "expected_status": int(config.get("expected_status", 200) or 200),
        "body_regex": config.get("body_regex"),
        "timeout_sec": int(config.get("timeout_sec", _DEFAULT_TIMEOUT) or _DEFAULT_TIMEOUT),
        "slo_latency_ms": int(config.get("slo_latency_ms", _DEFAULT_LATENCY_SLO) or _DEFAULT_LATENCY_SLO),
        "headers": json.dumps(config.get("headers") or {}),
        "ssl_verify": bool(config.get("ssl_verify", True)),
        "request_body": config.get("request_body"),
        "expected_text": config.get("expected_text"),
        "expected_header": config.get("expected_header"),
        "follow_redirects": bool(config.get("follow_redirects", True)),
    }
    return run_probe(probe, persist=False)


def _postman_url(raw) -> str:
    if isinstance(raw, str):
        return raw
    if isinstance(raw, dict):
        if raw.get("raw"):
            return raw["raw"]
        protocol = raw.get("protocol") or "https"
        host = ".".join(raw.get("host") or [])
        path = "/".join(raw.get("path") or [])
        return f"{protocol}://{host}/{path}".rstrip("/")
    return ""


def _iter_postman_items(items: List[Dict], prefix: str = ""):
    for item in items or []:
        name = item.get("name", "request")
        if item.get("item"):
            yield from _iter_postman_items(item.get("item") or [], f"{prefix}{name}/")
            continue
        request = item.get("request") or {}
        if not request:
            continue
        yield f"{prefix}{name}", request


def import_postman_collection(collection: Dict, defaults: Optional[Dict] = None) -> Dict:
    """Import requests from a Postman collection as HTTP synthetic probes."""
    defaults = defaults or {}
    imported: List[int] = []
    skipped: List[str] = []
    for name, request in _iter_postman_items(collection.get("item") or []):
        url = _postman_url(request.get("url"))
        if not url:
            skipped.append(name)
            continue
        headers = {
            h.get("key"): h.get("value", "")
            for h in request.get("header", []) or []
            if h.get("key") and not h.get("disabled")
        }
        body = request.get("body") or {}
        request_body = body.get("raw") if body.get("mode") == "raw" else None
        probe_id = add_probe(
            name=name[-160:],
            url=url,
            probe_type="http",
            method=(request.get("method") or "GET").upper(),
            expected_status=int(defaults.get("expected_status", 200) or 200),
            timeout_sec=int(defaults.get("timeout_sec", _DEFAULT_TIMEOUT) or _DEFAULT_TIMEOUT),
            interval_sec=int(defaults.get("interval_sec", _DEFAULT_INTERVAL) or _DEFAULT_INTERVAL),
            slo_target_pct=float(defaults.get("slo_target_pct", _DEFAULT_SLO_PCT) or _DEFAULT_SLO_PCT),
            slo_latency_ms=int(defaults.get("slo_latency_ms", _DEFAULT_LATENCY_SLO) or _DEFAULT_LATENCY_SLO),
            tags=defaults.get("tags", "postman"),
            headers=headers,
            ssl_verify=bool(defaults.get("ssl_verify", True)),
            request_body=request_body,
            follow_redirects=bool(defaults.get("follow_redirects", True)),
        )
        imported.append(probe_id)
    return {"imported": len(imported), "ids": imported, "skipped": skipped}


def export_postman_collection() -> Dict:
    """Export configured HTTP probes as a Postman v2.1 collection."""
    items = []
    for probe in list_probes():
        probe = _decode_probe(probe) or {}
        if (probe.get("probe_type") or "http").lower() not in {"http", "https"}:
            continue
        headers = [{"key": str(k), "value": str(v), "type": "text"} for k, v in (probe.get("headers") or {}).items()]
        request: Dict = {
            "method": (probe.get("method") or "GET").upper(),
            "header": headers,
            "url": {"raw": probe.get("url", "")},
        }
        if probe.get("request_body"):
            request["body"] = {"mode": "raw", "raw": probe.get("request_body")}
        items.append({"name": probe.get("name") or f"Probe {probe.get('id')}", "request": request})
    return {
        "info": {
            "name": "K8s AI SRE Synthetic Probes",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": items,
    }


# ---------------------------------------------------------------------------
# Background scheduler
# ---------------------------------------------------------------------------


class _Scheduler(threading.Thread):
    """Simple background thread that runs enabled probes on their interval."""

    def __init__(self):
        super().__init__(daemon=True, name="synthetic-scheduler")
        self._stop_event = threading.Event()
        self._last_run: Dict[int, float] = {}

    def stop(self):
        self._stop_event.set()

    def run(self):
        log.info("synthetic_monitor: scheduler started")
        while not self._stop_event.is_set():
            try:
                probes = list_probes(enabled_only=True)
                now = time.monotonic()
                for p in probes:
                    interval = p.get("interval_sec", _DEFAULT_INTERVAL)
                    last = self._last_run.get(p["id"], 0)
                    if now - last >= interval:
                        try:
                            run_probe(p)
                        except Exception as exc:
                            log.debug("synthetic_monitor probe %s error: %s", p["id"], exc)
                        self._last_run[p["id"]] = now
            except Exception as exc:
                log.warning("synthetic_monitor scheduler tick error: %s", exc)
            self._stop_event.wait(timeout=10)
        log.info("synthetic_monitor: scheduler stopped")


_scheduler: Optional[_Scheduler] = None


def start_scheduler() -> None:
    """Start background probe scheduler (idempotent)."""
    global _scheduler
    if _scheduler is None or not _scheduler.is_alive():
        _scheduler = _Scheduler()
        _scheduler.start()


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler:
        _scheduler.stop()
        _scheduler = None


# ---------------------------------------------------------------------------
# Summary builder for LLM injection
# ---------------------------------------------------------------------------


def build_synthetic_summary() -> str:
    """
    Build a concise text summary of all probe statuses and SLOs for
    injection into the LLM cluster prompt.
    """
    probes = list_probes()
    if not probes:
        return "Synthetic monitoring: no probes configured."

    lines = [f"Synthetic Monitoring  ({len(probes)} probes):"]
    critical_issues: List[str] = []

    for p in probes:
        status_data = get_probe_status(p["id"])
        latest = status_data.get("latest")
        slo = status_data.get("slo_24h", {})

        status_str = latest["status"].upper() if latest else "NO DATA"
        avail = slo.get("availability_pct")
        avail_str = f"{avail:.2f}%" if avail is not None else "N/A"
        latency_str = f"P99={slo.get('p99_ms', 0):.0f}ms" if slo.get("p99_ms") else "N/A"
        _budget_val = "EXHAUSTED" if slo.get("budget_exhausted") else f"{slo.get('error_budget_min', 0):.0f}min left"
        budget_str = f"budget={_budget_val}"
        cert_str = ""
        if latest and latest.get("cert_days_left") is not None:
            cert_str = f"  cert={latest['cert_days_left']}d"

        lines.append(
            f"  [{status_str:8}] {p['name']:<30} {p['url'][:50]:<50} "
            f"avail={avail_str}  {latency_str}  {budget_str}{cert_str}"
        )

        if status_str == "DOWN":
            critical_issues.append(
                f"  PROBE DOWN: {p['name']} ({p['url']}) — {(latest or {}).get('error_msg', 'unknown error')}"
            )
        if slo.get("budget_exhausted"):
            critical_issues.append(
                f"  SLO BREACH: {p['name']} availability {avail_str} < target {slo.get('slo_target_pct')}%"
            )

    if critical_issues:
        lines.append("\nCritical issues:")
        lines.extend(critical_issues)

    return "\n".join(lines)
