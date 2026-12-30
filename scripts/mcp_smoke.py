"""Exercise both MCP transports on an isolated, authenticated local release."""

import argparse
import json
import os
from urllib.parse import urljoin, urlsplit

import requests


def check(base):
    origin = urlsplit(base)
    assert origin.hostname in {"localhost", "127.0.0.1", "::1"}
    admin = {"Authorization": "Bearer " + os.environ["BROWSER_ADMIN_TOKEN"]}
    viewer = {"Authorization": "Bearer " + os.environ["BROWSER_VIEWER_TOKEN"]}
    for headers in ({}, viewer):
        for path, method in (("/mcp/sse", "GET"), ("/mcp/messages/", "POST"), ("/api/mcp/call", "POST")):
            with requests.request(method, base + path, headers=headers, stream=True, timeout=10) as resp:
                assert resp.status_code in (401, 403), (path, resp.status_code)
    print("Anonymous and viewer access to tool execution and streams denied")
    api = requests.Session()
    api.headers.update(admin)
    status = api.get(base + "/api/mcp/status", timeout=10).json()
    assert status["mounted"] and status["status"] == "active", status.get("mount_error")
    payload = {"name": "helm_releases", "arguments": {}}
    call = base + "/api/mcp/call"
    assert api.post(call, json={"arguments": []}, timeout=10).status_code == 400
    assert api.post(call, json={"name": "missing"}, timeout=10).json()["ok"] is False
    data = api.post(call, json=payload, timeout=30).json()
    assert data["ok"] and json.loads(data["text"])["releases"]
    print("HTTP inventory, malformed request, and unknown tool passed")
    with api.get(base + "/mcp/sse", stream=True, timeout=40) as response:
        assert response.status_code == 200, response.status_code
        events = (line[6:].decode() for line in response.iter_lines(chunk_size=1) if line.startswith(b"data: "))
        endpoint = urljoin(base, next(events))
        assert urlsplit(endpoint)[:2] == origin[:2] and urlsplit(endpoint).path == "/mcp/messages/"

        def rpc(idx, method, params):
            body = {"jsonrpc": "2.0", "method": method, "params": params}
            if idx is not None:
                body["id"] = idx
            reply = api.post(endpoint, json=body, timeout=20)
            assert reply.status_code in (200, 202), (method, reply.status_code)
            if idx is not None:
                message = json.loads(next(events))
                assert message.get("id") == idx and "result" in message, (method, message.get("error"))
                return message["result"]

        rpc(
            1,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "release-check", "version": "1.0.0"},
            },
        )
        rpc(None, "notifications/initialized", {})
        tools = rpc(2, "tools/list", {})["tools"]
        resources = rpc(3, "resources/list", {})["resources"]
        templates = rpc(4, "resources/templates/list", {})["resourceTemplates"]
        assert len(tools) == status["tools_count"] >= 18 and len(resources) >= 6 and len(templates) >= 2
        assert all(t["inputSchema"]["type"] == "object" for t in tools)
        helm = rpc(5, "tools/call", payload)
        assert not helm.get("isError") and json.loads(helm["content"][0]["text"])["releases"]
        print("Live SSE passed", len(tools), "tools,", len(resources), "resources,", len(templates), "templates")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18867")
    check(parser.parse_args().base_url.rstrip("/"))
