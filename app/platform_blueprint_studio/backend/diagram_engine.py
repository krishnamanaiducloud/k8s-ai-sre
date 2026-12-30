"""Renderer and export engine for canonical architecture graphs."""

from __future__ import annotations

import base64
import html
import json
import math
import struct
import zlib
from typing import Any, Dict, List, Tuple

from .models import canonicalize


PALETTE = {
    "app": ("#134e4a", "#5eead4"),
    "data": ("#422006", "#fbbf24"),
    "messaging": ("#3b0764", "#c084fc"),
    "network": ("#1e3a8a", "#93c5fd"),
    "security": ("#7f1d1d", "#fca5a5"),
    "observability": ("#164e63", "#67e8f9"),
    "cicd": ("#312e81", "#a5b4fc"),
    "infrastructure": ("#374151", "#d1d5db"),
    "platform": ("#064e3b", "#86efac"),
    "docker": ("#0f172a", "#94a3b8"),
    "storage": ("#713f12", "#fde68a"),
    "kubernetes": ("#1e40af", "#bfdbfe"),
}


def layout(graph: Dict[str, Any]) -> Dict[str, Any]:
    graph = canonicalize(graph)
    columns = {
        "cicd": 0,
        "infrastructure": 0,
        "network": 1,
        "platform": 1,
        "kubernetes": 2,
        "app": 3,
        "docker": 3,
        "messaging": 4,
        "data": 4,
        "storage": 4,
        "security": 5,
        "observability": 5,
    }
    buckets: Dict[int, List[Dict[str, Any]]] = {}
    for node in graph["nodes"]:
        col = columns.get(node.get("category"), 2)
        buckets.setdefault(col, []).append(node)
    for col, items in buckets.items():
        for row, item in enumerate(items):
            item["position"] = {"x": 70 + col * 220, "y": 70 + row * 115}
    width = max([n["position"]["x"] for n in graph["nodes"]] or [900]) + 220
    height = max([n["position"]["y"] for n in graph["nodes"]] or [600]) + 130
    graph["metadata"]["canvas"] = {"width": width, "height": height}
    return graph


def render_svg(graph: Dict[str, Any]) -> str:
    graph = layout(graph)
    canvas = graph["metadata"].get("canvas", {})
    width = int(canvas.get("width") or 1200)
    height = int(canvas.get("height") or 800)
    node_map = {n["id"]: n for n in graph["nodes"]}
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        "<defs>",
        '<marker id="arrow" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="#64748b"/></marker>',
        '<filter id="shadow" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="4" stdDeviation="4" flood-color="#020617" flood-opacity="0.35"/></filter>',
        "</defs>",
        '<rect width="100%" height="100%" fill="#0b0e14"/>',
        '<text x="28" y="34" fill="#e2e8f0" font-size="18" font-family="Inter,Segoe UI,sans-serif" font-weight="700">Platform Blueprint Studio</text>',
    ]
    for edge in graph["edges"]:
        s = node_map.get(edge.get("source"))
        t = node_map.get(edge.get("target"))
        if not s or not t:
            continue
        x1 = s["position"]["x"] + 160
        y1 = s["position"]["y"] + 36
        x2 = t["position"]["x"]
        y2 = t["position"]["y"] + 36
        mid = (x1 + x2) / 2
        parts.append(
            f'<path d="M{x1},{y1} C{mid},{y1} {mid},{y2} {x2},{y2}" stroke="#64748b" stroke-width="1.6" fill="none" marker-end="url(#arrow)"/>'
        )
        if edge.get("label"):
            parts.append(
                f'<text x="{mid}" y="{(y1 + y2) / 2 - 5}" fill="#94a3b8" font-size="10" text-anchor="middle" font-family="Inter,Segoe UI,sans-serif">{html.escape(str(edge["label"])[:28])}</text>'
            )
    for item in graph["nodes"]:
        x = item["position"]["x"]
        y = item["position"]["y"]
        fill, stroke = PALETTE.get(item.get("category"), ("#1f2937", "#94a3b8"))
        label = html.escape(str(item.get("label") or item["id"]))
        ntype = html.escape(str(item.get("type") or "component"))
        parts.append(f'<g data-node-id="{html.escape(item["id"])}" filter="url(#shadow)">')
        parts.append(
            f'<rect x="{x}" y="{y}" width="160" height="72" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.4"/>'
        )
        parts.append(f'<circle cx="{x + 18}" cy="{y + 20}" r="7" fill="{stroke}" opacity="0.85"/>')
        parts.append(
            f'<text x="{x + 32}" y="{y + 24}" fill="#f8fafc" font-size="12" font-family="Inter,Segoe UI,sans-serif" font-weight="700">{label[:38]}</text>'
        )
        parts.append(
            f'<text x="{x + 14}" y="{y + 51}" fill="#cbd5e1" font-size="10" font-family="Inter,Segoe UI,sans-serif">{ntype[:34]}</text>'
        )
        parts.append("</g>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_mermaid(graph: Dict[str, Any]) -> str:
    graph = canonicalize(graph)
    lines = ["flowchart LR"]
    for node in graph["nodes"]:
        label = str(node.get("label") or node["id"]).replace('"', "'")
        lines.append(f'  {node["id"].replace("-", "_")}["{label}"]')
    for edge in graph["edges"]:
        label = str(edge.get("label") or edge.get("type") or "")
        left = edge["source"].replace("-", "_")
        right = edge["target"].replace("-", "_")
        lines.append(f'  {left} -- "{label}" --> {right}' if label else f"  {left} --> {right}")
    return "\n".join(lines) + "\n"


def render_plantuml(graph: Dict[str, Any]) -> str:
    graph = canonicalize(graph)
    lines = ["@startuml", "skinparam componentStyle rectangle", "left to right direction"]
    for node in graph["nodes"]:
        alias = node["id"].replace("-", "_")
        label = str(node.get("label") or node["id"]).replace('"', "'")
        lines.append(f'component "{label}" as {alias}')
    for edge in graph["edges"]:
        label = str(edge.get("label") or edge.get("type") or "").replace('"', "'")
        lines.append(f"{edge['source'].replace('-', '_')} --> {edge['target'].replace('-', '_')} : {label}")
    lines.append("@enduml")
    return "\n".join(lines) + "\n"


def render_drawio(graph: Dict[str, Any]) -> str:
    graph = layout(graph)
    cells = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
    ]
    for node in graph["nodes"]:
        x = int(node["position"]["x"])
        y = int(node["position"]["y"])
        value = html.escape(str(node.get("label") or node["id"]))
        style = "rounded=1;whiteSpace=wrap;html=1;fillColor=#1f2937;fontColor=#ffffff;strokeColor=#38bdf8;"
        cells.append(
            f'<mxCell id="{html.escape(node["id"])}" value="{value}" style="{style}" vertex="1" parent="1"><mxGeometry x="{x}" y="{y}" width="160" height="72" as="geometry"/></mxCell>'
        )
    for edge in graph["edges"]:
        value = html.escape(str(edge.get("label") or ""))
        cells.append(
            f'<mxCell id="{html.escape(edge["id"])}" value="{value}" style="endArrow=block;html=1;rounded=1;strokeColor=#64748b;" edge="1" parent="1" source="{html.escape(edge["source"])}" target="{html.escape(edge["target"])}"><mxGeometry relative="1" as="geometry"/></mxCell>'
        )
    return (
        '<mxfile host="K8s AI SRE"><diagram name="Platform Blueprint"><mxGraphModel><root>'
        + "".join(cells)
        + "</root></mxGraphModel></diagram></mxfile>"
    )


def render_react_flow(graph: Dict[str, Any]) -> Dict[str, Any]:
    graph = layout(graph)
    return {
        "nodes": [
            {
                "id": n["id"],
                "position": n.get("position", {"x": 0, "y": 0}),
                "data": {
                    "label": n.get("label"),
                    "type": n.get("type"),
                    "category": n.get("category"),
                    "metadata": n.get("metadata", {}),
                },
                "type": "default",
            }
            for n in graph["nodes"]
        ],
        "edges": [
            {
                "id": e["id"],
                "source": e["source"],
                "target": e["target"],
                "label": e.get("label") or e.get("type"),
                "type": "smoothstep",
                "data": e.get("metadata", {}),
            }
            for e in graph["edges"]
        ],
        "viewport": {"x": 0, "y": 0, "zoom": 1},
    }


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def _draw_rect(
    buf: bytearray, width: int, height: int, x: int, y: int, w: int, h: int, color: Tuple[int, int, int]
) -> None:
    r, g, b = color
    for yy in range(max(0, y), min(height, y + h)):
        for xx in range(max(0, x), min(width, x + w)):
            i = (yy * width + xx) * 3
            buf[i : i + 3] = bytes((r, g, b))


def _draw_line(
    buf: bytearray, width: int, height: int, x1: int, y1: int, x2: int, y2: int, color: Tuple[int, int, int]
) -> None:
    dx = abs(x2 - x1)
    dy = -abs(y2 - y1)
    sx = 1 if x1 < x2 else -1
    sy = 1 if y1 < y2 else -1
    err = dx + dy
    while True:
        if 0 <= x1 < width and 0 <= y1 < height:
            i = (y1 * width + x1) * 3
            buf[i : i + 3] = bytes(color)
        if x1 == x2 and y1 == y2:
            break
        e2 = 2 * err
        if e2 >= dy:
            err += dy
            x1 += sx
        if e2 <= dx:
            err += dx
            y1 += sy


def render_png_data_uri(graph: Dict[str, Any]) -> str:
    graph = layout(graph)
    canvas = graph["metadata"].get("canvas", {})
    width = min(1600, max(640, int(canvas.get("width") or 1200)))
    height = min(1200, max(420, int(canvas.get("height") or 800)))
    buf = bytearray([11, 14, 20] * width * height)
    node_map = {n["id"]: n for n in graph["nodes"]}
    for edge in graph["edges"]:
        s = node_map.get(edge.get("source"))
        t = node_map.get(edge.get("target"))
        if not s or not t:
            continue
        _draw_line(
            buf,
            width,
            height,
            int(s["position"]["x"] + 80),
            int(s["position"]["y"] + 36),
            int(t["position"]["x"] + 80),
            int(t["position"]["y"] + 36),
            (100, 116, 139),
        )
    for n in graph["nodes"]:
        x, y = int(n["position"]["x"]), int(n["position"]["y"])
        _, stroke = PALETTE.get(n.get("category"), ("#1f2937", "#94a3b8"))
        rgb = tuple(int(stroke.lstrip("#")[i : i + 2], 16) for i in (0, 2, 4))
        _draw_rect(buf, width, height, x, y, 155, 68, (31, 41, 55))
        _draw_rect(buf, width, height, x, y, 155, 4, rgb)
        _draw_rect(buf, width, height, x + 10, y + 15, 18, 18, rgb)
    raw = b"".join(b"\x00" + bytes(buf[y * width * 3 : (y + 1) * width * 3]) for y in range(height))
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + _png_chunk(b"IDAT", zlib.compress(raw, 9))
        + _png_chunk(b"IEND", b"")
    )
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


def _pdf_escape(value: Any) -> str:
    text = str(value or "")
    text = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in text)
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")[:80]


def render_pdf_data_uri(graph: Dict[str, Any]) -> str:
    graph = layout(graph)
    page_w, page_h = 842, 595
    canvas = graph["metadata"].get("canvas", {})
    scale_x = (page_w - 72) / max(float(canvas.get("width") or 1200), 1.0)
    scale_y = (page_h - 96) / max(float(canvas.get("height") or 800), 1.0)
    scale = min(scale_x, scale_y)

    def px(x: float) -> float:
        return 36 + x * scale

    def py(y: float) -> float:
        return page_h - 54 - y * scale

    commands = [
        "0.043 0.055 0.078 rg 0 0 842 595 re f",
        "0.886 0.929 0.984 rg BT /F1 18 Tf 36 560 Td (Platform Blueprint Studio) Tj ET",
    ]
    node_map = {n["id"]: n for n in graph["nodes"]}
    for item in graph["edges"]:
        s = node_map.get(item.get("source"))
        t = node_map.get(item.get("target"))
        if not s or not t:
            continue
        commands.append(
            f"0.392 0.455 0.545 RG 1 w {px(s['position']['x'] + 80):.1f} {py(s['position']['y'] + 36):.1f} m {px(t['position']['x'] + 80):.1f} {py(t['position']['y'] + 36):.1f} l S"
        )
    for item in graph["nodes"]:
        x = px(item["position"]["x"])
        y = py(item["position"]["y"] + 72)
        w = 150 * scale
        h = 68 * scale
        commands.append(f"0.122 0.161 0.216 rg 0.220 0.827 0.969 RG 1 w {x:.1f} {y:.1f} {w:.1f} {h:.1f} re B")
        commands.append(
            f"0.973 0.980 0.988 rg BT /F1 9 Tf {x + 8:.1f} {y + h - 16:.1f} Td ({_pdf_escape(item.get('label') or item.get('id'))}) Tj ET"
        )
        commands.append(
            f"0.741 0.776 0.831 rg BT /F1 7 Tf {x + 8:.1f} {y + 12:.1f} Td ({_pdf_escape(item.get('type'))}) Tj ET"
        )
    stream = "\n".join(commands).encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{i} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    xref = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
    return "data:application/pdf;base64," + base64.b64encode(bytes(pdf)).decode("ascii")


def render_all(graph: Dict[str, Any]) -> Dict[str, Any]:
    graph = layout(graph)
    svg = render_svg(graph)
    return {
        "architecture_json": graph,
        "svg": svg,
        "png": render_png_data_uri(graph),
        "pdf": render_pdf_data_uri(graph),
        "mermaid": render_mermaid(graph),
        "plantuml": render_plantuml(graph),
        "drawio": render_drawio(graph),
        "react_flow": render_react_flow(graph),
    }


def export_bundle(graph: Dict[str, Any]) -> Dict[str, Any]:
    rendered = render_all(graph)
    rendered["json"] = json.dumps(rendered["architecture_json"], indent=2)
    return rendered
