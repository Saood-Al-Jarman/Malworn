"""A PDF writer with no dependencies, used when ReportLab is not installed.

The analysis VM has no internet while samples are present, so the PDF export
must not depend on a package that may be missing. This module writes a plain
text PDF (Helvetica, A4, wrapped lines, page numbers) from the same view that
the HTML and ReportLab exporters use. It never reads or runs the sample.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

PAGE_W, PAGE_H = 595.28, 841.89          # A4 in points
MARGIN = 54
TEXT_W = PAGE_W - 2 * MARGIN
FOOTER_Y = 30

# (font size, bold, space before) for each kind of line
STYLES = {
    "brand": (9, True, 0),
    "title": (22, True, 6),
    "lead": (9.5, False, 4),
    "h2": (14, True, 14),
    "h3": (11, True, 10),
    "body": (9.5, False, 2),
    "mono": (8.5, False, 1),
    "small": (8, False, 1),
}


def _latin1(text: str) -> str:
    """PDF standard fonts use WinAnsi; replace what they cannot show."""
    swaps = {"–": "-", "—": "-", "‘": "'", "’": "'", "“": '"', "”": '"',
             "•": "-", "→": "->", "←": "<-", " ": " ", "…": "..."}
    out = []
    for ch in text:
        ch = swaps.get(ch, ch)
        out.append(ch if all(ord(c) < 256 for c in ch) else "?")
    return "".join(out)


def plain_markdown(text: str) -> str:
    """Show the model's Markdown as plain text: headings, bold and code marks removed."""
    lines = []
    for line in str(text).splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            line = stripped.lstrip("#").strip().upper()
        elif stripped.startswith(("- ", "* ")):
            line = "- " + stripped[2:]
        lines.append(line.replace("**", "").replace("`", ""))
    return "\n".join(lines)


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, size: float, bold: bool) -> list[str]:
    """Wrap on spaces; break very long tokens (hashes, paths) by force."""
    per_char = size * (0.56 if bold else 0.52)
    limit = max(10, int(TEXT_W / per_char))
    lines: list[str] = []
    for raw in text.split("\n"):
        words = raw.split(" ")
        line = ""
        for word in words:
            while len(word) > limit:
                if line:
                    lines.append(line)
                    line = ""
                lines.append(word[:limit])
                word = word[limit:]
            candidate = word if not line else line + " " + word
            if len(candidate) > limit:
                lines.append(line)
                line = word
            else:
                line = candidate
        lines.append(line)
    return lines


class _Doc:
    def __init__(self) -> None:
        self.pages: list[list[str]] = [[]]
        self.y = PAGE_H - MARGIN

    def add(self, kind: str, text: Any) -> None:
        size, bold, before = STYLES[kind]
        self.y -= before
        for line in _wrap(_latin1(str(text)), size, bold):
            if self.y - size * 1.35 < MARGIN:
                self.pages.append([])
                self.y = PAGE_H - MARGIN
            self.y -= size * 1.35
            font = "F2" if bold else ("F3" if kind == "mono" else "F1")
            self.pages[-1].append(
                f"BT /{font} {size} Tf {MARGIN:.2f} {self.y:.2f} Td ({_escape(line)}) Tj ET")

    def rule(self) -> None:
        self.y -= 6
        self.pages[-1].append(f"0.15 0.66 0.57 RG 1.5 w {MARGIN} {self.y:.2f} m {PAGE_W - MARGIN:.2f} {self.y:.2f} l S")
        self.y -= 4

    def build(self) -> bytes:
        objects: list[bytes] = []
        n_pages = len(self.pages)
        # 1 catalog, 2 pages, 3-5 fonts, then (page, content) pairs
        kids = " ".join(f"{6 + 2 * i} 0 R" for i in range(n_pages))
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>".encode())
        for base in ("Helvetica", "Helvetica-Bold", "Courier"):
            objects.append(f"<< /Type /Font /Subtype /Type1 /BaseFont /{base} "
                           f"/Encoding /WinAnsiEncoding >>".encode())
        for i, ops in enumerate(self.pages):
            footer = [f"BT /F1 8 Tf {MARGIN} {FOOTER_Y} Td (MALWORN / STATIC ANALYSIS / EVIDENCE ONLY) Tj ET",
                      f"BT /F1 8 Tf {PAGE_W - MARGIN - 60:.2f} {FOOTER_Y} Td (Page {i + 1} of {n_pages}) Tj ET"]
            stream = "\n".join(ops + footer).encode("latin-1")
            objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                           f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                           f"/Contents {7 + 2 * i} 0 R >>".encode())
            objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n"
                           + stream + b"\nendstream")
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for number, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
        for off in offsets:
            out += f"{off:010d} 00000 n \n".encode()
        out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R "
                f"/Info << /Title (Malworn Static Analysis Report) /Producer (Malworn) >> >>\n"
                f"startxref\n{xref}\n%%EOF\n").encode()
        return bytes(out)


def _rows_text(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> list[str]:
    lines = []
    for row in rows:
        cells = [str(x) for x in row]
        if len(headers) == 2 and len(cells) == 2:
            lines.append(f"{cells[0]}: {cells[1]}")
        else:
            lines.append(" | ".join(f"{h}: {c}" for h, c in zip(headers, cells)))
    return lines


def render_simple_pdf(view: Mapping[str, Any], path: str | Path,
                      follow_ups: Sequence[Mapping[str, Any]] = ()) -> Path:
    """Write the report view (from report_generator.build_view) as a plain PDF."""
    d = _Doc()
    d.add("brand", "MALWORN / ANALYST EVIDENCE REPORT")
    d.add("title", "Static Analysis Report")
    d.add("lead", "Results are attributed to the tools that produced them. "
                  "This document makes no malicious or benign verdict.")
    d.rule()
    for key, label in (("file_name", "File"), ("file_sha256", "SHA-256"), ("file_size", "Size (bytes)"),
                       ("generated_at", "Generated"), ("analysis_id", "Analysis ID"), ("scope", "Scope")):
        d.add("body", f"{label}: {view.get(key, 'Not available')}")
    if view.get("mock_sources"):
        d.add("body", "MOCK DATA SOURCES: " + ", ".join(view["mock_sources"]))

    d.add("h2", "1. AI explanation")
    d.add("small", "Written by the model from the tool results. Check each fact against the tool evidence below.")
    d.add("body", plain_markdown(view.get("commentary") or "No AI commentary supplied."))

    if follow_ups:
        d.add("h2", "2. Follow-up questions")
        for item in follow_ups:
            d.add("h3", "Q: " + str(item.get("question", "")))
            d.add("body", plain_markdown(item.get("answer", "")))
            if item.get("new_tools"):
                d.add("small", "Ran: " + ", ".join(map(str, item["new_tools"])))
    n = 3 if follow_ups else 2

    d.add("h2", f"{n}. Execution overview")
    for label, value in (("Tools selected", len(view.get("selected", []))),
                         ("Successful calls", view.get("successful_calls", 0)),
                         ("Failed calls", view.get("failed_call_count", 0)),
                         ("Skipped calls", view.get("skipped_call_count", 0)),
                         ("Attributed facts", view.get("total_facts", 0))):
        d.add("body", f"{label}: {value}")

    d.add("h2", f"{n + 1}. Tool evidence")
    for s in view.get("sections", []):
        d.add("h3", f"{s['title']}  |  {s['status_label']}")
        d.add("small", f"Source: {s['tool']}   /   Call ID: {s['call_id']}")
        if s["status"] == "failure":
            d.add("body", "Not available: the tool returned a failure. No findings are shown for this call.")
        elif s["status"] == "skipped":
            d.add("body", "The tool call was skipped; no findings are shown.")
        for block in s.get("tables", []):
            d.add("small", block["title"])
            for line in _rows_text(block["headers"], block["rows"]):
                d.add("mono", line)
        for warning in s.get("warnings", []):
            d.add("small", "Tool warning: " + warning)
        if s.get("error"):
            d.add("small", "Tool error: " + s["error"])
        if s.get("provenance"):
            d.add("small", "Execution metadata: " + json.dumps(s["provenance"], ensure_ascii=False))

    d.add("h2", f"{n + 2}. Analysis limitations")
    d.add("body", "Static-only evidence. A missing VirusTotal record or zero detections is not proof of safety. "
                  "Packing indicators alone do not prove maliciousness. No threat verdict is generated by this report.")
    d.add("small", f"JSON contract: {view.get('schema_version', '')}")
    d.add("small", str(view.get("notice", "")))

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(d.build())
    return target
