"""The dependency-free PDF writer used when ReportLab is missing."""

import re

from malworn.detection.simple_pdf import _escape, _latin1, _wrap, render_simple_pdf

VIEW = {
    "file_name": "launcher_upx.exe", "file_sha256": "a" * 64, "file_size": "8704",
    "generated_at": "2026-12-04T00:00:00Z", "analysis_id": "x", "scope": "static_only",
    "commentary": "Packed with UPX [packing_indicators]. Not a verdict — check the tools.",
    "selected": ["hashes"], "successful_calls": 1, "failed_call_count": 0, "skipped_call_count": 0,
    "total_facts": 1, "schema_version": "0.3.2", "notice": "No verdict.", "mock_sources": [],
    "sections": [{"title": "Hashes", "tool": "hashes", "call_id": "c1", "status": "success",
                  "status_label": "Success", "warnings": [], "error": None, "provenance": {},
                  "tables": [{"title": "Digests", "headers": ["Field", "Value"],
                              "rows": [["sha256", "b" * 200]]}]}],
}


def test_writes_a_valid_looking_pdf(tmp_path):
    out = render_simple_pdf(VIEW, tmp_path / "r.pdf", [{"question": "Packed?", "answer": "Yes [sections]."}])
    data = out.read_bytes()
    assert data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF")
    # the xref offsets point at real objects
    xref = int(re.search(rb"startxref\n(\d+)", data).group(1))
    assert data[xref:xref + 4] == b"xref"
    for off in re.findall(rb"(\d{10}) 00000 n", data):
        assert re.match(rb"\d+ 0 obj", data[int(off):int(off) + 12])
    assert b"(Q: Packed?) Tj" in data
    assert b"Page 1 of" in data


def test_long_tokens_are_broken_and_text_is_escaped():
    lines = _wrap("x" * 500, 9.5, False)
    assert len(lines) > 1 and all(len(line) <= 120 for line in lines)
    assert _escape("a(b)\\c") == "a\\(b\\)\\\\c"
    assert _latin1("— → 中") == "- -> ?"


def test_many_lines_make_several_pages(tmp_path):
    view = dict(VIEW, commentary="\n".join(f"line {i}" for i in range(400)))
    data = render_simple_pdf(view, tmp_path / "long.pdf").read_bytes()
    assert int(re.search(rb"/Count (\d+)", data).group(1)) >= 5


def test_markdown_is_shown_as_plain_text():
    from malworn.detection.simple_pdf import plain_markdown
    assert plain_markdown("## Summary\n**UPX** in `UPX1`\n* item") == "SUMMARY\nUPX in UPX1\n- item"
