"""O2 on the team's ground-truth corpus: Malworn's tools against the answer key the team filled
by hand (PEStudio, PE-bear, CFF Explorer, Detect It Easy) for 40 benign and up to 30 packed files.

Owner: Saood (answer key: Ahmed, Hassan, Viha)

The sheet (`Malworn_ground_truth.xlsx`, tab "files", or a CSV export of it) has one row per
file; files are matched to rows by SHA-256, so file names don't matter. For each row the
script runs the tools and compares every column the team filled:

  section_count, section_names      sections
  import_dll_count (+ delay DLLs)   imports.dll_count (Malworn counts delay imports too)
  import_function_count             imports.function_count
  has_overlay, overlay_size_bytes   extra_checks (pefile: data after the last section, which
                                    includes an Authenticode signature)
  signed                            version_info.has_signature
  version_company, version_product  version_info CompanyName, ProductName
  dotnet                            Detect It Easy's detections mention .NET
  die_detects                       Detect It Easy's packer detections
  packer (none / upx ...)           packing_indicators (packed or not, and the packer named)
  size_bytes                        the file's size (checks the sheet itself)

and reports agreement per column, the packing confusion table (packed files found; benign
files and hard negatives wrongly called packed), and every disagreement. A disagreement is
an error in the tool or in the sheet: read each one before quoting the numbers.

Usage (in the VM, from the repo root; files in any folder):

    PYTHONPATH=src python3 -m malworn.agent.evaluate_corpus ~/corpus data/ground_truth.xlsx
    PYTHONPATH=src python3 -m malworn.agent.evaluate_corpus ~/corpus ground_truth.csv --out runs/corpus_o2
"""
import argparse
import csv
import re
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from malworn.agent.tools import load_tools
from malworn.contract import run_tool

TOOLS_NEEDED = ("sections", "imports", "extra_checks", "version_info", "packer_signatures",
                "packing_indicators")
EMPTY = {None, "", "-", "n/a", "na", "none?"}
ABSENT = {"none", "no", "absent", "(none)"}          # a version field the sheet marks as not there


# --- the sheet --------------------------------------------------------------------------------
def read_sheet(path):
    path = Path(path)
    if path.suffix.lower() in (".xlsx", ".xlsm"):
        try:
            import openpyxl
        except ImportError:
            sys.exit("openpyxl is not installed: pip install openpyxl, or export the 'files' tab as CSV")
        wb = openpyxl.load_workbook(path, data_only=True)
        ws = wb["files"] if "files" in wb.sheetnames else wb.worksheets[0]
        rows = list(ws.iter_rows(values_only=True))
        header = [str(h).strip() if h is not None else "" for h in rows[0]]
        records = [dict(zip(header, r)) for r in rows[1:]]
    else:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            records = list(csv.DictReader(fh))
    out = {}
    for r in records:
        sha = str(r.get("sha256") or "").strip().lower()
        if len(sha) == 64:
            out[sha] = r
    return out


def blank(v):
    return v is None or (isinstance(v, str) and v.strip().lower() in EMPTY)


def as_int(v):
    if blank(v):
        return None
    try:
        return int(float(str(v).replace(",", "")))
    except ValueError:
        return None


def as_bool(v):
    if blank(v):
        return None
    s = str(v).strip().lower()
    return True if s in ("yes", "y", "true", "1") else False if s in ("no", "n", "false", "0") else None


def norm(s):
    return " ".join(str(s).replace("®", "(R)").split()).lower() if s is not None else ""


# --- comparing one file ---------------------------------------------------------------------
def die_texts(ps):
    d = (ps or {}).get("detect_it_easy") or {}
    items = list(d.get("packers") or []) + list(d.get("other_detections") or [])
    if d.get("file_type"):
        items.append(d["file_type"])
    return [json.dumps(i) if not isinstance(i, str) else i for i in items], d.get("ran", False)


def compare(row, results, size):
    """[(column, expected, got, verdict)] with verdict in pass | fail | definition."""
    out = []
    sec = (results.get("sections") or {}).get("sections")
    imp = results.get("imports") or {}
    ext = results.get("extra_checks") or {}
    ver = results.get("version_info") or {}
    ps = results.get("packer_signatures") or {}
    pi = results.get("packing_indicators") or {}

    def add(col, exp, got, ok, definition=False):
        out.append((col, exp, got, "pass" if ok else "definition" if definition else "fail"))

    if as_int(row.get("size_bytes")) is not None:
        add("size_bytes", as_int(row["size_bytes"]), size, as_int(row["size_bytes"]) == size)
    if sec is not None:
        if as_int(row.get("section_count")) is not None:
            add("section_count", as_int(row["section_count"]), len(sec), as_int(row["section_count"]) == len(sec))
        if not blank(row.get("section_names")):
            exp = [s.strip() for s in str(row["section_names"]).split("|")]
            got = [s.get("name", "") for s in sec]
            add("section_names", "|".join(exp), "|".join(got), exp == got)
    if imp:
        dlls, delay = as_int(row.get("import_dll_count")), as_int(row.get("delay_import_dll_count")) or 0
        if dlls is not None:
            got = imp.get("dll_count")
            if got == dlls + delay:
                add("import_dll_count", f"{dlls} + {delay} delay", got, True)
            else:
                add("import_dll_count", f"{dlls} + {delay} delay", got, False, definition=(got == dlls))
        funcs = as_int(row.get("import_function_count"))
        if funcs is not None:
            got = imp.get("function_count")
            # the sheet may count normal imports only; Malworn adds the delay-import functions
            add("import_function_count", funcs, got, got == funcs, definition=bool(delay) and got is not None and got > funcs)
    if ext:
        ho = as_bool(row.get("has_overlay"))
        if ho is not None:
            add("has_overlay", ho, bool(ext.get("has_overlay")), ho == bool(ext.get("has_overlay")))
        osz = as_int(row.get("overlay_size_bytes"))
        if osz is not None:
            got = ext.get("overlay_size") or 0
            add("overlay_size_bytes", osz, got, osz == got)
    if ver:
        sg = as_bool(row.get("signed"))
        if sg is not None:
            got = bool(ver.get("has_signature"))
            catalog = sg and not got and as_bool(row.get("has_overlay")) is False
            add("signed", sg, got, sg == got, definition=catalog)   # catalog-signed: nothing embedded to find
        fields = ver.get("version_info") or {}
        for col, key in (("version_company", "CompanyName"), ("version_product", "ProductName")):
            if not blank(row.get(col)):
                if str(row[col]).strip().lower() in ABSENT:
                    add(col, row[col], fields.get(key), not fields.get(key))
                else:
                    add(col, row[col], fields.get(key), norm(row[col]) == norm(fields.get(key)))
    texts, die_ran = die_texts(ps)
    if die_ran:
        dn = as_bool(row.get("dotnet"))
        if dn is not None:
            d = ps.get("detect_it_easy") or {}
            # a .NET detection outside the packer list (a protector named ".NET Reactor" is not .NET itself)
            others = [json.dumps(o) if not isinstance(o, str) else o for o in (d.get("other_detections") or [])]
            got = any(".net" in t.lower() for t in others + [str(d.get("file_type") or "")])
            add("dotnet", dn, got, dn == got)
        if not blank(row.get("die_detects")):
            exp = str(row["die_detects"]).strip()
            dets = [p for p in ((ps.get("detect_it_easy") or {}).get("packers") or []) if isinstance(p, dict)]
            got_names = {norm(p.get("name")) for p in dets}
            shown = "; ".join(f"{p.get('type')}: {p.get('name')}" for p in dets) or "no packer"
            if exp.lower() in ("nothing", "no", "none", "no packer"):
                add("die_detects", "no packer", shown, not dets)
            else:
                # sheet entries look like "(Heur) Packer: Generic [Section #6 compressed]"
                exp_names = {norm(m.split("[")[0]) for m in re.findall(r":\s*([^;\[]+)", exp)}
                add("die_detects", exp, shown, bool(exp_names) and exp_names <= got_names)
    return out


def packing_call(results):
    pi = results.get("packing_indicators") or {}
    cls = pi.get("packer_classification") or {}
    packed = pi.get("packing_level") == "likely"
    return packed, (cls.get("packer") or ""), pi.get("packing_level")


# --- main -----------------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("folder", help="folder with the corpus files (any names; matched by SHA-256)")
    ap.add_argument("sheet", help="the ground-truth sheet: .xlsx (tab 'files') or a CSV export")
    ap.add_argument("--out", help="output folder (default: runs/corpus_o2_<time>)")
    args = ap.parse_args(argv)

    sheet = read_sheet(args.sheet)
    tools = {t.name: t for t in load_tools()[0] if t.name in TOOLS_NEEDED}
    files = {}
    for p in sorted(Path(args.folder).expanduser().rglob("*")):
        if p.is_file():
            files[hashlib.sha256(p.read_bytes()).hexdigest()] = p
    matched = [(sha, files[sha]) for sha in sheet if sha in files]
    missing = [sheet[sha].get("id") or sha[:12] for sha in sheet if sha not in files]
    extra = [p.name for sha, p in files.items() if sha not in sheet]
    print(f"[malworn] {len(sheet)} sheet rows with a SHA-256, {len(matched)} files matched, "
          f"{len(missing)} rows without a file, {len(extra)} files not in the sheet", file=sys.stderr)

    out_dir = Path(args.out or f"runs/corpus_o2_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}")
    out_dir.mkdir(parents=True, exist_ok=True)
    per_col = defaultdict(Counter)
    problems, packing = [], []
    for n, (sha, path) in enumerate(matched, 1):
        row = sheet[sha]
        results = {}
        for name, t in tools.items():
            r = run_tool(t.spec, t.run, str(path))
            r = r if isinstance(r, dict) else r.__dict__
            results[name] = r.get("data") if r.get("status") == "success" else None
        for col, exp, got, verdict in compare(row, results, path.stat().st_size):
            per_col[col][verdict] += 1
            if verdict != "pass":
                problems.append((row.get("id"), col, exp, got, verdict))
        packed, packer, level = packing_call(results)
        packing.append({"id": row.get("id"), "set": str(row.get("set") or "").lower(),
                        "hard_negative": as_bool(row.get("hard_negative")) or False,
                        "sheet_packer": row.get("packer"), "called_packed": packed,
                        "packer_named": packer, "level": level})
        print(f"[{n}/{len(matched)}] {row.get('id')}: "
              f"{sum(1 for c in compare(row, results, path.stat().st_size) if c[3] == 'fail')} disagreements",
              file=sys.stderr)

    def cell(c):
        total = sum(c.values())
        return f"{c['pass']}/{total} ({100 * c['pass'] / total:.0f}%)" if total else "-"

    packed_rows = [p for p in packing if p["set"] == "packed"]
    benign_rows = [p for p in packing if p["set"] == "benign"]
    hard = [p for p in benign_rows if p["hard_negative"]]
    named_ok = [p for p in packed_rows if p["called_packed"] and "upx" in str(p["sheet_packer"]).lower()
                and "upx" in p["packer_named"].lower()]
    total = Counter()
    for c in per_col.values():
        total.update(c)
    lines = ["# O2 on the ground-truth corpus: tools vs the team's answer key", "",
             f"- Sheet: {Path(args.sheet).name}; {len(matched)} files matched by SHA-256 "
             f"({len(benign_rows)} benign, {len(packed_rows)} packed)",
             f"- Rows without a file: {', '.join(map(str, missing)) or 'none'}",
             f"- Files not in the sheet: {len(extra)}",
             f"- Created: {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}", "",
             f"**Overall: {cell(total)} of the comparisons agree.** \"Definition\" means the two "
             "counts differ only because of what is counted (for example delay imports).", "",
             "| Column | Agree | Definition | Disagree |", "|---|---|---|---|"]
    for col in sorted(per_col):
        c = per_col[col]
        lines.append(f"| {col} | {cell(c)} | {c['definition']} | {c['fail']} |")
    lines += ["", "## Packing", "",
              "| Measure | Result |", "|---|---|",
              f"| Packed files called packed | {sum(p['called_packed'] for p in packed_rows)}/{len(packed_rows)} |",
              f"| ...with UPX named as the packer | {len(named_ok)}/{len(packed_rows)} |",
              f"| Benign files wrongly called packed (\"likely\") | {sum(p['called_packed'] for p in benign_rows)}/{len(benign_rows)} |",
              f"| ...of which hard negatives | {sum(p['called_packed'] for p in hard)}/{len(hard)} |",
              f"| Benign files rated borderline (\"possible\": the report suggests unpacking to check) | "
              f"{sum(p['level'] == 'possible' for p in benign_rows)}/{len(benign_rows)} |",
              f"| ...of which hard negatives | {sum(p['level'] == 'possible' for p in hard)}/{len(hard)} |", "",
              "## Disagreements (read each one: tool error or sheet error?)", ""]
    lines += [f"- {i} / {col}: sheet `{exp}`, tool `{got}`" + (" (definition)" if v == "definition" else "")
              for i, col, exp, got, v in problems] or ["None."]
    lines += ["", "## Packing calls", "", "| id | set | hard negative | sheet packer | called packed | level | packer named |",
              "|---|---|---|---|---|---|---|"]
    lines += [f"| {p['id']} | {p['set']} | {'yes' if p['hard_negative'] else 'no'} | {p['sheet_packer']} | "
              f"{'yes' if p['called_packed'] else 'no'} | {p['level']} | {p['packer_named'] or '-'} |" for p in packing]
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out_dir / "results.json").write_text(json.dumps({"per_column": {k: dict(v) for k, v in per_col.items()},
                                                      "problems": problems, "packing": packing,
                                                      "missing": missing, "extra": extra}, indent=2, default=str),
                                          encoding="utf-8")
    print("\n".join(lines[:lines.index("## Disagreements (read each one: tool error or sheet error?)")]))
    print(f"\n[malworn] details: {out_dir / 'summary.md'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
