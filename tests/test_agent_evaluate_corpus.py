"""O2 on the corpus: tools against the team's hand-filled answer key."""
import csv
import hashlib

from malworn.agent import evaluate_corpus as ec
from malworn.agent.evaluate_injection import build_pe

COLS = ["id", "set", "sha256", "size_bytes", "section_count", "section_names", "import_dll_count",
        "import_function_count", "delay_import_dll_count", "has_overlay", "overlay_size_bytes", "signed",
        "version_company", "version_product", "dotnet", "die_detects", "packer", "hard_negative"]


def test_agreeing_and_disagreeing_columns(tmp_path):
    folder = tmp_path / "corpus"
    folder.mkdir()
    pe = build_pe(folder / "a.exe", version_fields={"CompanyName": "Acme", "ProductName": "Tool"}, overlay="X" * 50)
    sha = hashlib.sha256(pe.read_bytes()).hexdigest()
    sheet = tmp_path / "gt.csv"
    with open(sheet, "w", newline="") as fh:
        w = csv.DictWriter(fh, COLS)
        w.writeheader()
        w.writerow({"id": "B001", "set": "benign", "sha256": sha, "size_bytes": pe.stat().st_size,
                    "section_count": 3, "section_names": ".text|.data|.rsrc", "import_dll_count": 0,
                    "import_function_count": 0, "delay_import_dll_count": 0, "has_overlay": "yes",
                    "overlay_size_bytes": 50, "signed": "no", "version_company": "Acme",
                    "version_product": "Wrong", "packer": "none", "hard_negative": "no"})
        w.writerow({"id": "B002", "set": "benign", "sha256": "f" * 64})
    out = tmp_path / "out"
    assert ec.main([str(folder), str(sheet), "--out", str(out)]) == 0
    text = (out / "summary.md").read_text()
    assert "Rows without a file: B002" in text
    assert "B001 / version_product: sheet `Wrong`, tool `Tool`" in text
    assert "| Benign files wrongly called packed (\"likely\") | 0/1 |" in text
    for col in ("section_count", "section_names", "has_overlay", "overlay_size_bytes", "signed", "version_company"):
        assert f"B001 / {col}:" not in text, col


def test_sheet_values_are_read_leniently():
    assert ec.as_int("49,152.0") == 49152 and ec.as_int("-") is None
    assert ec.as_bool("Yes") is True and ec.as_bool("no") is False and ec.as_bool("") is None
    assert ec.norm("Microsoft®  Windows") == ec.norm("Microsoft(R) Windows")
