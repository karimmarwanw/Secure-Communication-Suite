"""The report builder (scripts/build_report.py): numbering, labels and tables."""

import importlib.util
from pathlib import Path

from docx import Document

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "build_report.py"
spec = importlib.util.spec_from_file_location("build_report", SCRIPT)
build_report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_report)

PAGE = """# Intro

## Part

See @tab:things and @tab:missing.

Table: Things {#tab:things}

| Name | Value |
|---|---|
| `SCS1\\|C2S` | 2 |

# Appendix {-}
"""


def build(tmp_path, text=PAGE):
    page = tmp_path / "01-00-test.md"
    page.write_text(text, encoding="utf-8")
    doc = Document()
    build_report.Builder(doc, build_report.number_labels([page])).add_file(page)
    return doc, [p.text for p in doc.paragraphs]


def test_headings_are_numbered_except_marked_ones(tmp_path):
    _, texts = build(tmp_path)
    assert "1  Intro" in texts
    assert "1.1  Part" in texts
    assert "Appendix" in texts


def test_labels_become_numbers(tmp_path):
    _, texts = build(tmp_path)
    assert "See Table 1 and [unknown label tab:missing]." in texts
    assert "Table 1: Things" in texts


def test_table_cells_keep_an_escaped_bar(tmp_path):
    doc, _ = build(tmp_path)
    assert doc.tables[0].cell(0, 0).text == "Name"
    assert doc.tables[0].cell(1, 0).text == "SCS1|C2S"
