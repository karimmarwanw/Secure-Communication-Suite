"""Build docs/report/Report.docx from the Markdown files in docs/report/sections/.

    python scripts/build_report.py             # writes docs/report/Report.docx
    python scripts/build_report.py diagrams    # re-renders docs/diagrams/*.svg to PNG (Chrome)

The files are joined in name order. Section numbers (1, 4.6, ...) are added here, so do not
type them. The Markdown understood is small on purpose:

    # Heading 1 / ## Heading 2 / ### Heading 3      add " {-}" at the end for no number
    a paragraph, over one or more lines             blank line between paragraphs
    - bullet / 1. numbered item
    > a note (shown in a yellow box; use it for "To do")
    Byline: Written by Name                         under a heading: who wrote the section
    **bold**, *italic*, `code`
    ```  code block  ```                            keep excerpts under 15 lines
    Table: caption, then a | table |               the first row is the header; \\| in a cell
    ![Figure caption](../../diagrams/name.png)     path from the section file
    add {#fig:name} after a figure or {#tab:name} after a table caption, and write @fig:name
    or @tab:name in the text: it becomes "Figure 3" / "Table 5", whatever the number is

To make the PDF: open Report.docx in Word, answer Yes to update the fields (this fills the
table of contents), then File > Save As > PDF.
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = ROOT / "docs" / "report"
DIAGRAM_DIR = ROOT / "docs" / "diagrams"

BLUE = RGBColor(0x1D, 0x5A, 0xA5)  # Ain Shams University blue, from the faculty seal
GREY = RGBColor(0x59, 0x63, 0x6B)
FONT = "Calibri"
CODE_FONT = "Consolas"

TITLE = "Secure Communication Suite"
SUBTITLE = "A Cryptography Application in Python"
COURSE = "CSE461: Cryptography and Security"
DATE = "December 18, 2026"
TEAM = [  # (name, student ID)
    ("Adam Heshmat", "23P0222"),
    ("Karim Marwan", "23P0009"),
    ("Yousef Waleed", "23P0254"),
    ("Mohammed Sameh", "23P0161"),
]

INLINE = re.compile(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)")
IMAGE = re.compile(r"!\[(.*)\]\((.+?)\)(?:\{#([\w:-]+)\})?")
LABEL = re.compile(r"\s*\{#([\w:-]+)\}")
REFERENCE = re.compile(r"@((?:fig|tab):[\w-]+)")
NUMBERED = re.compile(r"\d+\. ")


# --------------------------------------------------------------------------- small helpers


def add_text(paragraph, text: str, size: float | None = None) -> None:
    """Add text with **bold**, *italic* and `code` to a paragraph."""
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**"):
            run = paragraph.add_run(part[2:-2])
            run.bold = True
        elif part.startswith("`"):
            run = paragraph.add_run(part[1:-1])
            run.font.name = CODE_FONT
            run.font.size = Pt((size or 11) - 1.5)
            continue
        elif part.startswith("*"):
            run = paragraph.add_run(part[1:-1])
            run.italic = True
        else:
            run = paragraph.add_run(part)
        if size:
            run.font.size = Pt(size)


def shade(element, fill: str) -> None:
    """Give a paragraph or table cell a background colour (hex, no #)."""
    props = element.get_or_add_pPr() if element.tag.endswith("}p") else element.get_or_add_tcPr()
    shading = OxmlElement("w:shd")
    shading.set(qn("w:val"), "clear")
    shading.set(qn("w:color"), "auto")
    shading.set(qn("w:fill"), fill)
    props.append(shading)


def border(paragraph, side: str, color: str = "1D5AA5", size: int = 12) -> None:
    """Draw a line on one side ("top", "bottom", "left") of a paragraph."""
    borders = OxmlElement("w:pBdr")
    line = OxmlElement(f"w:{side}")
    line.set(qn("w:val"), "single")
    line.set(qn("w:sz"), str(size))
    line.set(qn("w:space"), "6")
    line.set(qn("w:color"), color)
    borders.append(line)
    paragraph._p.get_or_add_pPr().append(borders)


def add_field(paragraph, code: str, placeholder: str = "") -> None:
    """Insert a Word field such as PAGE or TOC; Word fills it in."""
    for kind, text in (("begin", None), ("instr", code), ("separate", None), ("text", placeholder)):
        run = paragraph.add_run()
        if kind == "instr":
            instr = OxmlElement("w:instrText")
            instr.set(qn("xml:space"), "preserve")
            instr.text = text
            run._r.append(instr)
        elif kind == "text":
            run.text = text
        else:
            char = OxmlElement("w:fldChar")
            char.set(qn("w:fldCharType"), kind)
            run._r.append(char)
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    paragraph.add_run()._r.append(end)


# --------------------------------------------------------------------------- document parts


def set_up_styles(doc: Document) -> None:
    normal = doc.styles["Normal"]
    normal.font.name = FONT
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.15
    for level, size in ((1, 18), (2, 14), (3, 12)):
        style = doc.styles[f"Heading {level}"]
        style.font.name = FONT
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = BLUE
        style.paragraph_format.space_before = Pt(18 if level == 1 else 12)
        style.paragraph_format.space_after = Pt(6)
        style.paragraph_format.keep_with_next = True
        fonts = style.element.rPr.rFonts  # the built-in theme font would override FONT
        for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            fonts.attrib.pop(qn(attr), None)
    for section in doc.sections:
        section.page_height, section.page_width = Cm(29.7), Cm(21.0)  # A4
        section.left_margin = section.right_margin = Cm(2.3)
        section.top_margin = section.bottom_margin = Cm(2.3)


def add_cover(doc: Document) -> None:
    def line(text, size, bold=False, color=None, before=0, after=4):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before, p.paragraph_format.space_after = Pt(before), Pt(after)
        run = p.add_run(text)
        run.font.size, run.bold = Pt(size), bold
        if color:
            run.font.color.rgb = color
        return p

    logo = doc.add_paragraph()
    logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
    logo.add_run().add_picture(str(REPORT_DIR / "assets" / "asu-logo.png"), width=Cm(4.2))
    line("Ain Shams University", 15, bold=True, before=6)
    line("Faculty of Engineering", 13)
    line("Computer and Systems Engineering Department", 12, color=GREY)
    line("CHEP – Fall 2026", 12, color=GREY, after=0)
    border(line("", 6, before=6, after=26), "bottom")

    line(COURSE, 13, color=GREY)
    line(TITLE, 30, bold=True, color=BLUE, before=6, after=2)
    line(SUBTITLE, 16, color=GREY)
    line("Final Project Report", 13, bold=True, before=16, after=30)

    line("Submitted by", 12, bold=True, color=BLUE, after=8)
    table = doc.add_table(rows=1, cols=2)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.style = "Table Grid"
    for cell, text in zip(table.rows[0].cells, ("Name", "Student ID"), strict=True):
        cell.text = ""
        run = cell.paragraphs[0].add_run(text)
        run.bold, run.font.color.rgb = True, RGBColor(0xFF, 0xFF, 0xFF)
        shade(cell._tc, "1D5AA5")
    for name, student_id in TEAM:
        cells = table.add_row().cells
        cells[0].text, cells[1].text = name, student_id
    for row in table.rows:
        row.cells[0].width, row.cells[1].width = Cm(6.5), Cm(4.0)
        for cell in row.cells:
            cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
            cell.paragraphs[0].paragraph_format.space_after = Pt(2)
            cell.paragraphs[0].paragraph_format.space_before = Pt(2)

    line(DATE, 12, color=GREY, before=40)


def add_contents(doc: Document) -> None:
    """The table of contents, on its own page; the body starts in a new section."""
    heading = doc.add_paragraph()
    run = heading.add_run("Table of Contents")
    run.font.size, run.bold, run.font.color.rgb = Pt(18), True, BLUE
    add_field(
        doc.add_paragraph(),
        'TOC \\o "1-2" \\h \\z \\u',
        "Open in Word and update the fields to fill the table of contents.",
    )
    # Ask Word to update the fields (the table of contents) when the file is opened.
    update = OxmlElement("w:updateFields")
    update.set(qn("w:val"), "true")
    doc.settings.element.append(update)


def add_header_footer(doc: Document) -> None:
    body = doc.add_section(WD_SECTION.NEW_PAGE)
    body.header.is_linked_to_previous = body.footer.is_linked_to_previous = False
    head = body.header.paragraphs[0]
    head.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    add_text(head, f"{COURSE}  ·  {TITLE}", size=8.5)
    for run in head.runs:
        run.font.color.rgb = GREY
    border(head, "bottom", color="BFC5CA", size=4)
    foot = body.footer.paragraphs[0]
    foot.alignment = WD_ALIGN_PARAGRAPH.CENTER
    foot.add_run("Page ").font.size = Pt(9)
    add_field(foot, "PAGE", "1")
    foot.add_run(" of ").font.size = Pt(9)
    add_field(foot, "NUMPAGES", "1")
    # The cover and contents pages (first section) keep an empty header and footer.
    cover = doc.sections[0]
    cover.header.is_linked_to_previous = cover.footer.is_linked_to_previous = False


# --------------------------------------------------------------------------- Markdown body


class Builder:
    def __init__(self, doc: Document, labels: dict[str, str]) -> None:
        self.doc = doc
        self.labels = labels  # "fig:name" -> "Figure 3"
        self.numbers = [0, 0, 0]  # current section number per heading level
        self.figures = 0
        self.tables = 0
        self.first_heading = True

    def reference(self, match: re.Match) -> str:
        return self.labels.get(match.group(1), f"[unknown label {match.group(1)}]")

    def heading(self, level: int, text: str) -> None:
        numbered = not text.endswith("{-}")
        text = text.removesuffix("{-}").strip()
        if numbered:
            self.numbers[level - 1] += 1
            self.numbers[level:] = [0] * (3 - level)
            text = ".".join(str(n) for n in self.numbers[:level]) + "  " + text
        paragraph = self.doc.add_heading(text, level)
        if level == 1 and not self.first_heading:
            paragraph.paragraph_format.page_break_before = True
        self.first_heading = False

    def paragraph(self, text: str):
        paragraph = self.doc.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        add_text(paragraph, text)
        return paragraph

    def list_item(self, text: str, number: str | None) -> None:
        paragraph = self.doc.add_paragraph(style=None if number else "List Bullet")
        paragraph.paragraph_format.space_after = Pt(3)
        if number:  # typed numbers, so every list starts again at 1
            paragraph.paragraph_format.left_indent = Cm(0.9)
            paragraph.paragraph_format.first_line_indent = Cm(-0.6)
            paragraph.add_run(number + "\t")
            paragraph.paragraph_format.tab_stops.add_tab_stop(Cm(0.9))
        add_text(paragraph, text)

    def note(self, text: str) -> None:
        paragraph = self.paragraph(text)
        paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
        shade(paragraph._p, "FFF4CE")
        border(paragraph, "left", color="E0A800", size=18)

    def code(self, lines: list[str]) -> None:
        paragraph = self.doc.add_paragraph()
        paragraph.paragraph_format.line_spacing = 1.0
        paragraph.paragraph_format.left_indent = Cm(0.3)
        shade(paragraph._p, "F3F5F7")
        border(paragraph, "left", color="1D5AA5", size=12)
        for i, line in enumerate(lines):
            run = paragraph.add_run(line)
            run.font.name, run.font.size = CODE_FONT, Pt(8.5)
            if i < len(lines) - 1:
                run.add_break(WD_BREAK.LINE)

    def byline(self, text: str) -> None:
        """Who wrote the section: small grey italics, on the same page as the text after it."""
        paragraph = self.doc.add_paragraph()
        paragraph.paragraph_format.keep_with_next = True
        paragraph.paragraph_format.space_before = Pt(0)
        paragraph.paragraph_format.space_after = Pt(6)
        add_text(paragraph, text, size=9.5)
        for run in paragraph.runs:
            run.italic, run.font.color.rgb = True, GREY

    def caption(self, text: str) -> None:
        paragraph = self.doc.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        paragraph.paragraph_format.space_after = Pt(10)
        add_text(paragraph, text, size=9.5)
        for run in paragraph.runs:
            run.italic, run.font.color.rgb = True, GREY

    def image(self, caption: str, path: Path) -> None:
        paragraph = self.doc.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        paragraph.paragraph_format.keep_with_next = True
        paragraph.add_run().add_picture(str(path), width=Cm(15.5))
        self.figures += 1
        self.caption(f"Figure {self.figures}: {caption}")

    def table(self, rows: list[list[str]], caption: str | None) -> None:
        if caption:
            self.tables += 1
            title = self.doc.add_paragraph()
            title.paragraph_format.keep_with_next = True
            title.paragraph_format.space_before = Pt(6)
            add_text(title, f"**Table {self.tables}:** {LABEL.sub('', caption)}", size=9.5)
        table = self.doc.add_table(rows=0, cols=len(rows[0]))
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        table.autofit = False
        # Each column is at least as wide as its longest word (so no word is cut), and the
        # rest of the 16.4 cm between the margins goes to the columns with more text.
        if any(len(row) != len(rows[0]) for row in rows):
            raise ValueError(f"every row of this table needs {len(rows[0])} cells: {rows[0]}")
        columns = list(zip(*rows, strict=True))
        least = [
            0.6 + 0.25 * max(len(w.strip("`*")) for t in col for w in t.split()) for col in columns
        ]
        scale = min(1.0, 16.4 / sum(least))
        least = [w * scale for w in least]
        text = [sum(len(t) for t in col) for col in columns]
        spare = 16.4 - sum(least)
        widths = [Cm(w + spare * n / sum(text)) for w, n in zip(least, text, strict=True)]
        for r, row in enumerate(rows):
            cells = table.add_row().cells
            props = table.rows[r]._tr.get_or_add_trPr()
            props.append(OxmlElement("w:cantSplit"))  # a row never breaks across pages
            if r == 0:
                props.append(OxmlElement("w:tblHeader"))  # repeated on every page
            for c, text in enumerate(row):
                cells[c].width = widths[c]
                paragraph = cells[c].paragraphs[0]
                paragraph.paragraph_format.space_after = Pt(1)
                paragraph.paragraph_format.line_spacing = 1.0
                add_text(paragraph, text, size=9.5)
                if r == 0:
                    shade(cells[c]._tc, "1D5AA5")
                    for run in paragraph.runs:
                        run.bold, run.font.color.rgb = True, RGBColor(0xFF, 0xFF, 0xFF)
                elif r % 2 == 0:
                    shade(cells[c]._tc, "EEF3FA")
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)

    def add_file(self, path: Path) -> None:
        lines = path.read_text(encoding="utf-8").splitlines()
        text, caption, i = [], None, 0

        def flush():
            if text:
                self.paragraph(" ".join(text))
                text.clear()

        while i < len(lines):
            line = REFERENCE.sub(self.reference, lines[i].rstrip())
            stripped = line.strip()
            if stripped.startswith("<!--"):  # comments for the writers are skipped
                while "-->" not in lines[i]:
                    i += 1
            elif stripped.startswith("```"):
                flush()
                block, i = [], i + 1
                while not lines[i].strip().startswith("```"):
                    block.append(lines[i])
                    i += 1
                self.code(block)
            elif not stripped:
                flush()
            elif m := re.match(r"(#{1,3}) (.+)", stripped):
                flush()
                self.heading(len(m.group(1)), m.group(2))
            elif stripped.startswith("Table: "):
                flush()
                caption = stripped.removeprefix("Table: ")
            elif stripped.startswith("Byline: "):
                flush()
                self.byline(stripped.removeprefix("Byline: "))
            elif stripped.startswith("|"):
                flush()
                rows = []
                while i < len(lines) and lines[i].strip().startswith("|"):
                    row = re.split(r"(?<!\\)\|", lines[i].strip().strip("|"))  # \| is a "|"
                    cells = [c.strip().replace("\\|", "|") for c in row]
                    if not all(re.fullmatch(r":?-+:?", c) for c in cells):  # skip |---|
                        rows.append(cells)
                    i += 1
                self.table(rows, caption)
                caption = None
                continue
            elif m := IMAGE.fullmatch(stripped):
                flush()
                self.image(m.group(1), (path.parent / m.group(2)).resolve())
                if m.group(3):
                    assert self.labels[m.group(3)] == f"Figure {self.figures}", m.group(3)
            elif stripped.startswith(("- ", "* ")):
                flush()
                self.list_item(stripped[2:], None)
            elif m := NUMBERED.match(stripped):
                flush()
                self.list_item(stripped[m.end() :], m.group(0).strip())
            elif stripped.startswith("> "):
                flush()
                note = [stripped[2:]]
                while i + 1 < len(lines) and lines[i + 1].strip().startswith(">"):
                    i += 1
                    note.append(lines[i].strip().lstrip(">").strip())
                self.note(" ".join(note))
            else:
                text.append(stripped)
            i += 1
        flush()


# --------------------------------------------------------------------------- commands


def number_labels(paths: list[Path]) -> dict[str, str]:
    """Find every {#fig:...} and {#tab:...} label and the number it will get."""
    labels, counts, in_code = {}, {"Figure": 0, "Table": 0}, False
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            in_code ^= line.startswith("```")
            kind = (
                "Figure"
                if IMAGE.fullmatch(line)
                else "Table" if line.startswith("Table: ") else None
            )
            if in_code or kind is None:
                continue
            counts[kind] += 1
            if m := LABEL.search(line):
                labels[m.group(1)] = f"{kind} {counts[kind]}"
    return labels


def build() -> Path:
    paths = sorted((REPORT_DIR / "sections").glob("*.md"))
    doc = Document()
    set_up_styles(doc)
    add_cover(doc)
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    add_contents(doc)
    add_header_footer(doc)
    builder = Builder(doc, number_labels(paths))
    for path in paths:
        builder.add_file(path)
    out = REPORT_DIR / "Report.docx"
    doc.save(out)
    return out


def render_diagrams() -> None:
    """SVG to PNG at twice the size, with a headless Chrome or Chromium."""
    chrome = next(
        (
            c
            for c in (
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                shutil.which("google-chrome") or "",
                shutil.which("chromium") or "",
            )
            if c and Path(c).exists()
        ),
        None,
    )
    if chrome is None:
        sys.exit("Chrome was not found; open the SVG in a browser and save it as PNG instead.")
    for svg in sorted(DIAGRAM_DIR.glob("*.svg")):
        width, height = re.search(r'viewBox="0 0 (\d+) (\d+)"', svg.read_text()).groups()
        subprocess.run(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                "--hide-scrollbars",
                "--force-device-scale-factor=2",
                f"--window-size={width},{height}",
                f"--screenshot={svg.with_suffix('.png')}",
                svg.as_uri(),
            ],
            check=True,
            capture_output=True,
        )
        print(f"rendered {svg.with_suffix('.png').relative_to(ROOT)}")


if __name__ == "__main__":
    if sys.argv[1:] == ["diagrams"]:
        render_diagrams()
    else:
        print(f"wrote {build().relative_to(ROOT)}")
