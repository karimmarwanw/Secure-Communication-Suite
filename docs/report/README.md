# The report

`Report.docx` and `Report.pdf` are **built** from the Markdown files in `sections/`. Do not edit the Word file: your changes would be lost at the next build.

## Write your part

1. Find your files in `sections/`: the name ends with your name, for example `02-5-authentication_karim.md`.
2. Replace the yellow **To do** box with your text. The box says what to write and about how long.
3. Build and look at the result:

   ```
   pip install -r requirements.txt        # once, adds python-docx
   python scripts/build_report.py         # writes docs/report/Report.docx
   ```

4. Commit **only your `.md` files** (and any figure you added to `docs/diagrams/`) on a branch and open a pull request. Adam rebuilds and commits `Report.docx` and `Report.pdf`, so two people never change the same Word file.

## How to write

- **Headings:** `#`, `##` and `###`. Do not type section numbers; the build adds them. Write normal headings, not the phase questions; your text answers them.
- **Writer:** a line `Byline: Written by <your name>` under your heading shows, in small grey italics, who wrote the section.
- **Text:** paragraphs are separated by a blank line. Use `**bold**`, `*italic*` and `` `code` ``.
- **Lists:** `- item` or `1. item`.
- **Tables:** a line `Table: caption`, then a Markdown table. The first row is the header. Write `\|` for a `|` inside a cell.
- **Figures:** `![caption](../../diagrams/name.png){#fig:name}`. Put the image in `docs/diagrams/`; if you draw it as SVG, `python scripts/build_report.py diagrams` turns every SVG there into a PNG.
- **Refer to figures and tables by label, never by number:** write `@fig:name` or `@tab:name` and the build writes "Figure 3" or "Table 5". Numbers change when someone adds a figure before yours.
- **Code excerpts:** at most 15 lines, between two lines of three backticks.
- **References:** numbered `[n]` in the text. Add yours to `06-0-references_yousef.md`; Yousef puts them in order at the end.
- **Length:** the To do box says roughly how long. Keep it plain: normal paragraphs, a table or figure only where it helps.

## Make the PDF (Adam, at the end)

Open `Report.docx` in Word and answer **Yes** when it asks to update the fields (this fills the table of contents and page numbers). Then File > Save As > PDF, as `Report.pdf`.
