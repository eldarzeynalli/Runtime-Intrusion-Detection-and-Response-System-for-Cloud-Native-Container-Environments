"""
Convert THESIS_DRAFT.md to THESIS_DRAFT.docx with proper Word formatting.

Requires python-docx (tested with python-docx 1.2.0 and lxml 6.2.1):
    .venv/Scripts/python.exe -m pip install python-docx
Run from the project root:
    .venv/Scripts/python.exe docs/build_docx.py

Markdown that is converted:
- headings: "## " -> Heading 1, "### " -> Heading 2, "#### " -> Heading 3
  (Heading 1 starts a new page; all three appear in the table of contents);
- paragraphs with **bold**, *italic*, `code` and [text](url);
- "- " bullets (nested by indentation) and "1. " numbered items, whose
  numbers are taken from the Markdown;
- "> " quotes, fenced code blocks, pipe tables and "---" rules (dropped).

The "## Table of Contents" section of the Markdown is replaced by a Word
table-of-contents field. Word fills it in when the file is opened and asks
whether to update the fields; answer Yes (or right-click > Update Field).
"""

import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Emu, Inches, Pt, RGBColor

# ── paths ────────────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).parent
MD_PATH = SCRIPT_DIR / "THESIS_DRAFT.md"
DOCX_PATH = SCRIPT_DIR / "THESIS_DRAFT.docx"

BODY_FONT = "Times New Roman"
CODE_FONT = "Courier New"
SYMBOL_FONT = "Cambria Math"
# Characters that the body or code font has no glyph for (checked against the
# fonts' character maps); they are set in SYMBOL_FONT instead.
MISSING = {BODY_FONT: set("∈"), CODE_FONT: set("⁶⁻ℝ∈")}
CODE_CHAR_WIDTH = 0.6  # Courier New advance width, in em

HEADING_LEVEL = {2: 1, 3: 2, 4: 3}  # Markdown "#" count -> Word heading level
TOC_TITLE = "Table of Contents"


# ── low-level helpers ────────────────────────────────────────────────────────

def strip_theme_fonts(rpr):
    """Remove theme font attributes, which would override explicit fonts."""
    if rpr is None:
        return
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        return
    for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
        if rfonts.get(qn(attr)) is not None:
            del rfonts.attrib[qn(attr)]


def set_run_font(run, name, size, bold=False, italic=False):
    run.font.name = name
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    rfonts = run._element.get_or_add_rPr().get_or_add_rFonts()
    rfonts.set(qn("w:eastAsia"), name)
    rfonts.set(qn("w:cs"), name)


def add_text(para, text, font, size, bold=False, italic=False):
    """Add text as runs, switching to SYMBOL_FONT for characters the font lacks."""
    missing = MISSING.get(font, set())
    chunk, chunk_font = "", font
    for ch in text:
        f = SYMBOL_FONT if ch in missing else font
        if f != chunk_font and chunk:
            set_run_font(para.add_run(chunk), chunk_font, size, bold, italic)
            chunk = ""
        chunk_font = f
        chunk += ch
    if chunk:
        set_run_font(para.add_run(chunk), chunk_font, size, bold, italic)


# Elements that must follow w:shd in a paragraph's or cell's properties, and
# w:updateFields in the settings (Word expects the schema order).
SHD_SUCCESSORS = {
    "w:pPr": ("w:tabs", "w:suppressAutoHyphens", "w:kinsoku", "w:wordWrap",
              "w:overflowPunct", "w:topLinePunct", "w:autoSpaceDE", "w:autoSpaceDN",
              "w:bidi", "w:adjustRightInd", "w:snapToGrid", "w:spacing", "w:ind",
              "w:contextualSpacing", "w:mirrorIndents", "w:suppressOverlap", "w:jc",
              "w:textDirection", "w:textAlignment", "w:textboxTightWrap",
              "w:outlineLvl", "w:divId", "w:cnfStyle", "w:rPr", "w:sectPr", "w:pPrChange"),
    "w:tcPr": ("w:noWrap", "w:tcMar", "w:textDirection", "w:tcFitText", "w:vAlign",
               "w:hideMark", "w:headers", "w:cellIns", "w:cellDel", "w:cellMerge",
               "w:tcPrChange"),
}
UPDATE_FIELDS_SUCCESSORS = (
    "w:hdrShapeDefaults", "w:footnotePr", "w:endnotePr", "w:compat", "w:docVars",
    "w:rsids", "m:mathPr", "w:attachedSchema", "w:themeFontLang", "w:clrSchemeMapping",
    "w:doNotIncludeSubdocsInStats", "w:doNotAutoCompressPictures", "w:forceUpgrade",
    "w:captions", "w:readModeInkLockDown", "w:smartTagType", "sl:schemaLibrary",
    "w:shapeDefaults", "w:doNotEmbedSmartTags", "w:decimalSymbol", "w:listSeparator")


def shade(element_pr, fill_hex):
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    tag = "w:pPr" if element_pr.tag == qn("w:pPr") else "w:tcPr"
    element_pr.insert_element_before(shd, *SHD_SUCCESSORS[tag])


def add_field(para, instruction, placeholder=""):
    """Insert a Word field (for example PAGE or TOC) into a paragraph."""
    def fld(kind):
        r = OxmlElement("w:r")
        c = OxmlElement("w:fldChar")
        c.set(qn("w:fldCharType"), kind)
        r.append(c)
        return r
    para._p.append(fld("begin"))
    r = OxmlElement("w:r")
    t = OxmlElement("w:instrText")
    t.set(qn("xml:space"), "preserve")
    t.text = f" {instruction} "
    r.append(t)
    para._p.append(r)
    para._p.append(fld("separate"))
    if placeholder:
        para.add_run(placeholder)
    para._p.append(fld("end"))


def single_spacing(para, before=0, after=0):
    pf = para.paragraph_format
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    pf.line_spacing = 1.0


# ── inline Markdown ──────────────────────────────────────────────────────────

INLINE = re.compile(r"(`[^`]+`|\*\*|\*|\[[^\]]+\]\([^)\s]+\))")


def inline_parts(text):
    """Split inline Markdown into (text, bold, italic, code) parts.

    Code spans are atomic; ** and * toggle bold and italic, so that they
    can be nested (for example bold text that contains code).
    """
    parts, bold, italic, pos = [], False, False, 0
    for m in INLINE.finditer(text):
        if m.start() > pos:
            parts.append((text[pos:m.start()], bold, italic, False))
        tok = m.group(0)
        if tok == "**":
            bold = not bold
        elif tok == "*":
            italic = not italic
        elif tok.startswith("`"):
            parts.append((tok[1:-1], bold, italic, True))
        else:  # [text](url): keep the text, add the address after it
            label, url = re.match(r"\[([^\]]+)\]\(([^)]+)\)", tok).groups()
            parts.append((label, bold, italic, False))
            if url != label:
                parts.append((f" ({url})", bold, italic, False))
        pos = m.end()
    if pos < len(text):
        parts.append((text[pos:], bold, italic, False))
    if bold or italic:
        raise ValueError(f"unbalanced * or ** in: {text[:80]}")
    return parts


def plain(text):
    return "".join(p[0] for p in inline_parts(text))


def add_inline(para, text, size=12, code_delta=2):
    for chunk, bold, italic, code in inline_parts(text):
        if code:
            add_text(para, chunk, CODE_FONT, size - code_delta, bold, italic)
        else:
            add_text(para, chunk, BODY_FONT, size, bold, italic)


# ── document setup ───────────────────────────────────────────────────────────

def setup_document():
    doc = Document()

    for section in doc.sections:
        section.page_width = Cm(21.0)   # A4
        section.page_height = Cm(29.7)
        section.top_margin = Cm(2.5)
        section.bottom_margin = Cm(2.5)
        section.left_margin = Cm(3.0)   # wider left for binding
        section.right_margin = Cm(2.5)
        footer = section.footer.paragraphs[0]
        footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        add_field(footer, "PAGE", "1")

    styles = doc.styles
    strip_theme_fonts(doc.styles.element.find(qn("w:docDefaults")).find(qn("w:rPrDefault")).find(qn("w:rPr")))

    n = styles["Normal"]
    n.font.name = BODY_FONT
    n.font.size = Pt(12)
    n.paragraph_format.space_after = Pt(6)
    n.paragraph_format.space_before = Pt(0)
    n.paragraph_format.line_spacing = Pt(18)  # 1.5 spacing

    for lvl, sz, space_before in [(1, 16, 0), (2, 14, 18), (3, 12, 12)]:
        h = styles[f"Heading {lvl}"]
        strip_theme_fonts(h.element.rPr)
        h.font.name = BODY_FONT
        h.font.size = Pt(sz)
        h.font.bold = True
        h.font.italic = False
        h.font.color.rgb = RGBColor(0, 0, 0)
        h.paragraph_format.space_before = Pt(space_before)
        h.paragraph_format.space_after = Pt(6)
        h.paragraph_format.keep_with_next = True
        h.paragraph_format.page_break_before = (lvl == 1)

    # Ask Word to update the fields (table of contents, page numbers) on opening.
    upd = OxmlElement("w:updateFields")
    upd.set(qn("w:val"), "true")
    doc.settings.element.insert_element_before(upd, *UPDATE_FIELDS_SUCCESSORS)
    return doc


def usable_width(doc):
    s = doc.sections[0]
    return s.page_width - s.left_margin - s.right_margin


# ── block builders ───────────────────────────────────────────────────────────

def add_code_block(doc, code_lines):
    indent = Inches(0.2)
    avail_pt = (usable_width(doc) - indent) / 12700
    longest = max((len(l.expandtabs(4)) for l in code_lines), default=1)
    size = min(9.0, int(2 * avail_pt / (CODE_CHAR_WIDTH * max(longest, 1))) / 2)
    size = max(size, 6.5)
    para = doc.add_paragraph()
    para.paragraph_format.left_indent = indent
    single_spacing(para, before=6, after=6)
    shade(para._p.get_or_add_pPr(), "F2F2F2")
    add_text(para, "\n".join(l.expandtabs(4) for l in code_lines), CODE_FONT, size)
    return size, longest


def split_row(line):
    """Split a table row on | outside code spans."""
    cells, cur, in_code = [], "", False
    for ch in line.strip().strip("|"):
        if ch == "`":
            in_code = not in_code
        if ch == "|" and not in_code:
            cells.append(cur.strip())
            cur = ""
        else:
            cur += ch
    cells.append(cur.strip())
    return cells


def add_table(doc, rows):
    ncols = max(len(r) for r in rows)
    rows = [r + [""] * (ncols - len(r)) for r in rows]
    size = 10 if ncols <= 5 else 9 if ncols <= 7 else 8

    # Column widths: proportional to the text length, but at least as wide as
    # the longest word, so that no word has to be broken.
    # Widths are estimated at 0.5 em per character for Times New Roman (0.55
    # in the bold header) and 0.6 em for Courier New. A word longer than 60%
    # of the page is allowed to break, and less if the table does not fit at 8 pt.
    width = usable_width(doc)
    texts = [[plain(c) for c in r] for r in rows]
    natural = [max(min(len(t[c]), 60) for t in texts) + 2 for c in range(ncols)]

    def word_emu(cell_text, sz, header, cap):
        best = 0
        for chunk, _b, _i, code in inline_parts(cell_text):
            em = 0.6 * (sz - 1) if code else (0.55 if header else 0.5) * sz
            for w in chunk.split():
                best = max(best, (len(w) + 1) * em)
        return min(Pt(best), width * cap)

    def minimum_for(sz, cap=0.6):
        return [max(word_emu(r[c], sz, ri == 0, cap) for ri, r in enumerate(rows)) + Pt(11)  # cell margins: 2 x 108 twips
                for c in range(ncols)]

    minimum = minimum_for(size)
    while sum(minimum) > width and size > 8:
        size -= 0.5
        minimum = minimum_for(size)
    cap = 0.6  # still too wide at 8 pt: let the longest words (usually code) wrap
    while sum(minimum) > width and cap > 0.2:
        cap -= 0.05
        minimum = minimum_for(size, cap)
    widths = [width * nat / sum(natural) for nat in natural]
    for _ in range(ncols):  # raise narrow columns to their minimum, take from the rest
        short = [c for c in range(ncols) if widths[c] < minimum[c]]
        if not short:
            break
        deficit = sum(minimum[c] - widths[c] for c in short)
        for c in short:
            widths[c] = minimum[c]
        others = [c for c in range(ncols) if c not in short]
        room = sum(widths[c] for c in others)
        for c in others:
            widths[c] -= deficit * widths[c] / room
    total = sum(widths)
    if total > width:  # minimums of all columns exceed the page: shrink evenly
        widths = [w * width / total for w in widths]
    widths = [Emu(int(w)) for w in widths]

    tbl = doc.add_table(rows=len(rows), cols=ncols)
    tbl.style = "Table Grid"
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False  # python-docx writes <w:tblLayout w:type="fixed"/>
    tblpr = tbl._tbl.tblPr
    tblw = tblpr.find(qn("w:tblW"))
    if tblw is None:
        tblw = OxmlElement("w:tblW")
        tblpr.append(tblw)
    tblw.set(qn("w:w"), str(int(sum(widths) / 635)))
    tblw.set(qn("w:type"), "dxa")
    for ci, col in enumerate(tbl.columns):
        col.width = widths[ci]

    for ri, row_data in enumerate(rows):
        row = tbl.rows[ri]
        trpr = row._tr.get_or_add_trPr()
        cant = OxmlElement("w:cantSplit")
        trpr.append(cant)
        if ri == 0:
            hdr = OxmlElement("w:tblHeader")  # repeat header row on each page
            trpr.append(hdr)
        for ci, cell_text in enumerate(row_data):
            cell = row.cells[ci]
            cell.width = widths[ci]
            para = cell.paragraphs[0]
            single_spacing(para, before=1, after=1)
            if ri == 0:
                for chunk, _b, italic, code in inline_parts(cell_text):
                    add_text(para, chunk, CODE_FONT if code else BODY_FONT,
                             size - 1 if code else size, True, italic)
                shade(cell._tc.get_or_add_tcPr(), "D9D9D9")
            else:
                add_inline(para, cell_text, size, code_delta=1)
    spacer = doc.add_paragraph()
    single_spacing(spacer, before=0, after=0)
    spacer.paragraph_format.line_spacing = Pt(6)
    return size


def add_toc(doc):
    p = doc.add_paragraph()
    p.paragraph_format.page_break_before = True
    single_spacing(p, before=0, after=12)
    set_run_font(p.add_run(TOC_TITLE), BODY_FONT, 16, bold=True)
    toc = doc.add_paragraph()
    add_field(toc, 'TOC \\o "1-3" \\h \\z \\u',
              "Right-click here and choose Update Field to build the table of contents.")


# ── Markdown parser ──────────────────────────────────────────────────────────

def parse_and_build(doc, md_text, report):
    lines = md_text.split("\n")
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()

        if stripped == "" or re.match(r"^-{3,}$", stripped):
            i += 1
            continue

        if stripped.startswith("```"):
            i += 1
            code = []
            while i < n and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            report["code"].append(add_code_block(doc, code))
            continue

        m = re.match(r"^(#{1,6})\s+(.*)", line)
        if m:
            text = m.group(2).strip()
            if plain(text) == TOC_TITLE:   # replace the manual list by a TOC field
                add_toc(doc)
                i += 1
                while i < n and not re.match(r"^(#{1,6}\s|-{3,}\s*$)", lines[i]):
                    i += 1
                continue
            level = HEADING_LEVEL.get(len(m.group(1)), 3)
            para = doc.add_paragraph(style=f"Heading {level}")
            para.add_run(plain(text))
            i += 1
            continue

        if stripped.startswith("|"):
            block = []
            while i < n and lines[i].strip().startswith("|"):
                block.append(lines[i])
                i += 1
            rows = [split_row(l) for l in block
                    if not re.match(r"^\|[-| :]+\|$", l.strip())]
            report["tables"].append((len(rows), max(len(r) for r in rows), add_table(doc, rows)))
            continue

        m = re.match(r"^(\s*)[-*]\s+(.*)", line)
        if m:
            level = len(m.group(1)) // 2
            style = "List Bullet" if level == 0 else f"List Bullet {min(level + 1, 3)}"
            para = doc.add_paragraph(style=style)
            single_spacing(para, before=2, after=2)
            para.paragraph_format.line_spacing = Pt(18)
            add_inline(para, m.group(2))
            i += 1
            continue

        m = re.match(r"^(\s*)(\d+)\.\s+(.*)", line)
        if m:
            para = doc.add_paragraph()
            pf = para.paragraph_format
            pf.left_indent = Inches(0.35 + 0.25 * (len(m.group(1)) // 2))
            pf.first_line_indent = Inches(-0.35)
            pf.tab_stops.add_tab_stop(pf.left_indent)
            pf.space_before = Pt(2)
            pf.space_after = Pt(2)
            add_text(para, f"{m.group(2)}.\t", BODY_FONT, 12)
            add_inline(para, m.group(3))
            i += 1
            continue

        if line.startswith(">"):
            para = doc.add_paragraph()
            para.paragraph_format.left_indent = Inches(0.5)
            add_inline(para, line.lstrip(">").strip())
            i += 1
            continue

        add_inline(doc.add_paragraph(), stripped)
        i += 1


# ── front matter ─────────────────────────────────────────────────────────────

def centred(doc, text, size, bold=False, italic=False, before=0, after=0):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(before)
    p.paragraph_format.space_after = Pt(after)
    set_run_font(p.add_run(text), BODY_FONT, size, bold, italic)
    return p


def add_title_page(doc, title, subtitle):
    centred(doc, "[University Name]", 14, bold=True, before=72, after=6)
    centred(doc, "[Faculty / Department Name]", 13, after=48)
    centred(doc, title, 18, bold=True, before=48, after=36)
    centred(doc, subtitle, 13, italic=True, after=72)
    centred(doc, "Submitted by:\n[Your Full Name]\n[Student ID]", 12, after=24)
    centred(doc, "Supervisor:\n[Supervisor Name]", 12, after=72)
    centred(doc, "[Month] [Year]", 12, after=6)


def add_declaration(doc):
    doc.add_paragraph("Declaration of Originality", style="Heading 1")
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(48)
    set_run_font(p.add_run(
        "I hereby declare that the work presented in this thesis is my own original work, "
        "carried out under the supervision of [Supervisor Name]. All sources used have been "
        "cited and acknowledged in the reference list. This thesis has not been submitted "
        "for any other degree or professional qualification."), BODY_FONT, 12)
    p = doc.add_paragraph()
    set_run_font(p.add_run("Signature: _________________________     Date: _______________"),
                 BODY_FONT, 12)


def add_acknowledgements(doc):
    doc.add_paragraph("Acknowledgements", style="Heading 1")
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(12)
    set_run_font(p.add_run(
        "[Write your acknowledgements here — thank your supervisor, institution, "
        "and anyone who supported the work.]"), BODY_FONT, 12, italic=True)


# ── main ─────────────────────────────────────────────────────────────────────

def main():
    print(f"Reading {MD_PATH} ...")
    md_lines = MD_PATH.read_text(encoding="utf-8").split("\n")

    # The title (first "# " line) and the bold subtitle go on the title page.
    title = next(l[2:].strip() for l in md_lines if l.startswith("# "))
    subtitle = next(plain(l.strip()) for l in md_lines if l.startswith("**"))
    start = next(i for i, l in enumerate(md_lines) if l.startswith("## Abstract"))

    doc = setup_document()
    add_title_page(doc, title, subtitle)
    add_declaration(doc)
    add_acknowledgements(doc)

    report = {"code": [], "tables": []}
    parse_and_build(doc, "\n".join(md_lines[start:]), report)

    doc.save(DOCX_PATH)
    print(f"Saved {DOCX_PATH}: {len(report['tables'])} tables, {len(report['code'])} code blocks")
    small = [(s, l) for s, l in report["code"] if s < 8]
    if small:
        print("Code blocks set below 8 pt to fit the page (size, longest line):", small)
    print("Open the file in Word and accept the prompt to update fields (table of contents).")


if __name__ == "__main__":
    main()
