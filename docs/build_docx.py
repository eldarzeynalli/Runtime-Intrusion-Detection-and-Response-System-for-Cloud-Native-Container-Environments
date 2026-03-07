"""
Convert THESIS_DRAFT.md to THESIS_DRAFT.docx with proper Word formatting.
Run from project root: python docs/build_docx.py
"""

import re
from pathlib import Path
from docx import Document
from docx.shared import Pt, Inches, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

# ── paths ────────────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).parent
MD_PATH    = SCRIPT_DIR / "THESIS_DRAFT.md"
DOCX_PATH  = SCRIPT_DIR / "THESIS_DRAFT.docx"

# ── helpers ──────────────────────────────────────────────────────────────────

def set_paragraph_spacing(para, before=0, after=0, line_spacing=None):
    pf = para.paragraph_format
    pf.space_before = Pt(before)
    pf.space_after  = Pt(after)
    if line_spacing:
        from docx.shared import Pt as _Pt
        pf.line_spacing = _Pt(line_spacing)


def set_font(run, name="Times New Roman", size=12, bold=False,
             italic=False, color=None):
    run.font.name = name
    run.font.size = Pt(size)
    run.font.bold  = bold
    run.font.italic = italic
    if color:
        run.font.color.rgb = RGBColor(*color)


def add_page_break(doc):
    para = doc.add_paragraph()
    run  = para.add_run()
    run.add_break(docx.oxml.ns.qn and __import__("docx").enum.text.WD_BREAK.PAGE)


def shade_cell(cell, fill_hex="E8E8E8"):
    """Light grey background for table header cells."""
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd  = OxmlElement("w:shd")
    shd.set(qn("w:val"),   "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"),  fill_hex)
    tcPr.append(shd)


def set_cell_border(table):
    """Ensure table has visible borders."""
    for row in table.rows:
        for cell in row.cells:
            tc   = cell._tc
            tcPr = tc.get_or_add_tcPr()
            for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
                border = OxmlElement(f"w:{side}")
                border.set(qn("w:val"),  "single")
                border.set(qn("w:sz"),   "4")
                border.set(qn("w:space"), "0")
                border.set(qn("w:color"), "000000")
                borders = tcPr.find(qn("w:tcBorders"))
                if borders is None:
                    borders = OxmlElement("w:tcBorders")
                    tcPr.append(borders)
                borders.append(border)


def apply_inline(run_text):
    """Return list of (text, bold, italic, code) tuples from inline MD."""
    parts = []
    # split on **, *, ` keeping delimiters
    tokens = re.split(r'(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*|__[^_]+__)', run_text)
    for tok in tokens:
        if tok.startswith("**") and tok.endswith("**"):
            parts.append((tok[2:-2], True, False, False))
        elif tok.startswith("__") and tok.endswith("__"):
            parts.append((tok[2:-2], True, False, False))
        elif tok.startswith("`") and tok.endswith("`"):
            parts.append((tok[1:-1], False, False, True))
        elif tok.startswith("*") and tok.endswith("*"):
            parts.append((tok[1:-1], False, True, False))
        else:
            parts.append((tok, False, False, False))
    return parts


def add_formatted_para(doc, text, style="Normal", indent=None, keep=False):
    """Add a paragraph with inline bold/italic/code formatting."""
    para = doc.add_paragraph(style=style)
    if indent is not None:
        para.paragraph_format.left_indent = Inches(indent)
    if keep:
        para.paragraph_format.keep_with_next = True

    for chunk, bold, italic, code in apply_inline(text):
        run = para.add_run(chunk)
        if code:
            run.font.name = "Courier New"
            run.font.size = Pt(10)
        else:
            run.font.name  = "Times New Roman"
            run.font.size  = Pt(12)
            run.font.bold   = bold
            run.font.italic = italic
    return para


# ── document setup ───────────────────────────────────────────────────────────

def setup_document():
    doc = Document()

    # Page margins (2.5 cm all round — typical thesis)
    for section in doc.sections:
        section.top_margin    = Cm(2.5)
        section.bottom_margin = Cm(2.5)
        section.left_margin   = Cm(3.0)   # wider left for binding
        section.right_margin  = Cm(2.5)

    # Modify built-in styles
    styles = doc.styles

    # Normal
    n = styles["Normal"]
    n.font.name = "Times New Roman"
    n.font.size = Pt(12)
    n.paragraph_format.space_after  = Pt(6)
    n.paragraph_format.space_before = Pt(0)
    n.paragraph_format.line_spacing = Pt(18)  # 1.5 spacing

    # Headings
    for lvl, sz, bold, space_before in [
        (1, 16, True,  24),
        (2, 14, True,  18),
        (3, 12, True,  12),
        (4, 12, True,   6),
    ]:
        h = styles[f"Heading {lvl}"]
        h.font.name        = "Times New Roman"
        h.font.size        = Pt(sz)
        h.font.bold        = bold
        h.font.color.rgb   = RGBColor(0, 0, 0)
        h.paragraph_format.space_before = Pt(space_before)
        h.paragraph_format.space_after  = Pt(6)
        h.paragraph_format.keep_with_next = True

    return doc


# ── markdown parser ──────────────────────────────────────────────────────────

def parse_and_build(doc: Document, md_text: str):
    lines = md_text.split("\n")
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]

        # ── blank line ───────────────────────────────────────────────────────
        if line.strip() == "":
            i += 1
            continue

        # ── horizontal rule ─────────────────────────────────────────────────
        if re.match(r"^-{3,}$", line.strip()):
            doc.add_paragraph("", style="Normal")
            i += 1
            continue

        # ── fenced code block ────────────────────────────────────────────────
        if line.strip().startswith("```"):
            i += 1
            code_lines = []
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1  # skip closing ```
            code_text = "\n".join(code_lines)
            # Add code block as single paragraph with Courier New
            para = doc.add_paragraph()
            para.paragraph_format.left_indent  = Inches(0.5)
            para.paragraph_format.space_before = Pt(6)
            para.paragraph_format.space_after  = Pt(6)
            run = para.add_run(code_text)
            run.font.name = "Courier New"
            run.font.size = Pt(9)
            # Light grey background via paragraph shading
            pPr  = para._p.get_or_add_pPr()
            shd  = OxmlElement("w:shd")
            shd.set(qn("w:val"),   "clear")
            shd.set(qn("w:color"), "auto")
            shd.set(qn("w:fill"),  "F2F2F2")
            pPr.append(shd)
            continue

        # ── headings ─────────────────────────────────────────────────────────
        m = re.match(r"^(#{1,4})\s+(.*)", line)
        if m:
            level = len(m.group(1))
            text  = m.group(2).strip()
            para  = doc.add_paragraph(style=f"Heading {level}")
            # Strip any inline markdown from heading text
            clean = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
            clean = re.sub(r"`([^`]+)`",        r"\1", clean)
            para.add_run(clean).font.name = "Times New Roman"
            i += 1
            continue

        # ── table ─────────────────────────────────────────────────────────────
        if "|" in line and line.strip().startswith("|"):
            # Collect all table lines
            table_lines = []
            while i < n and "|" in lines[i] and lines[i].strip().startswith("|"):
                table_lines.append(lines[i])
                i += 1

            # Remove separator row (---|--- pattern)
            rows_raw = [l for l in table_lines
                        if not re.match(r"^\|[-| :]+\|$", l.strip())]

            if not rows_raw:
                continue

            # Parse cells
            def parse_row(r):
                return [c.strip() for c in r.strip().strip("|").split("|")]

            rows = [parse_row(r) for r in rows_raw]
            ncols = max(len(r) for r in rows)

            tbl = doc.add_table(rows=len(rows), cols=ncols)
            tbl.style = "Table Grid"
            tbl.alignment = WD_TABLE_ALIGNMENT.CENTER

            for ri, row_data in enumerate(rows):
                for ci, cell_text in enumerate(row_data):
                    if ci >= ncols:
                        break
                    cell = tbl.rows[ri].cells[ci]
                    cell.text = ""
                    para = cell.paragraphs[0]
                    clean_text = re.sub(r"\*\*([^*]+)\*\*", r"\1", cell_text)
                    clean_text = re.sub(r"`([^`]+)`",        r"\1", clean_text)
                    run = para.add_run(clean_text)
                    run.font.name = "Times New Roman"
                    run.font.size = Pt(10)
                    if ri == 0:
                        run.font.bold = True
                        shade_cell(cell, "D9D9D9")
                    para.paragraph_format.space_before = Pt(2)
                    para.paragraph_format.space_after  = Pt(2)

            doc.add_paragraph("", style="Normal")
            continue

        # ── bullet list ──────────────────────────────────────────────────────
        m = re.match(r"^[-*]\s+(.*)", line)
        if m:
            text = m.group(1)
            para = add_formatted_para(doc, text, style="List Bullet")
            para.paragraph_format.space_before = Pt(2)
            para.paragraph_format.space_after  = Pt(2)
            i += 1
            continue

        # ── numbered list ────────────────────────────────────────────────────
        m = re.match(r"^\d+\.\s+(.*)", line)
        if m:
            text = m.group(1)
            para = add_formatted_para(doc, text, style="List Number")
            para.paragraph_format.space_before = Pt(2)
            para.paragraph_format.space_after  = Pt(2)
            i += 1
            continue

        # ── blockquote / indented ─────────────────────────────────────────────
        if line.startswith(">"):
            text = line.lstrip("> ").strip()
            para = add_formatted_para(doc, text, indent=0.5)
            para.paragraph_format.space_before = Pt(4)
            para.paragraph_format.space_after  = Pt(4)
            i += 1
            continue

        # ── normal paragraph ─────────────────────────────────────────────────
        add_formatted_para(doc, line.strip())
        i += 1

    return doc


# ── title page ───────────────────────────────────────────────────────────────

def add_title_page(doc):
    # University name placeholder
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("[University Name]")
    r.font.name = "Times New Roman"
    r.font.size = Pt(14)
    r.font.bold = True
    set_paragraph_spacing(p, before=72, after=6)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("[Faculty / Department Name]")
    r.font.name = "Times New Roman"
    r.font.size = Pt(13)
    set_paragraph_spacing(p, before=0, after=48)

    # Title
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Implementation of a Runtime Intrusion Detection\nand Response System for Cloud Native Container Environments")
    r.font.name = "Times New Roman"
    r.font.size = Pt(18)
    r.font.bold = True
    set_paragraph_spacing(p, before=48, after=36)

    # Subtitle
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Master of Science Thesis\nComputer Science / Cybersecurity")
    r.font.name = "Times New Roman"
    r.font.size = Pt(13)
    r.font.italic = True
    set_paragraph_spacing(p, before=0, after=72)

    # Author
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Submitted by:\n[Your Full Name]\n[Student ID]")
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)
    set_paragraph_spacing(p, before=0, after=24)

    # Supervisor
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Supervisor:\n[Supervisor Name]")
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)
    set_paragraph_spacing(p, before=0, after=72)

    # Date
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("[Month] [Year]")
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)
    set_paragraph_spacing(p, before=0, after=6)

    # Page break after title page
    doc.add_page_break()


# ── declaration page ──────────────────────────────────────────────────────────

def add_declaration(doc):
    p = doc.add_paragraph(style="Heading 1")
    p.add_run("Declaration of Originality")

    body = (
        "I hereby declare that the work presented in this thesis is my own original work, "
        "carried out under the supervision of [Supervisor Name]. All sources used have been "
        "cited and acknowledged in the reference list. This thesis has not been submitted "
        "for any other degree or professional qualification."
    )
    p2 = doc.add_paragraph(body)
    p2.paragraph_format.space_before = Pt(12)
    p2.paragraph_format.space_after  = Pt(48)
    for run in p2.runs:
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)

    p3 = doc.add_paragraph("Signature: _________________________     Date: _______________")
    for run in p3.runs:
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)

    doc.add_page_break()


# ── acknowledgements ──────────────────────────────────────────────────────────

def add_acknowledgements(doc):
    p = doc.add_paragraph(style="Heading 1")
    p.add_run("Acknowledgements")

    body = (
        "[Write your acknowledgements here — thank your supervisor, institution, "
        "and anyone who supported the work.]"
    )
    p2 = doc.add_paragraph(body)
    p2.paragraph_format.space_before = Pt(12)
    for run in p2.runs:
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)
        run.font.italic = True

    doc.add_page_break()


# ── main ─────────────────────────────────────────────────────────────────────

def main():
    print(f"Reading {MD_PATH} ...")
    md_text = MD_PATH.read_text(encoding="utf-8")

    # Remove the very first H1 title line (we put it on the title page instead)
    md_lines = md_text.split("\n")
    # Skip the first few lines that are the document title and bold subtitle
    start = 0
    for idx, l in enumerate(md_lines):
        if l.startswith("## Abstract"):
            start = idx
            break
    md_body = "\n".join(md_lines[start:])

    print("Building Word document ...")
    doc = setup_document()

    # Front matter
    add_title_page(doc)
    add_declaration(doc)
    add_acknowledgements(doc)

    # Body (from Abstract onwards)
    parse_and_build(doc, md_body)

    print(f"Saving to {DOCX_PATH} ...")
    doc.save(DOCX_PATH)
    print("Done! Open THESIS_DRAFT.docx in Microsoft Word.")


if __name__ == "__main__":
    import docx  # noqa – confirm import works
    main()
