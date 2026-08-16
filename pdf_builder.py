"""
pdf_builder.py
--------------
Renders everything stored in SQLite for a job into a single, neatly
styled PDF using ReportLab (Platypus). No LLM is involved anywhere in this
pipeline -- structure comes straight from the DOM order captured during
crawling, "Key Points" boxes come from the TextRank summarizer, and code
gets real syntax highlighting via Pygments' tokenizer (colours only, no
generation).

Document layout
================
1. Cover page            - topic, generation date, crawl stats
2. Table of contents      - auto-generated, clickable (page bookmarks)
3. Per scraped page:
     - Section heading (bookmarked, linked from ToC)
     - Source URL + crawl depth (small italic byline)
     - "Key Points" shaded box  <- extractive summary (TextRank)
     - Full original content, in original document order:
       headings / paragraphs / bullet lists / syntax-highlighted code
4. Appendix: aggregated keyword index + full sitemap of crawled URLs

Nothing from the scrape is dropped: the summary box supplements, but never
replaces, the complete verbatim text and code that follows it.
"""

import html
import os
import re
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle,
    ListFlowable, ListItem, NextPageTemplate, Flowable, KeepTogether,
)
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.pdfgen import canvas as pdfcanvas

from pygments import lex
from pygments.lexers import get_lexer_by_name, TextLexer
from pygments.token import Token

import database as db
import summarizer

PAGE_W, PAGE_H = LETTER
MARGIN = 0.85 * inch

# Approximate colour palette for syntax highlighting (token base type -> hex)
TOKEN_COLORS = {
    Token.Keyword: "#0033b3",
    Token.Keyword.Constant: "#0033b3",
    Token.Keyword.Declaration: "#0033b3",
    Token.Keyword.Namespace: "#0033b3",
    Token.Name.Builtin: "#7a3e9d",
    Token.Name.Function: "#7a3e9d",
    Token.Name.Class: "#7a3e9d",
    Token.Name.Decorator: "#a35200",
    Token.String: "#067d17",
    Token.String.Doc: "#8c8c8c",
    Token.Number: "#1750eb",
    Token.Comment: "#8c8c8c",
    Token.Comment.Single: "#8c8c8c",
    Token.Operator: "#000000",
    Token.Punctuation: "#000000",
    Token.Error: "#c7254e",
}


def _color_for_token(ttype):
    while ttype is not None:
        if ttype in TOKEN_COLORS:
            return TOKEN_COLORS[ttype]
        ttype = ttype.parent
    return "#1f1f1f"


def _xml_escape(text):
    return html.escape(text, quote=False)


def highlight_code_markup(code, language):
    """Tokenize `code` with Pygments and return ReportLab XML markup
    (<font color=...> spans, <br/> for newlines) for use inside a Paragraph
    with a monospace font. Falls back to plain escaped text on any error."""
    try:
        lexer = get_lexer_by_name(language, stripnl=False) if language else TextLexer(stripnl=False)
    except Exception:
        lexer = TextLexer(stripnl=False)

    out = []
    try:
        for ttype, value in lex(code, lexer):
            if value == "":
                continue
            color = _color_for_token(ttype)
            escaped = _xml_escape(value)
            escaped = escaped.replace("\n", "<br/>")
            escaped = escaped.replace("\t", "&nbsp;" * 4)
            escaped = re.sub(r"(?<=\S) (?=\S)", " ", escaped)  # keep single spaces as-is
            escaped = escaped.replace("  ", "&nbsp;&nbsp;")
            out.append(f'<font color="{color}">{escaped}</font>')
    except Exception:
        return _xml_escape(code).replace("\n", "<br/>")

    return "".join(out)


# ------------------------------------------------------------- styles ----

def build_stylesheet():
    ss = getSampleStyleSheet()

    ss.add(ParagraphStyle(
        name="CoverTitle", fontName="Helvetica-Bold", fontSize=28, leading=34,
        alignment=TA_CENTER, textColor=colors.HexColor("#12233d"), spaceAfter=14,
    ))
    ss.add(ParagraphStyle(
        name="CoverSubtitle", fontName="Helvetica", fontSize=13, leading=18,
        alignment=TA_CENTER, textColor=colors.HexColor("#4a5a72"), spaceAfter=6,
    ))
    ss.add(ParagraphStyle(
        name="CoverMeta", fontName="Helvetica", fontSize=10, leading=14,
        alignment=TA_CENTER, textColor=colors.HexColor("#6b7688"),
    ))
    ss.add(ParagraphStyle(
        name="CoverPartialNotice", fontName="Helvetica-Bold", fontSize=10, leading=14,
        alignment=TA_CENTER, textColor=colors.HexColor("#8a5b00"),
    ))
    ss.add(ParagraphStyle(
        name="SectionH1", fontName="Helvetica-Bold", fontSize=18, leading=22,
        textColor=colors.HexColor("#12233d"), spaceBefore=6, spaceAfter=8,
        borderColor=colors.HexColor("#c7d2e0"), borderWidth=0,
    ))
    ss.add(ParagraphStyle(
        name="SectionByline", fontName="Helvetica-Oblique", fontSize=8.5, leading=11,
        textColor=colors.HexColor("#7a8699"), spaceAfter=10,
    ))
    ss.add(ParagraphStyle(
        name="DocH2", fontName="Helvetica-Bold", fontSize=14, leading=18,
        textColor=colors.HexColor("#1b3358"), spaceBefore=10, spaceAfter=6,
    ))
    ss.add(ParagraphStyle(
        name="DocH3", fontName="Helvetica-Bold", fontSize=12, leading=16,
        textColor=colors.HexColor("#2b4a75"), spaceBefore=8, spaceAfter=5,
    ))
    ss.add(ParagraphStyle(
        name="DocH4", fontName="Helvetica-BoldOblique", fontSize=10.5, leading=14,
        textColor=colors.HexColor("#3a5a85"), spaceBefore=6, spaceAfter=4,
    ))
    ss.add(ParagraphStyle(
        name="BodyPara", parent=ss["BodyText"], fontName="Helvetica", fontSize=9.7,
        leading=14, spaceAfter=6, alignment=TA_LEFT,
    ))
    ss.add(ParagraphStyle(
        name="BulletPara", parent=ss["BodyText"], fontName="Helvetica", fontSize=9.7,
        leading=13, spaceAfter=2,
    ))
    ss.add(ParagraphStyle(
        name="SummaryHeading", fontName="Helvetica-Bold", fontSize=10, leading=13,
        textColor=colors.HexColor("#8a5b00"), spaceAfter=3,
    ))
    ss.add(ParagraphStyle(
        name="SummaryBullet", fontName="Helvetica", fontSize=9.3, leading=13,
        textColor=colors.HexColor("#4a3900"), spaceAfter=2,
    ))
    ss.add(ParagraphStyle(
        name="CodeLabel", fontName="Helvetica-Bold", fontSize=7.7, leading=10,
        textColor=colors.HexColor("#ffffff"),
    ))
    ss.add(ParagraphStyle(
        name="CodeBody", fontName="Courier", fontSize=8.1, leading=10.8,
        textColor=colors.HexColor("#1f1f1f"),
    ))
    ss.add(ParagraphStyle(
        name="TOCHeading", fontName="Helvetica-Bold", fontSize=20,
        textColor=colors.HexColor("#12233d"), spaceAfter=14,
    ))
    return ss


# --------------------------------------------------------- doc template ----

class BookmarkedDocTemplate(SimpleDocTemplate):
    """SimpleDocTemplate that records TOC entries + PDF bookmarks whenever a
    flowable tagged with `_toc_level` / `_toc_key` passes through afterFlowable."""

    def afterFlowable(self, flowable):
        text = getattr(flowable, "_toc_text", None)
        level = getattr(flowable, "_toc_level", None)
        if text is None or level is None:
            return
        key = getattr(flowable, "_toc_key", text)
        self.canv.bookmarkPage(key)
        self.canv.addOutlineEntry(text, key, level=level, closed=(level > 0))
        self.notify("TOCEntry", (level, text, self.page, key))


def _tagged_heading(text, style, level, key):
    p = Paragraph(_xml_escape(text), style)
    p._toc_text = text
    p._toc_level = level
    p._toc_key = key
    return p


def _header_footer(canvas_obj, doc, topic):
    canvas_obj.saveState()
    canvas_obj.setFont("Helvetica", 8)
    canvas_obj.setFillColor(colors.HexColor("#8a93a3"))
    canvas_obj.drawString(MARGIN, 0.55 * inch, f"{topic} — Compiled Reference")
    canvas_obj.drawRightString(PAGE_W - MARGIN, 0.55 * inch, f"Page {doc.page}")
    canvas_obj.setStrokeColor(colors.HexColor("#d8dee8"))
    canvas_obj.line(MARGIN, 0.72 * inch, PAGE_W - MARGIN, 0.72 * inch)
    canvas_obj.restoreState()


def _code_box(code_text, language):
    """A shaded, bordered box (single-cell Table) containing syntax-highlighted
    monospace code, with a small language chip above it."""
    styles = build_stylesheet()
    markup = highlight_code_markup(code_text, language)
    code_para = Paragraph(markup, styles["CodeBody"])

    lang_label = (language or "text").upper()
    chip = Table([[Paragraph(lang_label, styles["CodeLabel"])]],
                 colWidths=[0.9 * inch])
    chip.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#334766")),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))

    body = Table([[chip], [code_para]], colWidths=[PAGE_W - 2 * MARGIN])
    body.setStyle(TableStyle([
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f4f6fa")),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#334766")),
        ("TOPPADDING", (0, 1), (-1, 1), 8),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 8),
        ("LEFTPADDING", (0, 1), (-1, 1), 10),
        ("RIGHTPADDING", (0, 1), (-1, 1), 10),
        ("TOPPADDING", (0, 0), (-1, 0), 0),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 0),
        ("LEFTPADDING", (0, 0), (-1, 0), 0),
    ]))
    return KeepTogether([body, Spacer(1, 8)])


def _summary_box(sentences, styles):
    if not sentences:
        return None
    rows = [[Paragraph("KEY POINTS (auto-extracted, TextRank)", styles["SummaryHeading"])]]
    for s in sentences:
        rows.append([Paragraph("&#8226;&nbsp; " + _xml_escape(s), styles["SummaryBullet"])])
    t = Table(rows, colWidths=[PAGE_W - 2 * MARGIN])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fff8e5")),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#e0b84a")),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
    ]))
    return KeepTogether([t, Spacer(1, 10)])


HEADING_STYLE_BY_LEVEL = {1: "DocH2", 2: "DocH2", 3: "DocH3", 4: "DocH4", 5: "DocH4", 6: "DocH4"}


def build_pdf(job_id, output_dir="output", partial=False):
    """Renders the PDF for a job. `partial=True` marks the cover page to
    make clear the crawl was cancelled/timed out before finishing normally
    -- the document is still built from whatever *was* scraped rather than
    being discarded, but the reader should know it isn't the full site."""
    job = db.get_job(job_id)
    if job is None:
        raise ValueError(f"No such job: {job_id}")

    styles = build_stylesheet()
    os.makedirs(output_dir, exist_ok=True)
    safe_topic = re.sub(r"[^A-Za-z0-9_-]+", "_", job["topic"])[:60] or "topic"
    output_path = os.path.join(output_dir, f"{safe_topic}_job{job_id}.pdf")

    doc = BookmarkedDocTemplate(
        output_path, pagesize=LETTER,
        leftMargin=MARGIN, rightMargin=MARGIN, topMargin=1.0 * inch, bottomMargin=0.9 * inch,
        title=f"{job['topic']} - Compiled Reference", author="EduScraper (non-LLM pipeline)",
    )

    story = []
    pages = db.get_pages_for_job(job_id)
    stats = db.job_stats(job_id)

    # ---------------------------------------------------------- cover ----
    story.append(Spacer(1, 1.6 * inch))
    story.append(Paragraph(_xml_escape(job["topic"]), styles["CoverTitle"]))
    story.append(Paragraph("Compiled Reference &amp; Study Document", styles["CoverSubtitle"]))
    if partial:
        story.append(Spacer(1, 0.15 * inch))
        story.append(Paragraph(
            "PARTIAL RESULT — the crawl was stopped before finishing normally "
            "(cancelled or timed out). This document reflects only the pages gathered "
            "up to that point.", styles["CoverPartialNotice"]))
    story.append(Spacer(1, 0.4 * inch))
    story.append(Paragraph(
        f"Generated {datetime.now().strftime('%d %B %Y, %H:%M')}", styles["CoverMeta"]))
    story.append(Paragraph(
        f"Seed source: {_xml_escape(job['seed_url'])}", styles["CoverMeta"]))
    story.append(Paragraph(
        f"Crawl depth: {job['max_depth']}  |  Pages compiled: {stats['pages']}  |  "
        f"Code samples: {stats['code_blocks']}  |  Text segments: {stats['text_blocks']}",
        styles["CoverMeta"]))
    story.append(Spacer(1, 0.3 * inch))
    story.append(Paragraph(
        "Summaries generated with TextRank (graph-based, TF-IDF cosine similarity) — "
        "no generative AI was used to write or alter any content.", styles["CoverMeta"]))
    story.append(PageBreak())

    # -------------------------------------------------------------- toc ----
    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle(name="TOC0", fontName="Helvetica-Bold", fontSize=11, leftIndent=0,
                        spaceAfter=6, textColor=colors.HexColor("#12233d")),
        ParagraphStyle(name="TOC1", fontName="Helvetica", fontSize=9.5, leftIndent=16,
                        spaceAfter=3, textColor=colors.HexColor("#3a4a63")),
    ]
    story.append(Paragraph("Table of Contents", styles["TOCHeading"]))
    story.append(toc)
    story.append(PageBreak())

    # ------------------------------------------------------ per-page sections ----
    for page in pages:
        text_blocks = db.get_text_blocks(page["id"])
        code_blocks = db.get_code_blocks(page["id"])

        merged = sorted(
            [dict(b, kind="text") for b in text_blocks] + [dict(b, kind="code") for b in code_blocks],
            key=lambda b: b["order_idx"],
        )

        section_key = f"page-{page['id']}"
        title = page["title"] or page["url"]
        story.append(_tagged_heading(title, styles["SectionH1"], level=0, key=section_key))
        depth_note = f"Depth {page['depth']} from seed" if page["depth"] else "Seed page"
        story.append(Paragraph(
            f"Source: {_xml_escape(page['url'])} &nbsp;&mdash;&nbsp; {depth_note}",
            styles["SectionByline"]))

        paragraphs_only = [b["text"] for b in text_blocks if b["block_type"] == "paragraph"]
        summary_sentences = summarizer.textrank_summarize(paragraphs_only, max_sentences=4)
        box = _summary_box(summary_sentences, styles)
        if box:
            story.append(box)

        list_buffer = []
        first_heading_skipped = False
        for block in merged:
            if block["kind"] == "code":
                if list_buffer:
                    story.append(_flush_bullets(list_buffer, styles))
                    list_buffer = []
                story.append(_code_box(block["code"], block["language"]))
                continue

            btype = block["block_type"]
            if btype == "heading":
                if list_buffer:
                    story.append(_flush_bullets(list_buffer, styles))
                    list_buffer = []
                # skip the page's own top-level H1 if it just repeats the
                # section title we already rendered above (avoids a
                # redundant duplicate entry in the table of contents)
                if (not first_heading_skipped and block["level"] == 1
                        and block["text"].strip() == title.strip()):
                    first_heading_skipped = True
                    continue
                first_heading_skipped = True
                lvl = block["level"] or 2
                style_name = HEADING_STYLE_BY_LEVEL.get(lvl, "DocH4")
                toc_level = 1 if lvl <= 2 else 2
                heading_key = f"page-{page['id']}-h-{block['id']}"
                story.append(_tagged_heading(block["text"], styles[style_name],
                                              level=toc_level, key=heading_key))
            elif btype == "list_item":
                list_buffer.append(block["text"])
            else:  # paragraph
                if list_buffer:
                    story.append(_flush_bullets(list_buffer, styles))
                    list_buffer = []
                story.append(Paragraph(_xml_escape(block["text"]), styles["BodyPara"]))

        if list_buffer:
            story.append(_flush_bullets(list_buffer, styles))

        story.append(Spacer(1, 6))
        story.append(PageBreak())

    # -------------------------------------------------------- appendix ----
    story.append(_tagged_heading("Appendix A — Keyword Index", styles["SectionH1"],
                                  level=0, key="appendix-keywords"))
    all_text = []
    for page in pages:
        all_text.extend(b["text"] for b in db.get_text_blocks(page["id"]))
    keywords = summarizer.extract_keywords(all_text, top_k=40)
    story.append(Paragraph(
        "Distinctive terms across the compiled material, ranked by TF-IDF (non-LLM):",
        styles["BodyPara"]))
    story.append(Paragraph(_xml_escape(", ".join(keywords)), styles["BodyPara"]))
    story.append(Spacer(1, 14))

    story.append(_tagged_heading("Appendix B — Crawled Sitemap", styles["SectionH1"],
                                  level=0, key="appendix-sitemap"))
    for page in pages:
        indent = "&nbsp;&nbsp;&nbsp;&nbsp;" * page["depth"]
        story.append(Paragraph(
            f"{indent}&#8226; [{page['depth']}] {_xml_escape(page['title'] or '')} "
            f"&mdash; {_xml_escape(page['url'])}", styles["BulletPara"]))

    def _on_page(c, d):
        _header_footer(c, d, job["topic"])

    doc.multiBuild(story, onFirstPage=_on_page, onLaterPages=_on_page)

    db.set_job_pdf(job_id, output_path)
    return output_path


def _flush_bullets(items, styles):
    bullets = [ListItem(Paragraph(_xml_escape(t), styles["BulletPara"]), leftIndent=14)
               for t in items]
    return KeepTogether([ListFlowable(bullets, bulletType="bullet", start="circle",
                                       leftIndent=14, spaceAfter=6)])
