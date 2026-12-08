"""Minimal Word (.docx) writer - standard library only.

Builds WordprocessingML directly: styles, headings with bookmarks, a contents field Word refreshes on opening,
paragraphs with runs, bullet and numbered lists, tables (shading, spans, repeated header rows), call-outs,
questionnaire check boxes, a header and a "Page X of Y" footer, portrait and landscape sections. Child elements are
written in ECMA-376 schema order: Word rejects files whose elements are out of order (LibreOffice does not mind).
"""

from __future__ import annotations

import datetime as _dt
import io
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS = f'xmlns:w="{W_NS}" xmlns:r="{R_NS}"'
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
DOC_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

PAGE = {"A4": (11906, 16838), "Letter": (12240, 15840)}  # twips (1/1440 inch)
CM = 567  # twips per centimetre
_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
CALLOUT = {"info": ("EAF2FB", "2E75B6"), "note": ("F3F4F6", "6B7280"), "success": ("E8F5E9", "2E7D32"),
           "warning": ("FFF4E5", "B26B00"), "danger": ("FDECEC", "C62828")}
BOX_FONT = "Segoe UI Symbol"


def clean(text: Any) -> str:
    """Text safe for XML 1.0 (no control characters or lone surrogates)."""
    return _ILLEGAL.sub("", "" if text is None else str(text))


def esc(text: Any) -> str:
    return clean(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def attr(text: Any) -> str:
    return esc(text).replace('"', "&quot;")


def hexcolor(value: Optional[str]) -> Optional[str]:
    v = (value or "").lstrip("#").upper()
    return v if re.fullmatch(r"[0-9A-F]{6}", v) else None


class R:
    """A run of text with direct formatting (None = inherit from the paragraph)."""

    def __init__(self, text: Any, bold: Optional[bool] = None, italic: Optional[bool] = None,
                 color: Optional[str] = None, size: Optional[float] = None, mono: bool = False,
                 link: Optional[str] = None, fill: Optional[str] = None, underline: bool = False,
                 superscript: bool = False, font: Optional[str] = None):
        self.text = "" if text is None else str(text)
        self.bold, self.italic, self.color, self.size = bold, italic, color, size
        self.mono, self.link, self.fill, self.underline = mono, link, fill, underline
        self.superscript, self.font = superscript, font


class Cell:
    """A table cell with its own shading, alignment and horizontal span."""

    def __init__(self, content: Any, fill: Optional[str] = None, bold: Optional[bool] = None,
                 color: Optional[str] = None, align: Optional[str] = None, span: int = 1,
                 size: Optional[float] = None):
        self.content, self.fill, self.bold, self.color = content, fill, bold, color
        self.align, self.span, self.size = align, max(1, int(span or 1)), size


Content = Union[str, R, Sequence[Any], None]

_INLINE = re.compile(r"(\*\*[^*]+\*\*|__[^_]+__|(?<![\w*])\*[^*\s][^*]*\*(?!\w)|(?<!\w)_[^_\s][^_]*_(?!\w)|"
                     r"`[^`]+`|\[[^\]]+\]\((?:https?://|#)[^)\s]+\))")


def inline_runs(text: str) -> List[R]:
    """**bold**, *italic* / _italic_, `code` and [text](url) -> runs."""
    out: List[R] = []
    for part in _INLINE.split(text or ""):
        if not part:
            continue
        if (part.startswith("**") and part.endswith("**")) or (part.startswith("__") and part.endswith("__")):
            out.append(R(part[2:-2], bold=True))
        elif len(part) > 2 and part[0] == part[-1] and part[0] in "*_" and _INLINE.fullmatch(part):
            out.append(R(part[1:-1], italic=True))
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            out.append(R(part[1:-1], mono=True))
        elif part.startswith("[") and _INLINE.fullmatch(part):
            label, url = re.match(r"\[([^\]]+)\]\(([^)\s]+)\)", part).groups()
            out.append(R(label, link=url, underline=True, color="1F5FAD"))
        else:
            out.append(R(part))
    return out


def _runs(content: Content) -> List[R]:
    if content is None:
        return []
    if isinstance(content, R):
        return [content]
    if isinstance(content, (list, tuple)):
        out: List[R] = []
        for c in content:
            out.extend(_runs(c))
        return out
    return [R(content)]


def _t(text: str) -> str:
    """Run content: text, line breaks and tabs."""
    parts = []
    for i, line in enumerate(clean(text).split("\n")):
        if i:
            parts.append("<w:br/>")
        for j, chunk in enumerate(line.split("\t")):
            if j:
                parts.append("<w:tab/>")
            if chunk:
                parts.append(f'<w:t xml:space="preserve">{esc(chunk)}</w:t>')
    return "".join(parts)


def _rpr(bold: Optional[bool] = None, italic: Optional[bool] = None, color: Optional[str] = None,
         size: Optional[float] = None, font: Optional[str] = None, underline: bool = False,
         fill: Optional[str] = None, superscript: bool = False, style: Optional[str] = None,
         east_asia: Optional[str] = None) -> str:
    p = []
    if style:
        p.append(f'<w:rStyle w:val="{attr(style)}"/>')
    if font:
        ea = f' w:eastAsia="{attr(east_asia)}"' if east_asia else ""
        p.append(f'<w:rFonts w:ascii="{attr(font)}" w:hAnsi="{attr(font)}"{ea} w:cs="{attr(font)}"/>')
    if bold:
        p.append("<w:b/><w:bCs/>")
    if italic:
        p.append("<w:i/><w:iCs/>")
    if hexcolor(color):
        p.append(f'<w:color w:val="{hexcolor(color)}"/>')
    if size:
        half = int(round(float(size) * 2))
        p.append(f'<w:sz w:val="{half}"/><w:szCs w:val="{half}"/>')
    if underline:
        p.append('<w:u w:val="single"/>')
    if hexcolor(fill):
        p.append(f'<w:shd w:val="clear" w:color="auto" w:fill="{hexcolor(fill)}"/>')
    if superscript:
        p.append('<w:vertAlign w:val="superscript"/>')
    return f"<w:rPr>{''.join(p)}</w:rPr>" if p else ""


def _ppr(style: Optional[str] = None, keep_next: bool = False, page_break: bool = False,
         num: Optional[Tuple[int, int]] = None, border_bottom: Optional[str] = None, fill: Optional[str] = None,
         tabs: Sequence[Tuple[str, int, str]] = (), before: Optional[int] = None, after: Optional[int] = None,
         line: Optional[int] = None, line_exact: bool = False, indent: Optional[int] = None,
         hanging: Optional[int] = None, align: Optional[str] = None, rpr: str = "", sect: str = "") -> str:
    """Paragraph properties in CT_PPr order."""
    p = []
    if style:
        p.append(f'<w:pStyle w:val="{attr(style)}"/>')
    if keep_next:
        p.append("<w:keepNext/>")
    if page_break:
        p.append("<w:pageBreakBefore/>")
    if num:
        p.append(f'<w:numPr><w:ilvl w:val="{num[1]}"/><w:numId w:val="{num[0]}"/></w:numPr>')
    if hexcolor(border_bottom):
        p.append(f'<w:pBdr><w:bottom w:val="single" w:sz="4" w:space="1" w:color="{hexcolor(border_bottom)}"/></w:pBdr>')
    if hexcolor(fill):
        p.append(f'<w:shd w:val="clear" w:color="auto" w:fill="{hexcolor(fill)}"/>')
    if tabs:
        p.append("<w:tabs>" + "".join(f'<w:tab w:val="{v}" w:leader="{ld}" w:pos="{pos}"/>' for v, pos, ld in tabs)
                 + "</w:tabs>")
    if before is not None or after is not None or line is not None:
        a = "".join(f' w:{k}="{v}"' for k, v in (("before", before), ("after", after), ("line", line)) if v is not None)
        if line is not None:
            a += f' w:lineRule="{"exact" if line_exact else "auto"}"'
        p.append(f"<w:spacing{a}/>")
    if indent is not None or hanging is not None:
        p.append(f'<w:ind w:left="{indent or 0}"' + (f' w:hanging="{hanging}"' if hanging else "") + "/>")
    if align in ("left", "center", "right", "justify"):
        p.append(f'<w:jc w:val="{"both" if align == "justify" else align}"/>')
    p.append(rpr)
    p.append(sect)
    body = "".join(p)
    return f"<w:pPr>{body}</w:pPr>" if body else ""


class Document:
    """A Word document built block by block; `save()` writes the .docx package."""

    def __init__(self, title: str = "", subject: str = "", author: str = "", keywords: Iterable[str] = (),
                 header_text: str = "", footer_text: str = "", page_size: str = "A4", landscape: bool = False,
                 margins_cm: Tuple[float, float, float, float] = (2.0, 2.0, 2.0, 2.0), font: str = "Calibri",
                 font_size: float = 10, accent: str = "17457F", created: Optional[_dt.datetime] = None):
        self.title, self.subject, self.author = title, subject, author
        self.keywords = list(keywords)
        self.header_text, self.footer_text = header_text, footer_text
        self.page = PAGE.get(page_size, PAGE["A4"])
        self.margins = tuple(int(round(m * CM)) for m in margins_cm)  # top, right, bottom, left
        self.font, self.font_size = font, font_size
        self.accent = hexcolor(accent) or "17457F"
        created = created or _dt.datetime.now(_dt.timezone.utc)
        if created.tzinfo is not None:
            created = created.astimezone(_dt.timezone.utc).replace(tzinfo=None)
        self.created = created.replace(microsecond=0)
        self.landscape = landscape
        self._body: List[str] = []
        self._headings: List[Tuple[int, str, str]] = []
        self._links: List[str] = []           # external hyperlink targets (rId order)
        self._nums: List[int] = []            # numbering instances: abstractNum id per numId (numId = index + 1)
        self._bookmarks = 0
        self._title_page = False
        self._first_section = True
        self._toc: Optional[Tuple[int, Tuple[int, int]]] = None
        self._bullet_num = self._new_num(0)

    # -- helpers -------------------------------------------------------------------------------------
    @property
    def text_width(self) -> int:
        w, h = self.page
        width = h if self.landscape else w
        return width - self.margins[1] - self.margins[3]

    def _new_num(self, abstract: int) -> int:
        self._nums.append(abstract)
        return len(self._nums)

    def _run(self, r: R, base: Dict[str, Any]) -> str:
        bold = r.bold if r.bold is not None else base.get("bold")
        italic = r.italic if r.italic is not None else base.get("italic")
        color = r.color or base.get("color")
        size = r.size or base.get("size")
        font = "Consolas" if r.mono else (r.font or base.get("font"))
        style = "Hyperlink" if r.link and not (r.color or r.underline) else None
        rpr = _rpr(bold, italic, color, size, font, r.underline, r.fill or (None if not r.mono else "F1F3F5"),
                   r.superscript, style)
        run = f"<w:r>{rpr}{_t(r.text)}</w:r>"
        if r.link:
            if r.link.startswith("#"):
                return f'<w:hyperlink w:anchor="{attr(r.link[1:])}" w:history="1">{run}</w:hyperlink>'
            if re.match(r"^(https?|mailto):", r.link, re.I):
                self._links.append(r.link)
                return f'<w:hyperlink r:id="rIdL{len(self._links)}" w:history="1">{run}</w:hyperlink>'
        return run

    def _runs_xml(self, content: Content, **base: Any) -> str:
        return "".join(self._run(r, base) for r in _runs(content))

    def _p(self, content: Content, ppr: str = "", **base: Any) -> str:
        return f"<w:p>{ppr}{self._runs_xml(content, **base)}</w:p>"

    # -- blocks --------------------------------------------------------------------------------------
    def heading(self, text: str, level: int = 1, page_break: bool = False, anchor: Optional[str] = None) -> str:
        level = min(max(int(level), 1), 4)
        self._bookmarks += 1
        bid = self._bookmarks
        used = {h[2] for h in self._headings}
        valid = anchor and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,39}", anchor) and anchor not in used
        name = anchor if valid else f"_Toc{bid:06d}"
        self._headings.append((level, clean(text), name))
        self._body.append(f'<w:p>{_ppr(style=f"Heading{level}", page_break=page_break)}'
                          f'<w:bookmarkStart w:id="{bid}" w:name="{attr(name)}"/>{self._runs_xml(text)}'
                          f'<w:bookmarkEnd w:id="{bid}"/></w:p>')
        return name

    def paragraph(self, content: Content, style: Optional[str] = None, align: Optional[str] = None,
                  bold: bool = False, italic: bool = False, size: Optional[float] = None, color: Optional[str] = None,
                  space_before: Optional[float] = None, space_after: Optional[float] = None,
                  keep_with_next: bool = False, fill: Optional[str] = None, indent_cm: Optional[float] = None) -> None:
        ppr = _ppr(style=style, keep_next=keep_with_next, fill=fill,
                   before=int(space_before * 20) if space_before is not None else None,
                   after=int(space_after * 20) if space_after is not None else None,
                   indent=int(indent_cm * CM) if indent_cm else None, align=align)
        self._body.append(self._p(content, ppr, bold=bold or None, italic=italic or None, size=size, color=color))

    def spacer(self, pt: float = 6) -> None:
        self._body.append(f"<w:p>{_ppr(before=0, after=0, line=int(pt * 20), line_exact=True)}</w:p>")

    def page_break(self) -> None:
        self._body.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')

    def bullets(self, items: Sequence[Any], numbered: bool = False, level: int = 0) -> None:
        num = self._new_num(1) if numbered else self._bullet_num
        self._list(items, num, level)

    def _list(self, items: Sequence[Any], num: int, level: int) -> None:
        for item in items:
            children: Sequence[Any] = ()
            if isinstance(item, tuple) and len(item) == 2 and isinstance(item[1], (list, tuple)):
                item, children = item
            content = inline_runs(item) if isinstance(item, str) else item
            self._body.append(self._p(content, _ppr(style="ListParagraph", num=(num, min(level, 2)), after=40)))
            if children:
                self._list(children, num, level + 1)

    def markdown(self, text: str, heading_base: Optional[int] = None) -> None:
        """Paragraphs, '-'/'*' bullets (indented = level 2), '1.' lists, '#' headings and inline emphasis."""
        para: List[str] = []
        num: Optional[int] = None

        def flush() -> None:
            if para:
                self._body.append(self._p(inline_runs(" ".join(para))))
                para.clear()
        for line in (text or "").splitlines():
            stripped = line.strip()
            if not stripped:
                flush()
                num = None
                continue
            h = re.match(r"^(#{1,4})\s+(.*)$", stripped)
            b = re.match(r"^(\s*)[-*+]\s+(.*)$", line)
            n = re.match(r"^(\s*)\d+[.)]\s+(.*)$", line)
            if h:
                flush()
                if heading_base:
                    self.heading(h.group(2), min(4, heading_base + len(h.group(1)) - 1))
                else:
                    self._body.append(self._p(inline_runs(h.group(2)), _ppr(keep_next=True, before=120), bold=True))
            elif b or n:
                flush()
                m = b or n
                lvl = 1 if len(m.group(1).replace("\t", "  ")) >= 2 else 0
                if n and num is None:
                    num = self._new_num(1)
                target = num if n else self._bullet_num
                self._body.append(self._p(inline_runs(m.group(2)), _ppr(style="ListParagraph", num=(target, lvl),
                                                                         after=40)))
            else:
                num = None
                para.append(stripped)
        flush()

    # -- tables --------------------------------------------------------------------------------------
    def _widths(self, n: int, widths: Optional[Sequence[float]]) -> List[int]:
        weights = [float(w) for w in widths][:n] if widths else []
        weights += [1.0] * (n - len(weights))
        total = sum(weights) or 1.0
        cols = [max(200, int(self.text_width * w / total)) for w in weights]
        cols[-1] += self.text_width - sum(cols)  # rounding goes to the last column
        return cols

    def _cell(self, value: Any, width: int, fill: Optional[str] = None, bold: Optional[bool] = None,
              color: Optional[str] = None, align: Optional[str] = None, size: Optional[float] = None,
              span: int = 1, borders: str = "") -> str:
        if isinstance(value, Cell):
            fill = value.fill or fill
            bold = value.bold if value.bold is not None else bold
            color, align = value.color or color, value.align or align
            size, span = value.size or size, value.span
            value = value.content
        if isinstance(value, float):
            value = f"{value:,.1f}" if abs(value) < 1e15 else str(value)
        elif isinstance(value, int) and not isinstance(value, bool):
            value = f"{value:,}"
        content = value if isinstance(value, (R, list, tuple)) else ("" if value is None else str(value))
        tcpr = f'<w:tcW w:w="{width}" w:type="dxa"/>'
        if span > 1:
            tcpr += f'<w:gridSpan w:val="{span}"/>'
        tcpr += borders
        if hexcolor(fill):
            tcpr += f'<w:shd w:val="clear" w:color="auto" w:fill="{hexcolor(fill)}"/>'
        paras = []
        chunks = content.split("\n\n") if isinstance(content, str) else [content]
        for chunk in chunks:
            paras.append(self._p(chunk, _ppr(before=0, after=0, align=align), bold=bold, color=color, size=size))
        return f"<w:tc><w:tcPr>{tcpr}</w:tcPr>{''.join(paras)}</w:tc>"

    def table(self, columns: Sequence[str], rows: Sequence[Sequence[Any]], widths: Optional[Sequence[float]] = None,
              header: bool = True, zebra: bool = True, font_size: float = 8.5, align: Optional[Sequence[str]] = None,
              fills: Any = None, bold_first_col: bool = False, repeat_header: bool = True,
              caption: Optional[str] = None, header_fill: Optional[str] = None) -> None:
        n = max([len(columns)] + [sum(c.span if isinstance(c, Cell) else 1 for c in r) for r in rows] + [1])
        cols = self._widths(n, widths)
        if caption:
            self._body.append(self._p(caption, _ppr(style="Caption", keep_next=True)))
        aligns = list(align or [])
        grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in cols)
        xml = [f'<w:tbl><w:tblPr><w:tblStyle w:val="AzTable"/><w:tblW w:w="{sum(cols)}" w:type="dxa"/>'
               '<w:tblLayout w:type="fixed"/><w:tblLook w:val="0000"/></w:tblPr>'
               f"<w:tblGrid>{grid}</w:tblGrid>"]
        if header and columns:
            hfill = hexcolor(header_fill) or self.accent
            cells = "".join(self._cell(c, cols[i] if i < len(cols) else cols[-1], fill=hfill, bold=True, color="FFFFFF",
                                       size=font_size, align=aligns[i] if i < len(aligns) else None)
                            for i, c in enumerate(columns))
            xml.append(f'<w:tr><w:trPr><w:cantSplit/>{"<w:tblHeader/>" if repeat_header else ""}</w:trPr>{cells}</w:tr>')
        for ri, row in enumerate(rows):
            cells, ci = [], 0
            for value in row:
                span = value.span if isinstance(value, Cell) else 1
                width = sum(cols[ci:ci + span]) or cols[-1]
                fill = fills(ri, ci, value) if callable(fills) else None
                if not fill and zebra and ri % 2 == 1:
                    fill = "F5F7FA"
                cells.append(self._cell(value, width, fill=fill, size=font_size,
                                        bold=True if bold_first_col and ci == 0 else None,
                                        align=aligns[ci] if ci < len(aligns) else None))
                ci += span
            while ci < n:  # short rows are padded so every row fills the grid
                cells.append(self._cell("", cols[ci], fill="F5F7FA" if zebra and ri % 2 == 1 else None))
                ci += 1
            xml.append(f"<w:tr><w:trPr><w:cantSplit/></w:trPr>{''.join(cells)}</w:tr>")
        xml.append("</w:tbl>")
        self._body.append("".join(xml))
        self.spacer(6)  # a table must be followed by a paragraph; this one is the gap after it

    def kv(self, pairs: Sequence[Tuple[Any, Any]], widths: Sequence[float] = (1, 3)) -> None:
        self.table([], [[Cell(k, fill="EEF2F7", bold=True), v] for k, v in pairs], widths=widths, header=False,
                   zebra=False, font_size=9)

    def callout(self, content: Any, kind: str = "info", title: Optional[str] = None) -> None:
        fill, line = CALLOUT.get(kind, CALLOUT["info"])
        borders = (f'<w:tcBorders><w:top w:val="nil"/><w:left w:val="single" w:sz="24" w:space="0" w:color="{line}"/>'
                   '<w:bottom w:val="nil"/><w:right w:val="nil"/></w:tcBorders>')
        paras = []
        if title:
            paras.append(self._p(title, _ppr(before=0, after=60), bold=True, color=line))
        blocks = content.split("\n\n") if isinstance(content, str) else [content]
        for block in blocks:
            if isinstance(block, str):
                lines = [l.strip() for l in block.splitlines() if l.strip()]
                bullets = all(re.match(r"^[-*]\s+", l) for l in lines) and lines
                for text in (lines if bullets else [" ".join(lines)]):
                    if bullets:
                        text = "• " + re.sub(r"^[-*]\s+", "", text)
                    paras.append(self._p(inline_runs(text), _ppr(before=0, after=60)))
            else:
                paras.append(self._p(block, _ppr(before=0, after=60)))
        width = self.text_width
        tcpr = f'<w:tcW w:w="{width}" w:type="dxa"/>{borders}<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
        self._body.append(f'<w:tbl><w:tblPr><w:tblW w:w="{width}" w:type="dxa"/><w:tblLayout w:type="fixed"/>'
                          '<w:tblCellMar><w:top w:w="100" w:type="dxa"/><w:left w:w="160" w:type="dxa"/>'
                          '<w:bottom w:w="60" w:type="dxa"/><w:right w:w="160" w:type="dxa"/></w:tblCellMar>'
                          f'<w:tblLook w:val="0000"/></w:tblPr><w:tblGrid><w:gridCol w:w="{width}"/></w:tblGrid>'
                          f"<w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc><w:tcPr>{tcpr}</w:tcPr>{''.join(paras)}"
                          "</w:tc></w:tr></w:tbl>")
        self.spacer(8)

    # -- questionnaire elements ------------------------------------------------------------------------
    def checkboxes(self, options: Sequence[Any], checked: Iterable[str] = (), columns: int = 1) -> None:
        marked = {str(c).lower() for c in checked}
        items = []
        for opt in options:
            key, label = (opt if isinstance(opt, (tuple, list)) else (opt, opt))
            on = str(key).lower() in marked or str(label).lower() in marked
            box = R("☒ " if on else "☐ ", font=BOX_FONT, size=self.font_size + 1, bold=on, color=self.accent if on else None)
            items.append([box, R(label, bold=True if on else None)])
        if columns <= 1:
            for runs in items:
                self._body.append(self._p(runs, _ppr(before=0, after=20, indent=284)))
            return
        per = -(-len(items) // columns)
        grid = [items[i * per:(i + 1) * per] for i in range(columns)]
        rows = [[(grid[c][r] if r < len(grid[c]) else "") for c in range(columns)] for r in range(per)]
        nil = ('<w:tcBorders><w:top w:val="nil"/><w:left w:val="nil"/><w:bottom w:val="nil"/><w:right w:val="nil"/>'
               "</w:tcBorders>")
        cols = self._widths(columns, None)
        trs = "".join("<w:tr>" + "".join(self._cell(v, cols[i], size=self.font_size, borders=nil) for i, v in enumerate(r))
                      + "</w:tr>" for r in rows)
        self._body.append(f'<w:tbl><w:tblPr><w:tblW w:w="{sum(cols)}" w:type="dxa"/><w:tblInd w:w="284" w:type="dxa"/>'
                          '<w:tblLayout w:type="fixed"/><w:tblLook w:val="0000"/></w:tblPr><w:tblGrid>'
                          + "".join(f'<w:gridCol w:w="{w}"/>' for w in cols) + f"</w:tblGrid>{trs}</w:tbl>")
        self.spacer(4)

    def answer_lines(self, count: int = 1, label: Optional[str] = None) -> None:
        if label:
            self.paragraph(label, color="6B7280", size=self.font_size - 1)
        for i in range(max(1, count)):
            if i:  # paragraphs with identical borders merge into one box; a spacer keeps the lines apart
                self.spacer(2)
            self._body.append(f"<w:p>{_ppr(border_bottom='9CA3AF', before=200, after=0, indent=284)}</w:p>")
        self.spacer(6)

    # -- cover, contents, sections -------------------------------------------------------------------
    def cover(self, title: str, subtitle: Optional[str] = None, lines: Sequence[Tuple[Any, Any]] = (),
              badge: Optional[Tuple[str, str, str]] = None, note: Optional[str] = None) -> None:
        """First page: title block, key facts, an optional score badge and a note; no header or footer."""
        self._title_page = True
        self.spacer(60)
        self._body.append(self._p(title, _ppr(style="Title")))
        if subtitle:
            self._body.append(self._p(subtitle, _ppr(style="Subtitle")))
        self.spacer(18)
        if lines:
            nil = ('<w:tcBorders><w:top w:val="nil"/><w:left w:val="nil"/><w:bottom w:val="single" w:sz="4" '
                   'w:space="0" w:color="D0D7E2"/><w:right w:val="nil"/></w:tcBorders>')
            cols = self._widths(2, (1, 3))
            trs = "".join(f"<w:tr>{self._cell(k, cols[0], color='6B7280', size=9, borders=nil)}"
                          f"{self._cell(v, cols[1], size=10.5, bold=True, borders=nil)}</w:tr>" for k, v in lines)
            self._body.append(f'<w:tbl><w:tblPr><w:tblW w:w="{sum(cols)}" w:type="dxa"/><w:tblLayout w:type="fixed"/>'
                              '<w:tblCellMar><w:top w:w="70" w:type="dxa"/><w:left w:w="0" w:type="dxa"/>'
                              '<w:bottom w:w="70" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar>'
                              '<w:tblLook w:val="0000"/></w:tblPr><w:tblGrid>'
                              + "".join(f'<w:gridCol w:w="{w}"/>' for w in cols) + f"</w:tblGrid>{trs}</w:tbl>")
            self.spacer(24)
        if badge:
            big, small, fill = (list(badge) + ["", "", self.accent])[:3]
            fill = hexcolor(fill) or self.accent
            width = int(self.text_width * 0.42)
            tcpr = (f'<w:tcW w:w="{width}" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
                    '<w:vAlign w:val="center"/>')
            paras = (self._p(big, _ppr(before=0, after=0), bold=True, size=26, color="FFFFFF")
                     + self._p(small, _ppr(before=0, after=0), size=10, color="FFFFFF"))
            self._body.append(f'<w:tbl><w:tblPr><w:tblW w:w="{width}" w:type="dxa"/><w:tblLayout w:type="fixed"/>'
                              '<w:tblCellMar><w:top w:w="180" w:type="dxa"/><w:left w:w="240" w:type="dxa"/>'
                              '<w:bottom w:w="180" w:type="dxa"/><w:right w:w="240" w:type="dxa"/></w:tblCellMar>'
                              f'<w:tblLook w:val="0000"/></w:tblPr><w:tblGrid><w:gridCol w:w="{width}"/></w:tblGrid>'
                              f'<w:tr><w:tc><w:tcPr>{tcpr}</w:tcPr>{paras}</w:tc></w:tr></w:tbl>')
            self.spacer(24)
        if note:
            self._body.append(self._p(note, _ppr(before=600), italic=True, size=8.5, color="6B7280"))
        self.page_break()

    def toc(self, title: str = "Contents", levels: Tuple[int, int] = (1, 3)) -> None:
        """A TOC field; the entries known at save time are written as its result (Word refreshes it on opening)."""
        self._body.append(self._p(title, _ppr(style="TOCHeading")))
        self._toc = (len(self._body), levels)
        self._body.append("")  # replaced by the field at save time, when every heading is known
        self.page_break()

    def _toc_xml(self, levels: Tuple[int, int]) -> str:
        lo, hi = levels
        tab = [("right", self.page[0] - self.margins[1] - self.margins[3] - 10, "dot")]
        out = ['<w:p><w:pPr><w:pStyle w:val="TOC1"/><w:tabs><w:tab w:val="right" w:leader="dot" '
               f'w:pos="{tab[0][1]}"/></w:tabs></w:pPr><w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>'
               f'<w:r><w:instrText xml:space="preserve"> TOC \\o "{lo}-{hi}" \\h \\z \\u </w:instrText></w:r>'
               '<w:r><w:fldChar w:fldCharType="separate"/></w:r></w:p>']
        for level, text, name in self._headings:
            if not lo <= level <= hi:
                continue
            out.append(f'<w:p>{_ppr(style=f"TOC{level}", tabs=tab)}<w:hyperlink w:anchor="{attr(name)}" w:history="1">'
                       f'<w:r>{_t(text)}</w:r><w:r><w:tab/></w:r><w:r><w:fldChar w:fldCharType="begin"/></w:r>'
                       f'<w:r><w:instrText xml:space="preserve"> PAGEREF {attr(name)} \\h </w:instrText></w:r>'
                       '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
                       '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:hyperlink></w:p>')
        out.append('<w:p><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
        return "".join(out)

    def _sect(self, landscape: bool, last: bool) -> str:
        w, h = self.page
        size = (f'<w:pgSz w:w="{h}" w:h="{w}" w:orient="landscape"/>' if landscape else f'<w:pgSz w:w="{w}" w:h="{h}"/>')
        top, right, bottom, left = self.margins
        title_pg = "<w:titlePg/>" if self._title_page and self._first_section else ""
        return ('<w:sectPr><w:headerReference w:type="default" r:id="rIdH1"/>'
                '<w:footerReference w:type="default" r:id="rIdF1"/><w:type w:val="nextPage"/>'
                f'{size}<w:pgMar w:top="{top}" w:right="{right}" w:bottom="{bottom}" w:left="{left}" w:header="567" '
                f'w:footer="567" w:gutter="0"/><w:cols w:space="708"/>{title_pg}<w:docGrid w:linePitch="360"/>'
                "</w:sectPr>")

    def section(self, landscape: bool = False) -> None:
        """End the current section; the next blocks start on a new page in the given orientation."""
        self._body.append(f"<w:p>{_ppr(before=0, after=0, sect=self._sect(self.landscape, last=False))}</w:p>")
        self._first_section = False
        self.landscape = landscape

    # -- package -------------------------------------------------------------------------------------
    def save(self, path: Union[str, Path]) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.to_bytes())
        return path

    def to_bytes(self) -> bytes:
        body = list(self._body)
        if self._toc:
            body[self._toc[0]] = self._toc_xml(self._toc[1])
        sect = self._sect(self.landscape, last=True)
        document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document {NS}><w:body>'
                    f'{"".join(body)}{sect}</w:body></w:document>')
        links = "".join(f'<Relationship Id="rIdL{i}" Type="{DOC_REL}/hyperlink" Target="{attr(url)}" '
                        'TargetMode="External"/>' for i, url in enumerate(self._links, 1))
        parts = [
            ("[Content_Types].xml", self._content_types()),
            ("_rels/.rels", self._root_rels()),
            ("docProps/core.xml", self._core()),
            ("docProps/app.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Properties xmlns='
                                 '"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                                 f"<Application>{esc(self.author or 'azgov-assess')}</Application></Properties>"),
            ("word/document.xml", document),
            ("word/styles.xml", self._styles()),
            ("word/numbering.xml", self._numbering()),
            ("word/settings.xml", self._settings()),
            ("word/fontTable.xml", self._fonts()),
            ("word/header1.xml", self._header()),
            ("word/footer1.xml", self._footer()),
            ("word/_rels/document.xml.rels",
             f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="{REL_NS}">'
             f'<Relationship Id="rIdS1" Type="{DOC_REL}/styles" Target="styles.xml"/>'
             f'<Relationship Id="rIdN1" Type="{DOC_REL}/numbering" Target="numbering.xml"/>'
             f'<Relationship Id="rIdT1" Type="{DOC_REL}/settings" Target="settings.xml"/>'
             f'<Relationship Id="rIdO1" Type="{DOC_REL}/fontTable" Target="fontTable.xml"/>'
             f'<Relationship Id="rIdH1" Type="{DOC_REL}/header" Target="header1.xml"/>'
             f'<Relationship Id="rIdF1" Type="{DOC_REL}/footer" Target="footer1.xml"/>{links}</Relationships>'),
        ]
        buf = io.BytesIO()
        stamp = self.created.timetuple()[:6]
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, xml in parts:
                info = zipfile.ZipInfo(name, date_time=stamp if stamp[0] >= 1980 else (1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                z.writestr(info, xml.encode("utf-8"))
        return buf.getvalue()

    def _content_types(self) -> str:
        ct = "application/vnd.openxmlformats-officedocument.wordprocessingml"
        over = [("/word/document.xml", f"{ct}.document.main+xml"), ("/word/styles.xml", f"{ct}.styles+xml"),
                ("/word/numbering.xml", f"{ct}.numbering+xml"), ("/word/settings.xml", f"{ct}.settings+xml"),
                ("/word/fontTable.xml", f"{ct}.fontTable+xml"), ("/word/header1.xml", f"{ct}.header+xml"),
                ("/word/footer1.xml", f"{ct}.footer+xml"),
                ("/docProps/core.xml", "application/vnd.openxmlformats-package.core-properties+xml"),
                ("/docProps/app.xml", "application/vnd.openxmlformats-officedocument.extended-properties+xml")]
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/'
                'package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-'
                'package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                + "".join(f'<Override PartName="{p}" ContentType="{c}"/>' for p, c in over) + "</Types>")

    def _root_rels(self) -> str:
        return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="{REL_NS}">'
                f'<Relationship Id="rId1" Type="{DOC_REL}/officeDocument" Target="word/document.xml"/>'
                '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/'
                'core-properties" Target="docProps/core.xml"/>'
                f'<Relationship Id="rId3" Type="{DOC_REL}/extended-properties" Target="docProps/app.xml"/>'
                "</Relationships>")

    def _core(self) -> str:
        when = self.created.strftime("%Y-%m-%dT%H:%M:%SZ")
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<cp:coreProperties xmlns:cp="http://schemas.'
                'openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" '
                'xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                f"<dc:title>{esc(self.title)}</dc:title><dc:subject>{esc(self.subject)}</dc:subject>"
                f"<dc:creator>{esc(self.author)}</dc:creator><cp:keywords>{esc(', '.join(self.keywords))}</cp:keywords>"
                f'<dcterms:created xsi:type="dcterms:W3CDTF">{when}</dcterms:created>'
                f'<dcterms:modified xsi:type="dcterms:W3CDTF">{when}</dcterms:modified></cp:coreProperties>')

    def _styles(self) -> str:
        f, a, size = attr(self.font), self.accent, int(round(self.font_size * 2))
        tab = self.page[0] - self.margins[1] - self.margins[3] - 10

        def pstyle(sid: str, name: str, ppr: str = "", rpr: str = "", based: str = "Normal", extra: str = "") -> str:
            return (f'<w:style w:type="paragraph" w:styleId="{sid}"><w:name w:val="{name}"/>'
                    f'<w:basedOn w:val="{based}"/><w:next w:val="Normal"/>{extra}<w:qFormat/>'
                    f"<w:pPr>{ppr}</w:pPr><w:rPr>{rpr}</w:rPr></w:style>")
        headings = "".join(
            pstyle(f"Heading{i}", f"heading {i}",
                   f'<w:keepNext/><w:keepLines/><w:spacing w:before="{b}" w:after="{af}"/><w:outlineLvl w:val="{i - 1}"/>',
                   f'<w:b/><w:bCs/><w:color w:val="{c}"/><w:sz w:val="{s}"/><w:szCs w:val="{s}"/>',
                   extra='<w:uiPriority w:val="9"/>')
            for i, b, af, s, c in ((1, 360, 140, 34, a), (2, 280, 100, 26, a), (3, 220, 80, 22, "1F2937"),
                                   (4, 180, 60, 20, "374151")))
        tocs = "".join(pstyle(f"TOC{i}", f"toc {i}",
                              f'<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="{tab}"/></w:tabs>'
                              f'<w:spacing w:before="{60 if i == 1 else 0}" w:after="{40}"/><w:ind w:left="{(i - 1) * 240}"/>',
                              "<w:b/><w:bCs/>" if i == 1 else "", extra='<w:uiPriority w:val="39"/>')
                       for i in (1, 2, 3))
        return (
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:styles {NS}>'
            f'<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="{f}" w:hAnsi="{f}" w:eastAsia="{f}" w:cs="{f}"/>'
            f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/><w:lang w:val="en-GB" w:eastAsia="en-US" w:bidi="ar-SA"/>'
            '</w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/>'
            "</w:pPr></w:pPrDefault></w:docDefaults>"
            '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/>'
            '<w:rPr><w:color w:val="1F2937"/></w:rPr></w:style>'
            '<w:style w:type="character" w:default="1" w:styleId="DefaultParagraphFont"><w:name w:val="Default Paragraph '
            'Font"/><w:uiPriority w:val="1"/><w:semiHidden/><w:unhideWhenUsed/></w:style>'
            '<w:style w:type="table" w:default="1" w:styleId="TableNormal"><w:name w:val="Normal Table"/>'
            '<w:uiPriority w:val="99"/><w:semiHidden/><w:unhideWhenUsed/><w:tblPr><w:tblInd w:w="0" w:type="dxa"/>'
            '<w:tblCellMar><w:top w:w="0" w:type="dxa"/><w:left w:w="108" w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/>'
            '<w:right w:w="108" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>'
            '<w:style w:type="numbering" w:default="1" w:styleId="NoList"><w:name w:val="No List"/>'
            '<w:uiPriority w:val="99"/><w:semiHidden/><w:unhideWhenUsed/></w:style>'
            + pstyle("Title", "Title", '<w:spacing w:before="0" w:after="120"/>',
                     f'<w:b/><w:bCs/><w:color w:val="{a}"/><w:sz w:val="64"/><w:szCs w:val="64"/>')
            + pstyle("Subtitle", "Subtitle", '<w:spacing w:before="0" w:after="240"/>',
                     '<w:color w:val="4B5563"/><w:sz w:val="32"/><w:szCs w:val="32"/>')
            + headings
            + pstyle("TOCHeading", "TOC Heading", '<w:keepNext/><w:spacing w:before="0" w:after="200"/>',
                     f'<w:b/><w:bCs/><w:color w:val="{a}"/><w:sz w:val="34"/><w:szCs w:val="34"/>')
            + tocs
            + pstyle("Caption", "caption", '<w:spacing w:before="60" w:after="60"/>',
                     '<w:i/><w:iCs/><w:color w:val="6B7280"/><w:sz w:val="16"/><w:szCs w:val="16"/>')
            + pstyle("ListParagraph", "List Paragraph", '<w:spacing w:after="40"/><w:ind w:left="720"/>',
                     extra='<w:uiPriority w:val="34"/>')
            + '<w:style w:type="character" w:styleId="Hyperlink"><w:name w:val="Hyperlink"/><w:basedOn '
              'w:val="DefaultParagraphFont"/><w:uiPriority w:val="99"/><w:unhideWhenUsed/><w:rPr><w:color '
              'w:val="1F5FAD"/><w:u w:val="single"/></w:rPr></w:style>'
            + '<w:style w:type="table" w:styleId="AzTable"><w:name w:val="Assessment Table"/><w:basedOn '
              'w:val="TableNormal"/><w:uiPriority w:val="59"/><w:pPr><w:spacing w:after="0" w:line="240" '
              'w:lineRule="auto"/></w:pPr><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="8" w:space="0" '
              'w:color="9FB3C8"/><w:left w:val="nil"/><w:bottom w:val="single" w:sz="8" w:space="0" w:color="9FB3C8"/>'
              '<w:right w:val="nil"/><w:insideH w:val="single" w:sz="4" w:space="0" w:color="DDE3EA"/><w:insideV '
              'w:val="single" w:sz="4" w:space="0" w:color="EEF1F5"/></w:tblBorders><w:tblCellMar><w:top w:w="45" '
              'w:type="dxa"/><w:left w:w="85" w:type="dxa"/><w:bottom w:w="45" w:type="dxa"/><w:right w:w="85" '
              'w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>'
            + "</w:styles>")

    def _numbering(self) -> str:
        bullets = "".join(
            f'<w:lvl w:ilvl="{i}"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="{ch}"/>'
            f'<w:lvlJc w:val="left"/><w:pPr><w:ind w:left="{360 + i * 360}" w:hanging="284"/></w:pPr>'
            f'<w:rPr><w:rFonts w:ascii="{attr(self.font)}" w:hAnsi="{attr(self.font)}"/><w:color w:val="{self.accent}"/>'
            "</w:rPr></w:lvl>" for i, ch in enumerate(("•", "◦", "▪")))
        decimals = "".join(
            f'<w:lvl w:ilvl="{i}"><w:start w:val="1"/><w:numFmt w:val="{fmt}"/><w:lvlText w:val="%{i + 1}."/>'
            f'<w:lvlJc w:val="left"/><w:pPr><w:ind w:left="{400 + i * 400}" w:hanging="400"/></w:pPr></w:lvl>'
            for i, fmt in enumerate(("decimal", "lowerLetter", "lowerRoman")))
        nums = "".join(f'<w:num w:numId="{i}"><w:abstractNumId w:val="{a}"/>'
                       + ("".join(f'<w:lvlOverride w:ilvl="{lv}"><w:startOverride w:val="1"/></w:lvlOverride>'
                                  for lv in range(3)) if a == 1 else "") + "</w:num>"
                       for i, a in enumerate(self._nums, 1))
        return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:numbering {NS}>'
                f'<w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/>{bullets}</w:abstractNum>'
                f'<w:abstractNum w:abstractNumId="1"><w:multiLevelType w:val="hybridMultilevel"/>{decimals}</w:abstractNum>'
                f"{nums}</w:numbering>")

    def _settings(self) -> str:
        return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:settings {NS}><w:zoom w:percent="100"/>'
                '<w:defaultTabStop w:val="720"/><w:characterSpacingControl w:val="doNotCompress"/>'
                '<w:updateFields w:val="true"/><w:compat><w:compatSetting w:name="compatibilityMode" '
                'w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat></w:settings>')

    def _fonts(self) -> str:
        names = dict.fromkeys([self.font, "Consolas", BOX_FONT])
        return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:fonts {NS}>'
                + "".join(f'<w:font w:name="{attr(n)}"/>' for n in names) + "</w:fonts>")

    def _header(self) -> str:
        p = self._p(self.header_text, _ppr(border_bottom="D0D7E2", after=0, align="right"), size=8, color="6B7280")
        return f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:hdr {NS}>{p}</w:hdr>'

    def _footer(self) -> str:
        grey = _rpr(color="6B7280", size=8)

        def field(code: str) -> str:
            return (f'<w:r>{grey}<w:fldChar w:fldCharType="begin"/></w:r><w:r>{grey}<w:instrText xml:space="preserve"> '
                    f'{code} </w:instrText></w:r><w:r>{grey}<w:fldChar w:fldCharType="separate"/></w:r>'
                    f'<w:r>{grey}<w:t>1</w:t></w:r><w:r>{grey}<w:fldChar w:fldCharType="end"/></w:r>')
        page = (f'<w:p>{_ppr(before=0, after=0, align="right")}<w:r>{grey}<w:t xml:space="preserve">Page </w:t></w:r>'
                f'{field("PAGE")}<w:r>{grey}<w:t xml:space="preserve"> of </w:t></w:r>{field("NUMPAGES")}</w:p>')
        left = self._p(self.footer_text, _ppr(before=0, after=0), size=8, color="6B7280")
        nil = ('<w:tblBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="D0D7E2"/><w:left w:val="nil"/>'
               '<w:bottom w:val="nil"/><w:right w:val="nil"/><w:insideH w:val="nil"/><w:insideV w:val="nil"/>'
               "</w:tblBorders>")
        return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:ftr {NS}><w:tbl><w:tblPr>'
                f'<w:tblW w:w="5000" w:type="pct"/>{nil}<w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="0" '
                'w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/><w:right w:w="0" w:type="dxa"/></w:tblCellMar>'
                '<w:tblLook w:val="0000"/></w:tblPr><w:tblGrid><w:gridCol w:w="7000"/><w:gridCol w:w="2600"/></w:tblGrid>'
                f'<w:tr><w:tc><w:tcPr><w:tcW w:w="3600" w:type="pct"/></w:tcPr>{left}</w:tc>'
                f'<w:tc><w:tcPr><w:tcW w:w="1400" w:type="pct"/></w:tcPr>{page}</w:tc></w:tr></w:tbl>'
                f"<w:p>{_ppr(before=0, after=0, line=40, line_exact=True)}</w:p></w:ftr>")
