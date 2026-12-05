"""Mini-modèle de document rendu en Markdown *et* en HTML.

Le contenu des logs est **contrôlé par l'attaquant** (un nom d'utilisateur
peut valoir ``<script>``, ``| x |`` ou contenir des séquences ANSI). Tout texte
passe donc par un échappement propre au format de sortie, et les caractères
de contrôle sont neutralisés, pour qu'aucune donnée ne puisse injecter du
balisage dans le rapport.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Union

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Caractères ayant un sens en ligne (emphase, liens, HTML brut, tableaux, entités).
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|~&])")
PIPE = "|"
ESCAPED_PIPE = "\\|"


def strip_control(text: str) -> str:
    """Remplace les caractères de contrôle (dont ESC des séquences ANSI) par « ? »."""
    return _CONTROL_RE.sub("?", text)


def md_escape(text: object) -> str:
    cleaned = strip_control(str(text)).replace("\r", " ").replace("\n", " ")
    return _MD_SPECIAL_RE.sub(r"\\\1", cleaned)


def html_escape(text: object) -> str:
    return html.escape(strip_control(str(text)), quote=True)


# ------------------------------------------------------------- inline
@dataclass(frozen=True)
class Strong:
    text: str


@dataclass(frozen=True)
class Code:
    text: str


Inline = Union[str, Strong, Code]
Content = Union[str, list[Inline]]


def _parts(content: Content) -> list[Inline]:
    return [content] if isinstance(content, (str, Strong, Code)) else list(content)


def _md_inline(content: Content) -> str:
    out = []
    for part in _parts(content):
        if isinstance(part, Strong):
            out.append(f"**{md_escape(part.text)}**")
        elif isinstance(part, Code):
            # Dans un code, le HTML est littéral ; seuls ` et | (tableaux GFM) posent problème.
            text = strip_control(part.text).replace("`", "'").replace(PIPE, ESCAPED_PIPE)
            out.append(f"`{text}`")
        else:
            out.append(md_escape(part))
    return "".join(out)


def _html_inline(content: Content) -> str:
    out = []
    for part in _parts(content):
        if isinstance(part, Strong):
            out.append(f"<strong>{html_escape(part.text)}</strong>")
        elif isinstance(part, Code):
            out.append(f"<code>{html_escape(part.text)}</code>")
        else:
            out.append(html_escape(part))
    return "".join(out)


# ------------------------------------------------------------- blocs
@dataclass
class Heading:
    level: int
    text: str


@dataclass
class Paragraph:
    content: Content


@dataclass
class BulletList:
    items: list[Content]
    ordered: bool = False


@dataclass
class Table:
    headers: list[str]
    rows: list[list[object]]
    align: list[str] | None = None  # "l" / "r" par colonne
    css_class: str = ""


@dataclass
class Image:
    src: str  # chemin relatif au rapport
    alt: str
    caption: str = ""


Block = Union[Heading, Paragraph, BulletList, Table, Image]


@dataclass
class Document:
    title: str
    blocks: list[Block] = field(default_factory=list)

    def add(self, *blocks: Block) -> Document:
        self.blocks.extend(blocks)
        return self


class Badge(str):
    """Libellé de sévérité rendu en pastille dans le HTML (texte brut en Markdown)."""


# --------------------------------------------------------- Markdown
def _md_cell(value: object) -> str:
    if isinstance(value, (Strong, Code, list)):
        return _md_inline(value)
    return md_escape(value)


def render_markdown(doc: Document) -> str:
    lines: list[str] = [f"# {md_escape(doc.title)}", ""]
    for block in doc.blocks:
        if isinstance(block, Heading):
            lines += [f"{'#' * min(max(block.level, 2), 6)} {md_escape(block.text)}", ""]
        elif isinstance(block, Paragraph):
            lines += [_md_inline(block.content), ""]
        elif isinstance(block, BulletList):
            for index, item in enumerate(block.items, start=1):
                bullet = f"{index}." if block.ordered else "-"
                lines.append(f"{bullet} {_md_inline(item)}")
            lines.append("")
        elif isinstance(block, Table):
            align = block.align or ["l"] * len(block.headers)
            lines.append("| " + " | ".join(md_escape(h) for h in block.headers) + " |")
            lines.append("|" + "|".join("---:" if a == "r" else ":---" for a in align) + "|")
            for row in block.rows:
                lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
            lines.append("")
        elif isinstance(block, Image):
            lines.append(f"![{md_escape(block.alt)}]({block.src})")
            if block.caption:
                lines += ["", f"*{md_escape(block.caption)}*"]
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ------------------------------------------------------------- HTML
_CSS = """
:root { color-scheme: light; --ink:#191919; --ink-2:#666; --line:#e5e5e5; --bg:#fff;
        --soft:#f6f7f9; --accent:#257de0; }
* { box-sizing: border-box; }
body { margin:0; background:var(--soft); color:var(--ink);
       font:15px/1.55 "Segoe UI", system-ui, -apple-system, sans-serif; }
main { max-width: 1040px; margin: 0 auto; padding: 40px 48px 64px; background: var(--bg);
       min-height: 100vh; }
h1 { font-size: 28px; margin: 0 0 6px; letter-spacing: -0.01em; }
h2 { font-size: 20px; margin: 40px 0 12px; padding-top: 16px; border-top: 1px solid var(--line); }
h3 { font-size: 16px; margin: 24px 0 8px; }
p, li { max-width: 78ch; }
li { margin-bottom: 6px; }
code { font: 13px/1.4 Consolas, "Cascadia Mono", monospace; background: var(--soft);
       padding: 1px 5px; border-radius: 4px; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 20px; font-size: 13.5px; }
th, td { padding: 7px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { text-align: left; color: var(--ink-2); font-weight: 600; background: var(--soft); }
td.r, th.r { text-align: right; font-variant-numeric: tabular-nums; }
table.alerts td:nth-child(3), table.alerts td:nth-child(5),
table.alerts td:nth-child(6) { white-space: nowrap; }
table.alerts code { word-break: normal; white-space: nowrap; }
figure { margin: 16px 0 28px; }
figure img { max-width: 100%; border: 1px solid var(--line); border-radius: 6px; }
figcaption { color: var(--ink-2); font-size: 13px; margin-top: 6px; }
.sev { display:inline-block; padding: 1px 8px; border-radius: 10px; font-size: 12px;
       font-weight: 600; border: 1px solid currentColor; white-space: nowrap; }
.sev-CRITICAL { color:#b3261e; } .sev-HIGH { color:#b45309; }
.sev-MEDIUM { color:#1d4ed8; } .sev-LOW { color:#4b5563; }

/* Impression / « Enregistrer au format PDF » : A4, sans fond, sans coupure de ligne de tableau */
@page { size: A4; margin: 14mm 12mm 16mm; }
@media print {
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { background: #fff; font-size: 10pt; line-height: 1.45; }
  main { max-width: none; padding: 0; min-height: 0; }
  h1 { font-size: 19pt; }
  h2 { font-size: 13.5pt; margin: 18px 0 8px; padding-top: 10px; break-after: avoid; }
  h3 { font-size: 11pt; margin: 14px 0 6px; break-after: avoid; }
  p, li { max-width: none; }
  code { font-size: 8.5pt; }
  table { font-size: 8.5pt; margin: 6px 0 12px; }
  th, td { padding: 4px 6px; }
  tr, figure, li { break-inside: avoid; }
  table.alerts td:nth-child(5), table.alerts td:nth-child(6) { white-space: normal; }
  figure { margin: 8px 0 16px; }
  figure img { max-height: 105mm; width: auto; border: none; }
  figcaption { font-size: 8.5pt; }
  .sev { font-size: 7.5pt; padding: 0 5px; }
}
"""


def _html_cell(value: object) -> str:
    if isinstance(value, Badge):
        return f'<span class="sev sev-{html_escape(value)}">{html_escape(value)}</span>'
    if isinstance(value, (Strong, Code, list)):
        return _html_inline(value)
    return html_escape(value)


def render_html(doc: Document) -> str:
    body: list[str] = [f"<h1>{html_escape(doc.title)}</h1>"]
    for block in doc.blocks:
        if isinstance(block, Heading):
            level = min(max(block.level, 2), 6)
            body.append(f"<h{level}>{html_escape(block.text)}</h{level}>")
        elif isinstance(block, Paragraph):
            body.append(f"<p>{_html_inline(block.content)}</p>")
        elif isinstance(block, BulletList):
            tag = "ol" if block.ordered else "ul"
            items = "".join(f"<li>{_html_inline(i)}</li>" for i in block.items)
            body.append(f"<{tag}>{items}</{tag}>")
        elif isinstance(block, Table):
            align = block.align or ["l"] * len(block.headers)
            head = "".join(
                f'<th class="{a}">{html_escape(h)}</th>' for h, a in zip(block.headers, align)
            )
            rows = "".join(
                "<tr>"
                + "".join(f'<td class="{a}">{_html_cell(c)}</td>' for c, a in zip(row, align))
                + "</tr>"
                for row in block.rows
            )
            css = f' class="{html_escape(block.css_class)}"' if block.css_class else ""
            body.append(f"<table{css}><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>")
        elif isinstance(block, Image):
            caption = (
                f"<figcaption>{html_escape(block.caption)}</figcaption>" if block.caption else ""
            )
            body.append(
                f'<figure><img src="{html_escape(block.src)}" alt="{html_escape(block.alt)}">'
                f"{caption}</figure>"
            )
    return (
        '<!DOCTYPE html>\n<html lang="fr">\n<head>\n<meta charset="utf-8">\n'
        f"<title>{html_escape(doc.title)}</title>\n"
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<style>{_CSS}</style>\n</head>\n<body>\n<main>\n"
        + "\n".join(body)
        + "\n</main>\n</body>\n</html>\n"
    )
