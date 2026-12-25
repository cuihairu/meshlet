#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Render the bundled Windows installer documentation as a standalone HTML page.

The MSI installs the Markdown source alongside this HTML copy so a user can
double-click the Start Menu shortcut in any browser without needing a Markdown
viewer. Pure standard library; output is deterministic and UTF-8 encoded.

Usage:
    python3 scripts/gen-msi-docs.py            # regenerate
    python3 scripts/gen-msi-docs.py --verify   # regenerate + assert contents
"""

import html
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "zh" / "guide" / "windows-install-and-permissions.md"
OUT = ROOT / "apps" / "cli" / "wix" / "docs" / "windows-install-and-permissions.html"

STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body {
  margin: 0; padding: 40px 24px 80px;
  background: #f4f7fa; color: #1d2b38;
  font: 15px/1.75 "Segoe UI", "Microsoft YaHei", system-ui, sans-serif;
}
main {
  max-width: 920px; margin: 0 auto; padding: 36px 44px 48px;
  background: #ffffff; border-top: 4px solid #c97b2e;
  box-shadow: 0 8px 32px rgba(16,24,33,.08);
}
h1 { margin: 0 0 20px; font-size: 28px; color: #101821; letter-spacing: .3px; }
h2 { margin: 38px 0 14px; padding-bottom: 8px; font-size: 20px; color: #101821;
     border-bottom: 1px solid #e2eaf1; }
h3 { margin: 26px 0 10px; font-size: 16px; color: #1b2a3a; }
p { margin: 10px 0; }
strong { color: #101821; }
code {
  padding: 1px 5px; border-radius: 3px; background: #eef3f7;
  color: #9a5517; font: 13px/1.5 Consolas, "Cascadia Mono", monospace;
  word-break: break-word;
}
pre {
  margin: 14px 0; padding: 14px 16px; overflow-x: auto;
  background: #101821; border-left: 3px solid #c97b2e; border-radius: 4px;
}
pre code { padding: 0; background: transparent; color: #e6edf3; }
blockquote {
  margin: 14px 0; padding: 10px 16px; background: #f7f9fb;
  border-left: 3px solid #5dca9b; color: #3c5062;
}
blockquote p { margin: 4px 0; }
ul, ol { margin: 10px 0; padding-left: 24px; }
li { margin: 6px 0; }
table { width: 100%; margin: 16px 0; border-collapse: collapse; font-size: 14px; }
th, td { padding: 9px 11px; border: 1px solid #dce5ed; text-align: left; vertical-align: top; }
th { background: #eef3f7; color: #101821; font-weight: 600; }
tr:nth-child(even) td { background: #fafcfd; }
footer { max-width: 920px; margin: 20px auto 0; color: #6c8092; font-size: 12px; }
@media print {
  body { padding: 0; background: #fff; }
  main { box-shadow: none; padding: 0; }
}
"""


def inline(text):
    parts = re.split(r"(`[^`]+`)", text)
    out = []
    for part in parts:
        if part.startswith("`") and part.endswith("`"):
            out.append("<code>" + html.escape(part[1:-1]) + "</code>")
        else:
            escaped = html.escape(part)
            escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
            out.append(escaped)
    return "".join(out)


def split_row(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def is_table_sep(line):
    return bool(re.fullmatch(r"\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?", line.strip()))


def render(md):
    lines = md.splitlines()
    blocks = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        if stripped.startswith("```"):
            i += 1
            code = []
            while i < n and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            blocks.append("<pre><code>" + html.escape("\n".join(code)) + "</code></pre>")
            continue

        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            level = len(heading.group(1))
            blocks.append(f"<h{level}>{inline(heading.group(2))}</h{level}>")
            i += 1
            continue

        if stripped.startswith(">"):
            quote = []
            while i < n and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip(">").strip())
                i += 1
            blocks.append("<blockquote>" + "".join("<p>" + inline(q) + "</p>" for q in quote if q) + "</blockquote>")
            continue

        if stripped.startswith("|") and i + 1 < n and is_table_sep(lines[i + 1]):
            headers = split_row(stripped)
            i += 2
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(split_row(lines[i]))
                i += 1
            thead = "<tr>" + "".join("<th>" + inline(c) + "</th>" for c in headers) + "</tr>"
            tbody = "".join("<tr>" + "".join("<td>" + inline(c) + "</td>" for c in r) + "</tr>" for r in rows)
            blocks.append(f"<table><thead>{thead}</thead><tbody>{tbody}</tbody></table>")
            continue

        bullet = re.match(r"^[-*]\s+(.*)$", stripped)
        numbered = re.match(r"^\d+\.\s+(.*)$", stripped)
        if bullet or numbered:
            ordered = bool(numbered)
            pattern = r"^\d+\.\s+" if ordered else r"^[-*]\s+"
            items = []
            while i < n and re.match(pattern, lines[i].strip()):
                items.append(re.sub(pattern, "", lines[i].strip()))
                i += 1
            tag = "ol" if ordered else "ul"
            blocks.append(f"<{tag}>" + "".join("<li>" + inline(item) + "</li>" for item in items) + f"</{tag}>")
            continue

        para = []
        while i < n:
            s = lines[i].strip()
            if (not s or s.startswith("```") or s.startswith(">") or s.startswith("|")
                    or re.match(r"^#{1,6}\s+", s) or re.match(r"^[-*]\s+", s)
                    or re.match(r"^\d+\.\s+", s)):
                break
            para.append(s)
            i += 1
        if para:
            blocks.append("<p>" + inline(" ".join(para)) + "</p>")

    title = "Meshlet Windows 安装与权限说明"
    return (
        "<!DOCTYPE html>\n<html lang='zh-CN'>\n<head>\n"
        "<meta charset='utf-8'>\n"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>\n"
        f"<title>{html.escape(title)}</title>\n"
        f"<style>{STYLE}</style>\n</head>\n<body>\n<main>\n"
        + "\n".join(blocks)
        + "\n</main>\n<footer>Meshlet · 随 MSI 安装包附带 · 源码：docs/zh/guide/windows-install-and-permissions.md</footer>\n"
        "</body>\n</html>\n"
    )


def main():
    md = SRC.read_text(encoding="utf-8")
    out = render(md)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(out, encoding="utf-8", newline="\n")
    print(f"generated {OUT} ({len(out.encode('utf-8'))} bytes)")
    if "--verify" in sys.argv:
        text = OUT.read_text(encoding="utf-8")
        for must in ("Windows 安装与权限说明", "<table>", "<pre><code>", "LocalSystem", "ProgramData"):
            assert must in text, f"missing {must} in generated HTML"
        assert "<body>" in text and "</html>" in text
        print("  OK self-contained HTML verified")


if __name__ == "__main__":
    main()
