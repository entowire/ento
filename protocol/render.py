#!/usr/bin/env python3
"""Render protocol.md as one self-contained page: python3 render.py > protocol.html"""
import html, re, sys
from pathlib import Path
from markdown_it import MarkdownIt
from markdown_it.token import Token

src = Path(__file__).with_name("protocol.md").read_text()
md = MarkdownIt("commonmark").enable("table")
tokens = md.parse(src)

def slug(title):
    m = re.match(r"Appendix ([A-Z])\b", title)
    if m:
        return "appendix-" + m.group(1).lower()
    m = re.match(r"(\d+)((?:\.\d+)*)\.?\s", title)
    if m:
        return "s" + m.group(1) + m.group(2)
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")

# Headings get ids; h2 and h3 go in the contents.
toc, title = [], "The ento protocol"
for i, t in enumerate(tokens):
    if t.type == "heading_open":
        text = tokens[i + 1].content
        if t.tag == "h1":
            title = text
            continue
        ident = slug(text)
        t.attrSet("id", ident)
        if t.tag in ("h2", "h3"):
            toc.append((t.tag, ident, text))

ids = {i for _, i, _ in toc} | {slug(tokens[i + 1].content) for i, t in enumerate(tokens) if t.type == "heading_open"}

# "Section 8.4" and "Appendix B" in running text become links to them.
ref = re.compile(r"[Ss]ection (\d+(?:\.\d+)*)|Appendix ([A-Z])\b")
for t in tokens:
    if t.type != "inline" or not t.children or t.children[0].type == "link_open":
        continue
    out = []
    for c in t.children:
        if c.type != "text" or ("ection" not in c.content and "Appendix" not in c.content):
            out.append(c)
            continue
        pos = 0
        for m in ref.finditer(c.content):
            target = "s" + m.group(1) if m.group(1) else "appendix-" + m.group(2).lower()
            if target not in ids:
                continue
            if m.start() > pos:
                out.append(Token("text", "", 0, content=c.content[pos:m.start()]))
            a = Token("link_open", "a", 1, attrs={"href": "#" + target})
            out += [a, Token("text", "", 0, content=m.group(0)), Token("link_close", "a", -1)]
            pos = m.end()
        out.append(Token("text", "", 0, content=c.content[pos:]))
    t.children = out

body = md.renderer.render(tokens, md.options, {})
nav = "\n".join(
    f'<a class="{tag}" href="#{i}">{html.escape(text)}</a>' for tag, i, text in toc)

print(f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  :root {{ color-scheme: light dark; --bg: #f4f4f2; --fg: #16181b; --muted: #6b6f76; --line: #d6d7d9;
          --code: #e9e9e6; --link: #1f5fbf; }}
  @media (prefers-color-scheme: dark) {{ :root {{ --bg: #0f1012; --fg: #ececea; --muted: #8d9198; --line: #2a2c30;
          --code: #1a1c1f; --link: #7fb0ff; }} }}
  * {{ box-sizing: border-box; }}
  html {{ scroll-padding-top: 1rem; }}
  body {{ margin: 0; background: var(--bg); color: var(--fg);
         font: 16px/1.6 system-ui, -apple-system, "Segoe UI", sans-serif; }}
  .layout {{ display: grid; grid-template-columns: 17rem minmax(0, 46rem); gap: 3rem;
            justify-content: center; padding: 0 1.5rem; }}
  nav {{ position: sticky; top: 0; height: 100vh; overflow-y: auto; padding: 2rem 0;
        font-size: 0.85rem; line-height: 1.35; }}
  nav a {{ display: block; color: var(--muted); text-decoration: none; padding: 0.2rem 0; }}
  nav a.h3 {{ padding-left: 1rem; font-size: 0.8rem; }}
  nav a:hover, nav a.on {{ color: var(--fg); }}
  nav a.on {{ font-weight: 600; }}
  main {{ padding: 2.5rem 0 6rem; }}
  h1 {{ font-size: 2.5rem; font-weight: 650; letter-spacing: -0.03em; line-height: 1.15; margin: 0 0 1.5rem; }}
  h2 {{ font-size: 1.6rem; font-weight: 650; letter-spacing: -0.02em; margin: 3.5rem 0 1rem;
       padding-top: 1.5rem; border-top: 1px solid var(--line); }}
  h3 {{ font-size: 1.2rem; font-weight: 620; margin: 2.25rem 0 0.75rem; }}
  h4 {{ font-size: 1rem; font-weight: 620; margin: 1.75rem 0 0.5rem; }}
  h2 a.anchor, h3 a.anchor, h4 a.anchor {{ color: var(--muted); text-decoration: none; margin-left: 0.4rem; opacity: 0; }}
  h2:hover a.anchor, h3:hover a.anchor, h4:hover a.anchor, a.anchor:focus-visible {{ opacity: 1; }}
  a {{ color: var(--link); text-underline-offset: 2px; }}
  code {{ font: 0.88em/1.4 ui-monospace, "SF Mono", Menlo, Consolas, monospace; background: var(--code);
         padding: 0.1em 0.3em; border-radius: 4px; }}
  pre {{ background: var(--code); padding: 1rem 1.1rem; border-radius: 8px; overflow-x: auto; }}
  pre code {{ background: none; padding: 0; font-size: 0.82rem; line-height: 1.5; }}
  table {{ border-collapse: collapse; margin: 1.25rem 0; font-size: 0.9rem; display: block; overflow-x: auto; }}
  th, td {{ text-align: left; vertical-align: top; padding: 0.45rem 0.8rem; border-bottom: 1px solid var(--line); }}
  th {{ font-weight: 620; border-bottom-width: 2px; }}
  blockquote {{ margin: 1.25rem 0; padding: 0.25rem 1rem; border-left: 3px solid var(--line); color: var(--muted); }}
  hr {{ border: 0; border-top: 1px solid var(--line); margin: 2.5rem 0; }}
  li {{ margin: 0.2rem 0; }}
  @media (max-width: 60rem) {{
    .layout {{ grid-template-columns: minmax(0, 1fr); gap: 0; }}
    nav {{ display: none; }}
  }}
  @media print {{
    nav {{ display: none; }} .layout {{ display: block; }} h2 {{ break-before: page; border: 0; }}
    pre, table {{ break-inside: avoid; }}
  }}
</style>
</head>
<body>
<div class="layout">
<nav>
{nav}
</nav>
<main>
{body}
</main>
</div>
<script>
  // A pilcrow beside each heading, and the contents follow the reading position.
  for (const h of document.querySelectorAll("h2[id], h3[id], h4[id]")) {{
    const a = document.createElement("a"); a.className = "anchor"; a.href = "#" + h.id; a.textContent = "\\u00b6";
    h.append(a);
  }}
  const links = new Map([...document.querySelectorAll("nav a")].map(a => [a.hash.slice(1), a]));
  let current;
  const watch = new IntersectionObserver(entries => {{
    for (const e of entries) if (e.isIntersecting && links.has(e.target.id)) {{
      current?.classList.remove("on"); current = links.get(e.target.id); current.classList.add("on");
      current.scrollIntoView({{block: "nearest"}});
    }}
  }}, {{rootMargin: "0px 0px -80% 0px"}});
  document.querySelectorAll("h2[id], h3[id]").forEach(h => watch.observe(h));
</script>
</body>
</html>""")
