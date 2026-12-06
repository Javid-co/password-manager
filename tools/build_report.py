"""Build docs/report.pdf from docs/report.md in the TalTech thesis format.

    pip install -e ".[docs]"
    python tools/build_report.py

It needs Microsoft Edge or Google Chrome, which print the HTML to PDF.
The layout follows the School of Information Technologies guidelines:
A4, margins 2.5 cm and 3 cm, Times New Roman 12 pt, line spacing 1.5,
chapters on a new page, captions in 10 pt, page numbers at the bottom.

The table of contents and the lists of figures and tables need page
numbers, and a browser can't put those in by itself. So the report is
printed twice: the first PDF is only used to find out on which page each
heading and caption is, and the second one is the real report. The build
also checks the numbers in the last paragraph of the abstract.
"""

import argparse
import html
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

try:
    import markdown
    import pypdf
except ImportError:
    sys.exit('Missing packages. Run: pip install -e ".[docs]"')

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "report.md"
OUTPUT = ROOT / "docs" / "report.pdf"

BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "microsoft-edge", "google-chrome", "chromium", "chromium-browser",
]

# Headings without a number. The TOC lists every heading after its own.
UNNUMBERED = {"Author's declaration of originality", "Abstract", "List of abbreviations and terms", "Table of contents",
              "List of figures", "List of tables", "References"}
NUMBERED_RE = re.compile(r"\d+(\.\d+)* ")
CAPTION_RE = re.compile(r"(Figure|Table) (\d+)\. ")

CSS = """
@page {
  size: A4;
  margin: 2.5cm 3cm;
  @bottom-center {
    content: counter(page);
    font-family: "Times New Roman", serif;
    font-size: 12pt;
    line-height: 1;
    vertical-align: bottom;
    padding-bottom: 1.5cm;
  }
}
@page :first { @bottom-center { content: none; } }

html { font-family: "Times New Roman", serif; font-size: 12pt; line-height: 1.5; }
body { margin: 0; text-align: justify; hyphens: auto; }
p { margin: 0 0 12pt; orphans: 2; widows: 2; }
ul, ol { margin: 0 0 12pt; padding-left: 0.63cm; }
li { margin: 0; text-align: left; }
a { color: inherit; text-decoration: none; }
code { font-family: Consolas, "Courier New", monospace; font-size: 10.5pt; hyphens: none; }
.nw { white-space: nowrap; }

h1, h2, h3 { text-align: left; line-height: 1.2; break-after: avoid; }
h1 { break-before: page; margin: 60pt 0 18pt; font-size: 16pt; font-weight: bold; }
h2 { margin: 24pt 0 12pt; font-size: 14pt; font-weight: bold; }
h3 { margin: 12pt 0 12pt; font-size: 12pt; font-weight: bold; }

/* Captions are h6 while the page numbers are measured and p in the real
   report, so both must look exactly the same. */
.caption { display: block; margin: 6pt 0; font-size: 10pt; line-height: 1.0;
           font-weight: normal; text-align: center; }
.caption.table { break-after: avoid; }
figure { margin: 0 0 12pt; break-inside: avoid; }
figure img { display: block; margin: 0 auto; max-width: 100%; }
pre { margin: 2pt 0; padding: 4pt 6pt; background: #f2f2f2; text-align: left;
      font-family: Consolas, "Courier New", monospace; font-size: 10pt; line-height: 1.0;
      white-space: pre-wrap; overflow-wrap: anywhere; }
pre code { font-size: 10pt; }

table { border-collapse: collapse; width: 100%; margin: 0 0 12pt;
        font-size: 11pt; line-height: 1.0; text-align: left; }
thead { display: table-header-group; }
tr { break-inside: avoid; }
th, td { border: 0.5pt solid #000; padding: 3pt 4pt; vertical-align: top; }
th { font-weight: bold; }
td code, th code { font-size: 9.5pt; overflow-wrap: anywhere; }
.keep { break-inside: avoid; }

.titlepage { height: 24.6cm; display: flex; flex-direction: column; text-align: center;
             line-height: 1.2; hyphens: none; break-after: page; }
.titlepage .uni { margin-top: 1.5cm; }
.titlepage .author { margin-top: 6cm; }
.titlepage .title { margin-top: 6pt; font-size: 20pt; font-weight: bold; }
.titlepage .type { margin-top: 3cm; }
.titlepage .supervisor { margin-top: 2cm; align-self: flex-end; display: grid;
                         grid-template-columns: auto auto; column-gap: 12pt; text-align: left; }
.titlepage .place { margin-top: auto; }

.abbr { margin: 0 0 12pt; }
.abbr div { display: grid; grid-template-columns: 3.2cm 1fr; text-align: left; }

.ref { margin: 0 0 6pt; padding-left: 0.9cm; text-indent: -0.9cm; text-align: left;
       overflow-wrap: anywhere; break-inside: avoid; }

.toc { margin: 0 0 12pt; }
.toc p { display: flex; align-items: baseline; margin: 0; text-align: left; }
.toc .t { flex: 0 1 auto; padding-left: var(--indent, 0); text-indent: 0; }
.toc .d { flex: 1 1 auto; margin: 0 3pt; border-bottom: 1pt dotted #000;
          transform: translateY(-3pt); min-width: 12pt; }
.toc .n { flex: 0 0 auto; }
"""


def find_browser(given):
    for name in ([given] if given else BROWSERS):
        path = shutil.which(name) or (name if os.path.exists(name) else None)
        if path:
            return path
    sys.exit("Microsoft Edge or Google Chrome is needed to print the PDF (use --browser PATH).")


def read_source():
    text = SOURCE.read_text(encoding="utf-8")
    meta = {}
    if text.startswith("---\n"):
        head, text = text[4:].split("\n---\n", 1)
        for line in head.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                meta[key.strip()] = value.strip()
    return meta, text


def plain(fragment):
    """Text of an HTML fragment, for the TOC and the PDF outline."""
    return html.unescape(re.sub(r"<[^>]+>", "", fragment)).strip()


def keep_code_words(match):
    """Keep each word of inline code on one line. Very short code stays whole,
    and a word longer than 24 characters may still break anywhere."""
    text = match.group(1)
    words = [text] if len(text) <= 10 else text.split(" ")
    return "<code>" + " ".join(f'<span class="nw">{word}</span>' if 0 < len(word) <= 24 else word
                               for word in words) + "</code>"


def breakable_url(match):
    """Write a URL so that a line can only break after one of its slashes."""
    href, text = match.groups()
    scheme, rest = text.split("://", 1)
    parts = rest.split("/")
    parts[0] = f"{scheme}://{parts[0]}"
    spans = "/<wbr>".join(f'<span class="nw">{part}</span>' for part in parts)
    return f'<a href="{href}">{spans}</a>'


class Report:
    def __init__(self, meta, body_md):
        self.meta = meta
        self.body = markdown.markdown(body_md, extensions=["tables", "fenced_code", "sane_lists"],
                                      output_format="html5")
        # A pipe in a table cell is written as \| in the source; show it as |.
        self.body = self.body.replace(r"\|", "|")
        # Reference list entries start with [n].
        self.body = re.sub(r"<p>\[(\d+)\] ", r'<p class="ref">[\1] ', self.body)
        # Inline code may break at a space, but not inside --length or change-master.
        self.body = re.sub(r"<code>([^<\n]+)</code>", keep_code_words, self.body)
        # URLs in the references may only break after a slash, DOIs not at all.
        self.body = re.sub(r'<a href="([^"]+)">(https?://[^<]+)</a>', breakable_url, self.body)
        self.body = re.sub(r'<a href="(https://doi\.org/[^"]+)">([^<]+)</a>',
                           r'<a href="\1"><span class="nw">\2</span></a>', self.body)
        self.items = []  # headings and captions in document order
        self._mark_headings()
        self._mark_captions()
        self._abbreviations()

    # -- structure -----------------------------------------------------------

    def _mark_headings(self):
        def repl(m):
            level, inner = int(m.group(1)), m.group(2)
            text = plain(inner)
            numbered = bool(NUMBERED_RE.match(text))
            if level == 1 and not numbered and text not in UNNUMBERED \
                    and not text.startswith("Appendix"):
                sys.exit(f"Level 1 heading without a number: {text!r}")
            ident = f"h{len(self.items)}"
            self.items.append({"kind": "heading", "level": level, "text": text,
                               "id": ident, "numbered": numbered})
            return f'<h{level} id="{ident}">{inner}</h{level}>'
        self.body = re.sub(r"<h([1-3])>(.*?)</h\1>", repl, self.body, flags=re.S)
        # Sort the items by position later, so remember where each one is.

    def _mark_captions(self):
        # Figures: a code block or an image, then "Figure N. ..." below it.
        def figure(m):
            content, caption = m.group(1), m.group(2)
            return f"<figure>{content}\n{self._caption(caption, 'figure')}</figure>"
        self.body = re.sub(r"(<pre>(?:(?!</pre>).)*</pre>|<p><img [^>]*></p>)\s*"
                           r"<p>(Figure \d+\. (?:(?!</p>).)*)</p>",
                           figure, self.body, flags=re.S)

        # Tables: "Table N. ..." above the table. Short tables are kept on one page.
        def table(m):
            caption, tbl = m.group(1), m.group(2)
            rows = tbl.count("<tr>")
            keep = ' class="keep"' if rows <= 14 else ""
            return f"<div{keep}>{self._caption(caption, 'table')}\n{tbl}</div>"
        self.body = re.sub(r"<p>(Table \d+\. (?:(?!</p>).)*)</p>\s*(<table>.*?</table>)",
                           table, self.body, flags=re.S)

        left = re.findall(r"<p>((?:Figure|Table) \d+\. )", self.body)
        if left:
            sys.exit(f"Caption not next to a figure or table: {left}")
        # Put headings and captions in document order.
        order = {m.group(1): m.start() for m in re.finditer(r'id="((?:h|c)\d+)"', self.body)}
        self.items.sort(key=lambda item: order[item["id"]])

    def _caption(self, inner, kind):
        text = plain(inner)
        m = CAPTION_RE.match(text)
        if not m or m.group(1).lower() != kind or not text.endswith("."):
            sys.exit(f"Bad caption: {text!r}")
        ident = f"c{len(self.items)}"
        self.items.append({"kind": kind, "number": int(m.group(2)), "text": text, "id": ident})
        return f'<CAPTAG class="caption {kind}" id="{ident}">{inner}</CAPTAG>'

    def _abbreviations(self):
        """The list under "List of abbreviations and terms" becomes two columns."""
        m = re.search(r'(>List of abbreviations and terms</h1>\s*)<ul>(.*?)</ul>', self.body, re.S)
        if not m:
            return
        rows = []
        for item in re.findall(r"<li>(.*?)</li>", m.group(2), re.S):
            term, _, meaning = item.partition(": ")
            rows.append(f"<div><span>{term.strip()}</span><span>{meaning.strip()}</span></div>")
        self.body = (self.body[:m.start()] + m.group(1) + '<div class="abbr">' + "".join(rows)
                     + "</div>" + self.body[m.end():])

    # -- generated parts -----------------------------------------------------

    def in_main_part(self, item):
        """Figures and tables between the Introduction and the References."""
        ids = [i["id"] for i in self.items]
        start = next(i for i in self.items if i["kind"] == "heading" and i["numbered"])
        end = next(i for i in self.items if i.get("text") == "References")
        return ids.index(start["id"]) < ids.index(item["id"]) < ids.index(end["id"])

    def toc(self, pages):
        rows, started = [], False
        for item in self.items:
            if item["kind"] != "heading":
                continue
            if started:
                indent = {1: "0", 2: "0.5cm", 3: "1cm"}[item["level"]]
                rows.append(self._toc_row(item["text"], pages.get(item["id"]), indent))
            if item["text"] == "Table of contents":
                started = True
        return '<div class="toc">' + "".join(rows) + "</div>"

    def caption_list(self, kind, pages):
        rows = [self._toc_row(item["text"], pages.get(item["id"]), "0")
                for item in self.items if item["kind"] == kind and self.in_main_part(item)]
        return '<div class="toc">' + "".join(rows) + "</div>"

    @staticmethod
    def _toc_row(text, page, indent):
        number = "00" if page is None else str(page)
        return (f'<p style="--indent:{indent}"><span class="t">{html.escape(text)}</span>'
                f'<span class="d"></span><span class="n">{number}</span></p>')

    def html(self, pages, measuring):
        body = self.body
        body = body.replace("<!-- toc -->", self.toc(pages))
        body = body.replace("<!-- list-of-figures -->", self.caption_list("figure", pages))
        body = body.replace("<!-- list-of-tables -->", self.caption_list("table", pages))
        tag = "h6" if measuring else "p"
        body = body.replace("<CAPTAG", f"<{tag}").replace("</CAPTAG>", f"</{tag}>")
        m = self.meta
        supervisor = html.escape(m.get("lecturer", ""))
        if m.get("lecturer_degree"):
            supervisor += "<br>" + html.escape(m["lecturer_degree"])
        author = " ".join(x for x in (m.get("author"), m.get("student_code")) if x)
        title_page = f"""
<section class="titlepage">
  <div class="uni">TALLINN UNIVERSITY OF TECHNOLOGY<br>School of Information Technologies</div>
  <div class="author">{html.escape(author)}</div>
  <div class="title">{html.escape(m.get("title", ""))}</div>
  <div class="type">{html.escape(m.get("type", ""))}</div>
  <div class="supervisor"><span>{html.escape(m.get("lecturer_label", "Lecturer"))}:</span><span>{supervisor}</span></div>
  <div class="place">{html.escape(m.get("place_year", ""))}</div>
</section>"""
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(m.get("title", "Report"))}</title>
<base href="{(ROOT / 'docs').as_uri()}/">
<style>{CSS}</style></head>
<body>{title_page}
{body}
</body></html>"""


def print_pdf(browser, page_html, pdf, tmp):
    src = pathlib.Path(tmp) / "report.html"
    src.write_text(page_html, encoding="utf-8")
    if pdf.exists():
        pdf.unlink()
    profile = pathlib.Path(tmp) / "profile"
    cmd = [browser, "--headless", "--disable-gpu", "--no-pdf-header-footer",
           "--generate-pdf-document-outline", f"--user-data-dir={profile}",
           f"--print-to-pdf={pdf}", src.as_uri()]
    subprocess.run(cmd, check=True, capture_output=True, timeout=300)
    if not pdf.exists():
        sys.exit("The browser did not write the PDF.")


def outline_pages(pdf):
    """[(title, page number)] of the PDF outline, in document order."""
    reader = pypdf.PdfReader(str(pdf))
    found = []

    def walk(entries):
        for entry in entries:
            if isinstance(entry, list):
                walk(entry)
            else:
                found.append((" ".join(entry.title.split()),
                              reader.get_destination_page_number(entry) + 1))
    walk(reader.outline)
    return found, len(reader.pages)


def same_title(title, text):
    """Edge sometimes repeats the text of a caption in the outline (for a
    block that was moved to the next page), so "AA" counts as "A"."""
    text = " ".join(text.split())
    return bool(text) and len(title) % len(text) == 0 and title == text * (len(title) // len(text))


def measure(report, browser, pages, tmp):
    pdf = pathlib.Path(tmp) / "measure.pdf"
    print_pdf(browser, report.html(pages, measuring=True), pdf, tmp)
    found, total = outline_pages(pdf)
    if len(found) != len(report.items) or not all(
            same_title(title, item["text"]) for (title, _), item in zip(found, report.items)):
        sys.exit("The PDF outline doesn't match the headings and captions:\n"
                 + "\n".join(f"  {t!r} / {i['text']!r}" for (t, _), i in zip(found, report.items)
                             if not same_title(t, i["text"])))
    return {item["id"]: page for item, (_, page) in zip(report.items, found)}, total


def check_abstract(report, pages):
    first = next(i for i in report.items if i["kind"] == "heading" and i["numbered"])
    refs = next(i for i in report.items if i.get("text") == "References")
    counts = {
        "pages": pages[refs["id"]] - pages[first["id"]],
        "chapters": sum(1 for i in report.items
                        if i["kind"] == "heading" and i["level"] == 1 and i["numbered"]),
        "figures": sum(1 for i in report.items if i["kind"] == "figure" and report.in_main_part(i)),
        "tables": sum(1 for i in report.items if i["kind"] == "table" and report.in_main_part(i)),
    }
    m = re.search(r"contains (\d+) pages of text, (\d+) chapters, (\d+) figures, (\d+) tables\.",
                  report.body)
    if not m:
        sys.exit("The abstract must end with: The report is in English and contains N pages "
                 "of text, N chapters, N figures, N tables.")
    written = dict(zip(("pages", "chapters", "figures", "tables"), map(int, m.groups())))
    if written != counts:
        sys.exit(f"Fix the last paragraph of the abstract in {SOURCE.name}: it says {written}, "
                 f"but the report has {counts}.")
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--browser", help="path to msedge or chrome")
    parser.add_argument("--html", help="also save the final HTML here")
    opts = parser.parse_args()

    browser = find_browser(opts.browser)
    report = Report(*read_source())
    with tempfile.TemporaryDirectory(prefix="pwm-report-") as tmp:
        pages, _ = measure(report, browser, {}, tmp)
        for _ in range(3):
            # The real numbers can change the length of the lists, so measure again.
            again, total = measure(report, browser, pages, tmp)
            if again == pages:
                break
            pages = again
        else:
            sys.exit("The page numbers didn't settle.")
        counts = check_abstract(report, pages)

        final = report.html(pages, measuring=False)
        if opts.html:
            pathlib.Path(opts.html).write_text(final, encoding="utf-8")
        out = pathlib.Path(tmp) / "report.pdf"
        print_pdf(browser, final, out, tmp)
        headings = [i for i in report.items if i["kind"] == "heading"]
        found, total = outline_pages(out)
        if len(found) != len(headings) or not all(
                same_title(title, item["text"]) and page == pages[item["id"]]
                for (title, page), item in zip(found, headings)):
            sys.exit("The page numbers changed in the final PDF.")

        reader = pypdf.PdfReader(str(out))
        writer = pypdf.PdfWriter(clone_from=reader)
        writer.add_metadata({"/Title": report.meta.get("title", ""),
                             "/Author": report.meta.get("author", ""),
                             "/Subject": report.meta.get("type", "")})
        with open(OUTPUT, "wb") as f:
            writer.write(f)

    print(f"Wrote {OUTPUT.relative_to(ROOT)}: {total} pages, main part {counts['pages']} pages, "
          f"{counts['chapters']} chapters, {counts['figures']} figures, {counts['tables']} tables.")


if __name__ == "__main__":
    main()
