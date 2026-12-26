"""The fixed parts of ``report.html``: its style sheet, its two scripts and the page around them.

The report is laid out as a document: numbered sections, tables with ruled cells, one
typeface, and colour only where it says something (severity, links). Everything is inline,
so the page opens offline and can be mailed. A Content-Security-Policy admits these two
scripts by hash and nothing else.
"""

from __future__ import annotations

import base64
import hashlib

__all__ = ["PAGE"]

#: Runs before first paint, so that a remembered theme does not flash.
_HEAD_JS = (
    "document.documentElement.classList.add('js');"
    "try{var t=localStorage.getItem('cyberfw-theme');"
    "if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t)}catch(e){}"
)

_JS = r"""
(() => {
  const root = document.documentElement;
  const number = new Intl.NumberFormat('en-US');

  const theme = document.getElementById('theme');
  const isDark = () => root.dataset.theme ? root.dataset.theme === 'dark'
    : matchMedia('(prefers-color-scheme: dark)').matches;
  const label = () => { theme.textContent = isDark() ? 'Light theme' : 'Dark theme'; };
  theme.addEventListener('click', () => {
    root.dataset.theme = isDark() ? 'light' : 'dark';
    try { localStorage.setItem('cyberfw-theme', root.dataset.theme); } catch (e) {}
    label();
  });
  label();

  // A link into a closed block opens it.
  const reveal = () => {
    const target = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!target) return;
    for (let el = target; el; el = el.parentElement) if (el.tagName === 'DETAILS') el.open = true;
    target.scrollIntoView();
  };
  addEventListener('hashchange', reveal);
  reveal();

  document.querySelectorAll('button[data-toggle]').forEach((button) => {
    const blocks = document.querySelectorAll('#' + button.dataset.toggle + ' > .rows > details');
    button.addEventListener('click', () => {
      const open = button.dataset.open !== 'yes';
      blocks.forEach((block) => { block.open = open; });
      button.dataset.open = open ? 'yes' : 'no';
      button.textContent = open ? 'Close all' : 'Open all';
    });
  });

  // Printing shows everything; what was closed closes again.
  let closed = [];
  addEventListener('beforeprint', () => {
    closed = [...document.querySelectorAll('details:not([open])')];
    closed.forEach((block) => { block.open = true; });
  });
  addEventListener('afterprint', () => closed.forEach((block) => { block.open = false; }));

  // The table of all records: filter, sort, and 500 rows at a time.
  const table = document.getElementById('record-table');
  const search = document.getElementById('q');
  if (!table || !search) return;
  const PAGE = 500;
  const body = table.tBodies[0];
  const rows = [...body.rows];
  const text = new Map(rows.map((row) => [row, row.textContent.toLowerCase()]));
  const tool = document.getElementById('tool');
  const shown = document.getElementById('shown');
  const more = document.getElementById('more');
  const collator = new Intl.Collator(undefined, { numeric: true });
  let limit = PAGE, matches = rows;
  const render = () => {
    body.replaceChildren(...matches.slice(0, limit));
    shown.textContent = matches.length === rows.length ? number.format(rows.length) + ' records'
      : number.format(matches.length) + ' of ' + number.format(rows.length) + ' records';
    more.hidden = matches.length <= limit;
    more.textContent = 'Show ' + number.format(Math.min(matches.length - limit, PAGE)) + ' more';
  };
  const apply = () => {
    const needle = search.value.trim().toLowerCase();
    matches = rows.filter((row) => (!tool.value || row.dataset.tool === tool.value) && text.get(row).includes(needle));
    limit = PAGE;
    render();
  };
  search.addEventListener('input', apply);
  tool.addEventListener('change', apply);
  more.addEventListener('click', () => { limit += PAGE; render(); });
  addEventListener('beforeprint', () => { limit = Infinity; render(); });
  table.tHead.querySelectorAll('button').forEach((button) => button.addEventListener('click', () => {
    const th = button.closest('th'), column = th.cellIndex;
    const direction = th.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
    table.tHead.querySelectorAll('th').forEach((other) => other.removeAttribute('aria-sort'));
    th.setAttribute('aria-sort', direction === 1 ? 'ascending' : 'descending');
    rows.sort((a, b) => direction * collator.compare(a.cells[column].textContent, b.cells[column].textContent));
    apply();
  }));
  table.classList.add('paged');
  render();
})();
"""


def _sha256(script: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii") + "'"


#: Only the two scripts above may run: an escaping slip in scan data still could not
#: execute. Screenshots load from the session directory.
_CSP = (
    "default-src 'none'; "
    f"script-src {_sha256(_HEAD_JS)} {_sha256(_JS)}; "
    "style-src 'unsafe-inline'; img-src 'self' data: file:; "
    "base-uri 'none'; form-action 'none'"
)

_LIGHT = """
  color-scheme: light;
  --paper: #fff; --ink: #1b1d1f; --soft: #595f66; --rule: #c2c7cd; --head: #eceef0; --code: #f5f6f7; --link: #0645ad;
  --critical: #8f1414; --on-critical: #fff; --high: #c2410c; --on-high: #fff; --medium: #f2c230; --on-medium: #1b1d1f;
  --low: #cbdcec; --on-low: #1b1d1f; --info: #e3e5e8; --on-info: #1b1d1f; --bad: #a31515;
"""

_DARK = """
  color-scheme: dark;
  --paper: #17191b; --ink: #dfe2e5; --soft: #9aa1a9; --rule: #3e444a; --head: #25292d; --code: #1f2326; --link: #8cb4ff;
  --critical: #b3261e; --on-critical: #fff; --high: #d9622b; --on-high: #17191b; --medium: #d9ab22; --on-medium: #17191b;
  --low: #35506a; --on-low: #e6edf4; --info: #363c42; --on-info: #dfe2e5; --bad: #ff8d85;
"""

_CSS = (
    ":root {"
    + _LIGHT
    + "}\n@media (prefers-color-scheme: dark) { :root:not([data-theme=light]) {"
    + _DARK
    + "} }\n:root[data-theme=dark] {"
    + _DARK
    + """}
* { box-sizing: border-box; }
html { scroll-padding-top: 12px; -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--paper); color: var(--ink); font: 15px/1.5 Arial, Helvetica, "Liberation Sans", sans-serif; }
a { color: var(--link); }
code, pre, .m { font-family: Consolas, Menlo, "DejaVu Sans Mono", monospace; font-size: 13px; }
.m, .url { overflow-wrap: anywhere; }
.soft { color: var(--soft); }
.bad { color: var(--bad); font-weight: bold; }
.nowrap { white-space: nowrap; }

.sheet { display: grid; grid-template-columns: 216px minmax(0, 1fr); }
.toc { position: sticky; top: 0; align-self: start; max-height: 100vh; overflow-y: auto; padding: 30px 16px 24px 28px; font-size: 14px; }
.toc ol { list-style: none; margin: 0; padding: 0; }
.toc li { margin: 0 0 7px; padding-left: 24px; text-indent: -24px; }
.toc li a { text-decoration: none; }
.toc li a:hover { text-decoration: underline; }
.toc .no { display: inline-block; width: 24px; text-indent: 0; color: var(--soft); }
main { max-width: 1120px; padding: 26px 40px 72px 24px; }

h1 { margin: 0 0 16px; font-size: 29px; line-height: 1.2; overflow-wrap: anywhere; }
h2 { margin: 56px 0 14px; padding-bottom: 5px; border-bottom: 2px solid var(--ink); font-size: 21px; line-height: 1.3; }
h3 { margin: 32px 0 8px; font-size: 17px; line-height: 1.35; overflow-wrap: anywhere; }
h4 { margin: 20px 0 6px; font-size: 14px; }
p { max-width: 74ch; margin: 0 0 12px; }
ol.first { max-width: 80ch; margin: 0 0 12px; padding-left: 24px; }
ol.first li { margin-bottom: 8px; }
ul.plain { margin: 0; padding-left: 18px; }

table { border-collapse: collapse; font-size: 14px; line-height: 1.4; }
th, td { padding: 5px 9px; border: 1px solid var(--rule); text-align: left; vertical-align: top; }
thead th { background: var(--head); white-space: nowrap; }
td { overflow-wrap: anywhere; }
td.n { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
.wide { overflow-x: auto; margin: 0 0 14px; }
.wide td { min-width: 88px; }
.wide td.n { min-width: 0; }
.wide td:has(.url), .wide td:has(.m) { min-width: 190px; }
.facts { margin: 0 0 14px; }
.facts th { width: 1%; min-width: 112px; padding: 3px 18px 3px 0; border: 0; color: var(--soft); font-weight: normal; }
.facts td { padding: 3px 0; border: 0; }
.run { float: right; width: 356px; margin: 4px 0 20px 36px; border: 1px solid var(--rule); font-size: 13.5px; }
.run caption { padding: 6px 10px; border: 1px solid var(--rule); border-bottom: 0; background: var(--head); font-weight: bold; text-align: left; }
.run th, .run td { padding: 4px 10px; border: 0; }
.run th { width: 86px; color: var(--soft); font-weight: normal; }
.tally { margin: 4px 0 18px; }
.tally th, .tally td { min-width: 92px; padding: 5px 12px; text-align: center; }
.tally td { font-size: 19px; }
td details.aside { margin: 0; }

.sev { display: inline-block; min-width: 66px; padding: 1px 7px; font-size: 13px; font-weight: bold; line-height: 1.45; text-align: center; white-space: nowrap; }
.critical { background: var(--critical) !important; color: var(--on-critical); }
.high { background: var(--high) !important; color: var(--on-high); }
.medium { background: var(--medium) !important; color: var(--on-medium); }
.low { background: var(--low) !important; color: var(--on-low); }
.info, .unknown { background: var(--info) !important; color: var(--on-info); }
h3 .sev { margin-right: 8px; vertical-align: 2px; }

pre { max-height: 420px; margin: 0 0 12px; padding: 9px 12px; overflow: auto; border: 1px solid var(--rule); background: var(--code); line-height: 1.4; white-space: pre-wrap; overflow-wrap: anywhere; }
summary { cursor: pointer; }
details.aside { margin: 0 0 10px; }
details.aside > summary { width: max-content; max-width: 100%; color: var(--link); }
details.aside > :not(summary) { margin-top: 8px; }
.aside h4 { margin-top: 12px; }

/* rows that open: hosts and observations */
.rows { margin: 0 0 14px; border-top: 1px solid var(--rule); font-size: 14px; }
.rows > details, .rows > .labels { border: 1px solid var(--rule); border-top: 0; }
.rows > .labels, .rows > details > summary { display: grid; grid-template-columns: var(--columns); gap: 4px 16px; padding: 6px 10px 6px 28px; }
.rows > .labels { background: var(--head); font-weight: bold; }
.rows > details > summary { position: relative; list-style: none; line-height: 1.4; }
.rows > details > summary::-webkit-details-marker { display: none; }
.rows > details > summary::before { content: "+"; position: absolute; top: 5px; left: 10px; color: var(--soft); font-weight: bold; font-size: 15px; }
.rows > details[open] > summary::before { content: "\\2212"; }
.rows > details[open] > summary { border-bottom: 1px solid var(--rule); background: var(--head); }
.rows > details > summary:hover { background: var(--head); }
.rows > details > summary > * { min-width: 0; overflow-wrap: anywhere; }
.rows .inside { padding: 14px 16px 6px 28px; }
.rows .inside > h4:first-child { margin-top: 0; }
.name { font-weight: bold; }

button, input, select { padding: 4px 9px; border: 1px solid var(--rule); border-radius: 0; background: var(--paper); color: var(--ink); font: inherit; font-size: 14px; }
button { cursor: pointer; background: var(--head); }
html:not(.js) button, html:not(.js) .controls { display: none; }
.controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 0 0 10px; }
.controls input { width: 300px; max-width: 100%; }
#record-table { width: 100%; font-size: 13px; }
#record-table th button { padding: 0; border: 0; background: none; font-weight: bold; font-size: 13px; }
#record-table th[aria-sort=ascending] button::after { content: " \\2191"; }
#record-table th[aria-sort=descending] button::after { content: " \\2193"; }
#record-table td:nth-child(4) { min-width: 190px; }
html.js #record-table:not(.paged) tbody tr:nth-child(n+501) { display: none; }

.shots { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 300px), 1fr)); gap: 20px; margin: 0 0 14px; }
figure { margin: 0; }
figure img { display: block; width: 100%; aspect-ratio: 16 / 9; object-fit: cover; object-position: top; border: 1px solid var(--rule); background: var(--code); }
figcaption { margin-top: 5px; font-size: 13px; line-height: 1.4; overflow-wrap: anywhere; }
.names { columns: 3 230px; margin: 0 0 14px; padding: 0; list-style: none; font-size: 14px; }
.names li { break-inside: avoid; margin-bottom: 3px; overflow-wrap: anywhere; }
footer { margin-top: 56px; padding-top: 10px; border-top: 1px solid var(--rule); color: var(--soft); font-size: 13px; }
#theme { margin-top: 18px; }

@media (max-width: 900px) {
  .sheet { display: block; }
  .toc { position: static; max-height: none; padding: 20px 18px 0; }
  .toc ol { columns: 2; }
  main { padding: 20px 18px 48px; }
  .run { float: none; width: 100%; margin: 0 0 18px; }
  .tally { width: 100%; }
  .tally th, .tally td { min-width: 0; padding: 5px 2px; }
  .rows > .labels { display: none; }
  .rows > details > summary { grid-template-columns: minmax(0, 1fr); }
}
@media print {
  :root, :root[data-theme] {"""
    + _LIGHT
    + """}
  .sheet { display: block; }
  .toc, .controls, button { display: none !important; }
  main { max-width: none; padding: 0; }
  pre { max-height: none; }
  h2, h3, h4 { break-after: avoid; }
  figure, tr { break-inside: avoid; }
  * { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
"""
)

_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{title}}</title>
<script>{head_js}</script>
<style>{css}</style>
</head>
<body>
<div class="sheet">
<nav class="toc" aria-label="Contents"><ol>
{{contents}}
</ol><button id="theme" type="button">Dark theme</button></nav>
<main>
{{body}}
<footer>{{footer}}</footer>
</main>
</div>
<script>{js}</script>
</body>
</html>
"""


def _braces(text: str) -> str:
    """``text`` as :meth:`str.format` must see it to print it unchanged."""
    return text.replace("{", "{{").replace("}", "}}")


#: The page with four places left to fill: ``title``, ``contents``, ``body``, ``footer``.
PAGE = _TEMPLATE.format(csp=_CSP, head_js=_braces(_HEAD_JS), css=_braces(_CSS), js=_braces(_JS))
