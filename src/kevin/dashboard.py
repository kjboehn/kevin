from datetime import datetime, timezone
from html import escape
from pathlib import Path

TIER_COLORS = {
    "CRITICAL": "#d32f2f",
    "HIGH": "#f57c00",
    "MEDIUM": "#c79100",
    "LOW": "#689f38",
}

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="KEVin">
<title>KEVin</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, system-ui, sans-serif; margin: 0 auto;
         max-width: 640px; padding: 16px; }
  h1 { margin: 0 0 4px; }
  .updated { opacity: 0.7; font-size: 0.85rem; margin: 0 0 16px; }
  .card { border: 1px solid rgba(128,128,128,0.3); border-left: 6px solid;
          border-radius: 8px; padding: 12px; margin-bottom: 12px; }
  .tier { color: white; font-size: 0.75rem; font-weight: 700;
          padding: 2px 8px; border-radius: 999px; }
  .flag { margin-left: 8px; font-size: 0.75rem; font-weight: 700; color: #d32f2f; }
  h2 { font-size: 1.05rem; margin: 8px 0 4px; }
  p { margin: 2px 0; }
  .meta, .scores { font-size: 0.85rem; opacity: 0.8; }
  a { color: inherit; }
</style>
</head>
<body>
<h1>KEVin</h1>
<p class="updated">Updated __UPDATED__</p>
__CARDS__
</body>
</html>
"""


def _num(value, digits):
    return "n/a" if value is None else f"{value:.{digits}f}"


def render_card(record):
    """HTML for one record. Every piece of outside text is escaped."""
    color = TIER_COLORS[record["tier"]]
    flag = '<span class="flag">Ransomware</span>' if record["ransomware"] else ""
    cve = escape(record["cve_id"])
    return f"""<article class="card" style="border-left-color: {color}">
  <div><span class="tier" style="background: {color}">{escape(record["tier"])}</span>{flag}</div>
  <h2><a href="https://nvd.nist.gov/vuln/detail/{cve}">{cve}</a></h2>
  <p>{escape(record["name"])}</p>
  <p class="meta">{escape(record["vendor"])} {escape(record["product"])} · added {escape(record["date_added"])}</p>
  <p class="scores">CVSS {_num(record["cvss"], 1)} · EPSS {_num(record["epss"], 2)}</p>
</article>"""


def render_page(records, updated):
    """Build the full HTML page. Keeps the order of `records`."""
    if records:
        cards = "\n".join(render_card(r) for r in records)
    else:
        cards = '<p class="meta">No data yet.</p>'
    return PAGE.replace("__UPDATED__", escape(updated)).replace("__CARDS__", cards)


def write_dashboard(records, out_dir, updated=None):
    """Write out_dir/index.html. `updated` defaults to the current UTC time."""
    if updated is None:
        updated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "index.html").write_text(render_page(records, updated), encoding="utf-8")