"""Báo cáo đã loại dữ liệu secret, thuộc TV1."""
import html
import json
from pathlib import Path


def safe(value):
    return html.escape(str(value), quote=True).replace("|", "&#124;").replace("\n", " ")


def write_reports(decision, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Security policy report", "",
        f"Result **{decision['status']}**. Exit code {decision['exit_code']}.",
        f"UTC date {decision['date_utc']}.", "",
        "Commit " + safe(decision.get("commit", "")),
        "Image " + safe(decision.get("image", "")), "",
        f"Raw {decision['raw_count']}, unique {decision['unique_count']}, active {decision['active_count']}.", "",
        "## Reasons", "",
    ]
    lines.extend("- " + safe(reason) for reason in decision["reasons"])
    if not decision["reasons"]:
        lines.append("- All configured checks passed.")

    lines.extend(["", "## Scanner status", ""])
    for tool, state in decision["sources"].items():
        lines.append(
            f"- {safe(tool)} — {'OK' if state['ok'] else 'ERROR'} — {safe(state['version'])}"
        )

    headers = (
        "Severity", "Rule", "File / target", "Line",
        "Component", "Version", "Title", "Sources",
    )
    rows = []
    for finding in decision["findings"]:
        locations = finding.get("locations") or [{
            "file": finding["file"],
            "line": finding["line"],
            "title": finding["title"],
        }]
        for location in locations:
            rows.append((
                finding["severity"],
                finding["rule_id"],
                location.get("file", finding["file"]),
                location.get("line") or "—",
                finding["component"] or "—",
                finding["version"] or "—",
                location.get("title", finding["title"]),
                ", ".join(finding["sources"]),
            ))

    lines.extend([
        "", "## Active findings", "",
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ])
    for row in rows:
        lines.append("| " + " | ".join(safe(value) for value in row) + " |")

    lines.append(
        "Counts use unique findings; each finding may have multiple source locations."
    )

    for label, key in (
        ("Valid waivers", "waived"),
        ("Expired waivers", "expired"),
    ):
        lines.extend(["", "## " + label, ""])
        for item in decision[key]:
            waiver = item["waiver"]
            lines.append(
                f"- {safe(waiver['id'])}, expires {safe(waiver['expires_on'])}, "
                f"scope {safe(json.dumps(waiver['scope'], sort_keys=True))}, "
                f"owner {safe(waiver['owner'])}, reason {safe(waiver['reason'])}"
            )
        if not decision[key]:
            lines.append("- None.")

    lines.extend(["", "Download security-report to open security.html.", ""])
    markdown = "\n".join(lines)
    (out / "summary.md").write_text(markdown, encoding="utf-8")

    def cells(row, tag):
        return (
            "<tr>"
            + "".join(
                f"<{tag}>{html.escape(str(value))}</{tag}>"
                for value in row
            )
            + "</tr>"
        )

    table = "<table><thead>" + cells(headers, "th") + "</thead><tbody>"
    table += "".join(cells(row, "td") for row in rows) + "</tbody></table>"

    page = (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Topic 06 security report</title>'
        '<style>'
        'body{max-width:1100px;margin:32px auto;padding:16px;font:16px system-ui}'
        'pre{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.6}'
        'table{border-collapse:collapse;width:100%}'
        'th,td{border:1px solid #ccc;padding:7px;text-align:left;'
        'vertical-align:top;overflow-wrap:anywhere}'
        'th{background:#eef2f6}.scroll{overflow:auto}'
        '</style>'
        '<h1>Topic 06 security report</h1>'
        '<div class="scroll">' + table + '</div>'
        '<h2>Decision details</h2><pre>'
        + html.escape(markdown)
        + '</pre></html>'
    )
    (out / "security.html").write_text(page, encoding="utf-8")
    (out / "decision.json").write_text(
        json.dumps(decision, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
