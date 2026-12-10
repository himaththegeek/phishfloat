from typing import Annotated
import typer
from rich.console import Console
from rich.panel import Panel
from rich.markup import escape
from rich.table import Table
import logging

from pathlib import Path
import random

from .pdf import generate_pdf 

from .db import init_db, get_history, get_report
from .scanner import scan_email, EXIT_CODES

ART_STANDARD = r"""
 ____  _     _     _     _____ _             _
|  _ \| |__ (_)___| |__ |  ___| | ___   __ _| |_
| |_) | '_ \| / __| '_ \| |_  | |/ _ \ / _` | __|
|  __/| | | | \__ \ | | |  _| | | (_) | (_| | |_
|_|   |_| |_|_|___/_| |_|_|   |_|\___/ \__,_|\__|
"""

ART_SLANT = r"""
    ____  __    _      __    ________            __
   / __ \/ /_  (_)____/ /_  / ____/ /___  ____ _/ /_
  / /_/ / __ \/ / ___/ __ \/ /_  / / __ \/ __ `/ __/
 / ____/ / / / (__  ) / / / __/ / / /_/ / /_/ / /_
/_/   /_/ /_/_/____/_/ /_/_/   /_/\____/\__,_/\__/
"""

ART_SMALL = r"""
 ___ _    _    _    ___ _           _
| _ \ |_ (_)__| |_ | __| |___  __ _| |_
|  _/ ' \| (_-< ' \| _|| / _ \/ _` |  _|
|_| |_||_|_/__/_||_|_| |_\___/\__,_|\__|
"""

BANNERS = [ART_STANDARD, ART_SLANT, ART_SMALL]

TAGLINES = [
    "- scan the bait before you bite -",
    "- don't take the bait -",
    "- every link tells a story -",
    "- trust nothing, check everything -",
]

logging.getLogger("fontTools").setLevel(logging.ERROR)

def show_banner():
    art = random.choice(BANNERS)
    tagline = random.choice(TAGLINES)
    width = max(len(line) for line in art.splitlines())

    console.print(art, style="bold cyan", markup=False, highlight=False)
    console.print(tagline.center(width), style="dim", markup=False)
    console.print("by HimathTheGeek".rjust(width), style="bold green", markup=False)
    console.print()

app = typer.Typer(
        help="Phishing email analyzer by HimathTheGeek. Scans .eml files and review past results.",
        no_args_is_help=True,
        )
console = Console()

def safe(value):
    """Make email text safe to print in Rich. Empty values show as a dash."""
    if value is None or str(value).strip() == "":
        return "-"
    return escape(str(value))

@app.command()
def analyze(
        file: Annotated[str, typer.Argument(help="Path of .eml file to scan")],
        quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Hide the banner")] = False,
        no_ai: Annotated[bool, typer.Option("--no-ai", help="Skip the AI overview")] = False,
        ):
    """Scans an .eml file and shows results. Exit code: 0 low, 1 suspicious, 2 high risk, 3 error"""
    if not quiet:
        show_banner()

    if not Path(file).is_file():
        console.print(f"[red]File not found: {safe(file)}[/red]")
        raise typer.Exit(3)

    conn = init_db()
    with console.status("Scanning the email, the AI step can take a minute..."):
        result = scan_email(file, conn, use_ai=not no_ai)
    conn.close()

    data = result["data"]
    level = result["level"]

    # Email Info
    attachments = ", ".join(data.get("attachments") or [])
    text = (
        f"[red]From: [white]{safe(data.get('from'))}\n"
        f"[red]To: [white]{safe(data.get('to'))}\n"
        f"[red]Subject: [white]{safe(data.get('subject'))}\n"
        f"[red]Date: [white]{safe(data.get('date'))}\n"
        f"[red]Reply-To: [white]{safe(data.get('reply_to'))}\n"
        f"[red]Return-Path: [white]{safe(data.get('return_path'))}\n"
        f"[red]Attachments: [white]{safe(attachments)}"
        )
    email_info = Panel(text, title="Email Info", border_style="Blue")

    # Warnings
    if result["warnings"]:
        warning_text = "\n".join("[red]⚠️ " + safe(w) for w in result["warnings"])
        warning_info = Panel(warning_text, title="Header Warnings", border_style="Blue")
    else:
        warning_info = Panel("[green]✅ No warnings found", title="Header Warnings", border_style="Blue")

    # Email authentication
    auth_colors = {"ok": "green", "warn": "red", "info": "yellow"}
    auth_lines = []
    for check_name, status, detail in result["auth_items"]:
        c = auth_colors[status]
        auth_lines.append(f"[{c}]{safe(detail)}[/{c}]")
    if result["auth"]["server"]:
        auth_lines.append(f"[dim]Checked by: {safe(result['auth']['server'])}[/dim]")
    auth_info = Panel("\n".join(auth_lines), title="Email Authentication", border_style="Blue")

    # Body Preview
    body = " ".join(data.get("body_text", "").split())  # collapse newlines and extra spaces
    preview = body[:200] + ("..." if len(body) > 200 else "")
    body_info = Panel(safe(preview) if preview else "No body text found", title="Body Info", border_style="Blue")

    # URLs
    if result["urls"]:
        url_text = "\n".join("[cyan]🔗 " + safe(u) for u in result["urls"])
    else:
        url_text = "No urls found in the email"
    url_info = Panel(url_text, title="URL - Body", border_style="Blue")

    # URL html
    html_lines = []
    for shown, real, mismatch in result["html_rows"]:
        html_lines.append(f"[cyan]🔗 {safe(shown)} -> {safe(real)}[/cyan]")
        if mismatch:
            html_lines.append("[red]   ⚠️ Link text does not match real destination[/red]")
    html_text = "\n".join(html_lines) if html_lines else "No HTML links found in the email"
    html_info = Panel(html_text, title="URL - HTML", border_style="Blue")

    # Score
    level_colors = {"low": "green", "suspicious": "yellow", "high": "red"}
    color = level_colors[level]
    score_lines = [f"[{color}]Score: {result['score']}/100   Risk: {level.upper()}[/{color}]"]
    for r in result["reasons"]:
        score_lines.append("  - " + safe(r))
    score_info = Panel("\n".join(score_lines), title="Risk Score", border_style=color)

    # AI overview
    ai_result = result["ai_result"]
    ai_panel = None
    if ai_result:
        ai_colors = {"legitimate": "green", "suspicious": "yellow", "phishing": "red", "unclear": "white"}
        ai_color = ai_colors[ai_result["verdict"]]
        ai_lines = [
            f"[{ai_color}]Verdict: {ai_result['verdict'].upper()}   AI score: {ai_result['score']}/100[/{ai_color}]",
            "",
            safe(ai_result["summary"]),
        ]
        for reason in ai_result["reasons"]:
            ai_lines.append("  - " + safe(reason))
        ai_level = "high" if ai_result["score"] >= 60 else "suspicious" if ai_result["score"] >= 25 else "low"
        if ai_result["verdict"] != "unclear" and ai_level != level:
            ai_lines.append("")
            ai_lines.append("[yellow]Note: the AI and the rule score disagree. Review this one by hand.[/yellow]")
        ai_lines.append("")
        ai_lines.append("[red]Note: AI verdicts can be wrong. Verify headers, links, and sender details before acting.[/red]")
        ai_panel = Panel("\n".join(ai_lines), title="AI Overview", border_style=ai_color)
    elif result["ai_error"]:
        ai_panel = Panel(f"[red]AI overview failed:[/red] {safe(result['ai_error'])}", title="AI Overview", border_style="red")

    console.print(email_info)
    console.print(warning_info)
    console.print(auth_info)
    console.print(body_info)
    console.print(url_info)
    console.print(html_info)
    console.print(score_info)
    if ai_panel:
        console.print(ai_panel)
    console.print(f"[green]Saved as analysis #{result['analysis_id']} ({len(result['findings'])} findings)")

    raise typer.Exit(EXIT_CODES[level])

@app.command()
def batch(
        folder: Annotated[str, typer.Argument(help="Folder that contains .eml files")],
        recursive: Annotated[bool, typer.Option("--recursive", "-r", help="Include subfolders")] = False,
        ai: Annotated[bool, typer.Option("--ai", help="Also run the AI overview (slow on CPU)")] = False,
        quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Hide the banner")] = False,
        ):
    """Scan every .eml file in a folder. Exit code: 0 all low, 1 any suspicious, 2 any high risk, 3 error"""
    if not quiet:
        show_banner()

    folder_path = Path(folder)
    if not folder_path.is_dir():
        console.print(f"[red]Not a folder: {safe(folder)}[/red]")
        raise typer.Exit(3)

    pattern = "**/*.eml" if recursive else "*.eml"
    files = sorted(p for p in folder_path.glob(pattern) if p.is_file())
    if not files:
        console.print(f"[yellow]No .eml files found in {safe(folder)}[/yellow]")
        raise typer.Exit(3)

    conn = init_db()
    table = Table(title=f"Batch scan: {len(files)} file(s)", border_style="blue")
    table.add_column("#", justify="right")
    table.add_column("File")
    table.add_column("Subject")
    table.add_column("Score", justify="right")
    table.add_column("Risk")
    table.add_column("AI")
    table.add_column("Saved", justify="right")

    level_colors = {"low": "green", "suspicious": "yellow", "high": "red"}
    counts = {"low": 0, "suspicious": 0, "high": 0}
    errors = 0
    worst = 0

    with console.status("Scanning...") as status:
        for i, path in enumerate(files, start=1):
            status.update(f"Scanning {i}/{len(files)}: {path.name}")
            try:
                result = scan_email(str(path), conn, use_ai=ai)
            except Exception as e:
                errors += 1
                table.add_row(str(i), safe(path.name), "-", "-", "[red]error[/red]", safe(type(e).__name__), "-")
                continue

            level = result["level"]
            counts[level] += 1
            worst = max(worst, EXIT_CODES[level])
            color = level_colors[level]
            ai_verdict = result["ai_result"]["verdict"] if result["ai_result"] else "-"
            table.add_row(
                str(i),
                safe(path.name),
                safe(result["data"].get("subject")),
                str(result["score"]),
                f"[{color}]{level}[/{color}]",
                safe(ai_verdict),
                str(result["analysis_id"]),
            )
    conn.close()

    console.print(table)
    console.print(
        f"{len(files)} scanned: "
        f"[red]{counts['high']} high[/red], "
        f"[yellow]{counts['suspicious']} suspicious[/yellow], "
        f"[green]{counts['low']} low[/green], "
        f"{errors} error(s)"
    )
    console.print("[dim]Details: uv run phishfloat report <id>[/dim]")

    if worst == 0 and errors:
        worst = 3
    raise typer.Exit(worst)

@app.command()
def history(
        limit: Annotated[int, typer.Option("--limit", "-n", help="How many scans to show")] = 20,
        ):
    """View past scans, newest first"""
    conn = init_db()
    rows = get_history(conn, limit)
    conn.close()

    if not rows:
        console.print("No history yet")
        return

    table = Table(title="Scan History", border_style="blue")
    table.add_column("ID", justify="right")
    table.add_column("Date")
    table.add_column("File")
    table.add_column("Subject")
    table.add_column("Warnings", justify="right")
    table.add_column("Score", justify="right")
    table.add_column("Risk")
    table.add_column("AI")

    level_colors = {"low": "green", "suspicious": "yellow", "high": "red"}
    for analysis_id, analyzed_at, filename, subject, warning_count, score, risk_level, ai_verdict in rows:
        warning_text = f"[red]{warning_count}[/red]" if warning_count else "[green]0[/green]"
        color = level_colors.get(risk_level, "white")
        table.add_row(
            str(analysis_id),
            safe(analyzed_at),
            safe(filename),
            safe(subject),
            warning_text,
            str(score) if score is not None else "-",
            f"[{color}]{safe(risk_level)}[/{color}]",
            safe(ai_verdict),
        )

    console.print(table)
    console.print("[dim]Full details: uv run phishfloat report <id>[/dim]")

@app.command()
def report(
        report_id: Annotated[int, typer.Argument(help="ID of the scan (see history)")],
        pdf: Annotated[str | None, typer.Option("--pdf", help="Also save the report as a PDF at this path")] = None,
        ):
    """Show the full details of one scan"""
    conn = init_db()
    analysis, findings = get_report(conn, report_id)
    conn.close()

    if analysis is None:
        console.print(f"[red]No scan found with id {report_id}[/red]")
        raise typer.Exit(1)

    if pdf:
        try:
            generate_pdf(analysis, findings, pdf)
        except ValueError as e:
            console.print(f"[red]{safe(e)}[/red]")
            raise typer.Exit(1)
        except FileNotFoundError as e:
            console.print(f"[red]Could not build the PDF, file not found: {safe(e)}[/red]")
            raise typer.Exit(3)
        console.print(f"[green]PDF saved: {safe(pdf)}[/green]")
        return

    (_, analyzed_at, filename, sha256, sender, recipient, subject,
     email_date, reply_to, return_path, body_preview, attachments,
     score, risk_level, ai_verdict, ai_score, ai_summary) = analysis
    ai_line = f"{safe(ai_verdict)} ({safe(ai_score)}/100)" if ai_verdict else "not run"
    info = (
        f"[red]File: [white]{safe(filename)}\n"
        f"[red]Scanned: [white]{safe(analyzed_at)}\n"
        f"[red]SHA256: [white]{safe(sha256)}\n"
        f"[red]From: [white]{safe(sender)}\n"
        f"[red]To: [white]{safe(recipient)}\n"
        f"[red]Subject: [white]{safe(subject)}\n"
        f"[red]Date: [white]{safe(email_date)}\n"
        f"[red]Reply-To: [white]{safe(reply_to)}\n"
        f"[red]Return-Path: [white]{safe(return_path)}\n"
        f"[red]Attachments: [white]{safe(attachments)}\n"
        f"[red]Body preview: [white]{safe(body_preview)}\n"
        f"[red]Risk score: [white]{safe(score)}/100 ({safe(risk_level)})\n"
        f"[red]AI verdict: [white]{ai_line}\n"
        f"[red]AI summary: [white]{safe(ai_summary)}"
    )
    console.print(Panel(info, title=f"Scan #{report_id}", border_style="blue"))

    table = Table(title="Findings", border_style="blue")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Detail", overflow="fold")

    colors = {"ok": "green", "warn": "red", "info": "cyan"}
    for check_name, status, detail in findings:
        color = colors.get(status, "white")
        table.add_row(safe(check_name), f"[{color}]{safe(status)}[/{color}]", safe(detail))
    console.print(table)

    warning_count = sum(1 for f in findings if f[1] == "warn")
    console.print(f"{len(findings)} findings, {warning_count} warnings")

if __name__ == "__main__":
    app()
