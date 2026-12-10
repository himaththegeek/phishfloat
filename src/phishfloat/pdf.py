import re
from pathlib import Path
from fpdf import FPDF

FONT_PATH = Path(__file__).parent / "font" / "NotoSerifNerdFontPropo-Regular.ttf"

ART_SLANT = r"""
    ____  __    _      __    ________            __
   / __ \/ /_  (_)____/ /_  / ____/ /___  ____ _/ /_
  / /_/ / __ \/ / ___/ __ \/ /_  / / __ \/ __ `/ __/
 / ____/ / / / (__  ) / / / __/ / / /_/ / /_/ / /_
/_/   /_/ /_/_/____/_/ /_/_/   /_/\____/\__,_/\__/
"""

TAGLINE = "- Trust nothing check everything -"

STATUS_BADGES = {
    "info": "[INFO]",
    "ok": "[OK]",
    "warn": "[WARN]",
}

# Catppuccin Mocha
CTP_BASE = (30, 30, 46)        # #1e1e2e page background
CTP_TEXT = (205, 214, 244)     # #cdd6f4 primary text
CTP_SUBTEXT = (166, 173, 200)  # #a6adc8 secondary / monospace text
CTP_OVERLAY = (108, 112, 134)  # #6c7086 muted tagline
CTP_BLUE = (137, 180, 250)     # #89b4fa headings & accent
CTP_LAVENDER = (180, 190, 254) # #b4befe metadata labels
CTP_GREEN = (166, 227, 161)    # #a6e3a1 ok
CTP_SAPPHIRE = (116, 199, 236) # #74c7ec info
CTP_RED = (243, 139, 168)      # #f38ba8 warn / disclaimer

STATUS_COLORS = {
    "ok": CTP_GREEN,
    "info": CTP_SAPPHIRE,
    "warn": CTP_RED,
}


class _CatppuccinPDF(FPDF):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.add_font("GoogleSans", "", str(FONT_PATH))

    def add_page(self, orientation="", format="", same=False, duration=0, transition=None):
        super().add_page(orientation, format, same, duration, transition)
        self.set_fill_color(*CTP_BASE)
        self.rect(0, 0, self.w, self.h, style="F")

    def footer(self):
        prev_family = self.font_family
        prev_style = self.font_style
        prev_size = self.font_size_pt
        prev_color = self.text_color

        self.set_y(-12)
        self.set_font("GoogleSans", "", 8.5)
        self.set_text_color(*CTP_OVERLAY)
        self.cell(0, 6, "Developed by himaththegeek", align="C")

        if prev_family:
            self.set_font(prev_family, prev_style, prev_size)
        self.set_text_color(prev_color)


def ensure_pdf_path(out_path) -> Path:
    path = Path(out_path)
    if path.suffix.lower() != ".pdf":
        raise ValueError(f"Output file must end with .pdf, got: {path}")
    if path.exists() and path.is_dir():
        raise ValueError(f"Output path is a directory, not a .pdf file: {path}")
    return path


def clean(val):
    """Plain text for the PDF. Empty values show as a dash."""
    if val is None or str(val).strip() == "":
        return "-"
    return str(val)


def defang(val):
    """Make anything that came from the email safe to show: hxxp, [.] and [@]."""
    if val is None or str(val).strip() == "":
        return "-"
    text = str(val)
    text = re.sub(r"(?i)\bhttp(s?)://", lambda m: "hxxp" + m.group(1).lower() + "://", text)
    text = re.sub(r"(?<=\w)\.(?=\w)", "[.]", text)
    return text.replace("@", "[@]")


def _badge(status):
    key = str(status or "").strip().lower()
    return STATUS_BADGES.get(key, f"[{clean(status).upper()}]")


def generate_pdf(analysis, findings, out_path):
    target = ensure_pdf_path(out_path)
    (
        scan_id,
        analyzed_at,
        filename,
        sha256,
        sender,
        recipient,
        subject,
        email_date,
        reply_to,
        return_path,
        body_preview,
        attachments,
        score,
        risk_level,
        ai_verdict,
        ai_score,
        ai_summary,
    ) = analysis

    score_line = f"{clean(score)}/100 ({clean(risk_level)})"
    ai_line = f"{clean(ai_verdict)} ({clean(ai_score)}/100)" if ai_verdict else "not run"

    pdf = _CatppuccinPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    top_y = pdf.get_y()
    left_x = pdf.l_margin
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin

    # ASCII art and tagline
    art_lines = ART_SLANT.strip("\n").splitlines()
    pdf.set_font("Courier", "B", 8)
    pdf.set_text_color(*CTP_BLUE)
    art_w = max(pdf.get_string_width(line) for line in art_lines)

    cur_y = top_y
    for line in art_lines:
        pdf.set_xy(left_x, cur_y)
        pdf.cell(art_w, 3.8, line)
        cur_y += 3.8

    cur_y += 1.5
    pdf.set_font("GoogleSans", "", 8.5)
    pdf.set_text_color(*CTP_OVERLAY)
    pdf.set_xy(left_x, cur_y)
    pdf.cell(art_w, 5, clean(TAGLINE), align="C")
    after_header_y = cur_y + 8

    # Scan ID
    pdf.set_font("GoogleSans", "", 12)
    pdf.set_text_color(*CTP_BLUE)
    pdf.set_xy(left_x + art_w, top_y)
    pdf.cell(usable_w - art_w, 8, f"  Scan #{clean(scan_id)}", align="R")

    pdf.set_xy(left_x, after_header_y)

    pdf.set_font("GoogleSans", "", 11)
    pdf.set_text_color(*CTP_BLUE)
    pdf.cell(0, 7, "  Overview", new_x="LMARGIN", new_y="NEXT")

    # Numbered metadata
    fields = [
        ("File", defang(filename)),
        ("Scanned", clean(analyzed_at)),
        ("SHA256", clean(sha256)),
        ("From", defang(sender)),
        ("To", defang(recipient)),
        ("Subject", defang(subject)),
        ("Date", clean(email_date)),
        ("Reply-To", defang(reply_to)),
        ("Return-Path", defang(return_path)),
        ("Attachments", defang(attachments)),
        ("Risk score", score_line),
        ("AI verdict", ai_line),
    ]
    for idx, (label, value) in enumerate(fields, start=1):
        pdf.set_font("GoogleSans", "", 9)
        pdf.set_text_color(*CTP_LAVENDER)
        pdf.write(5, f"{idx}. {label}: ")
        if label == "SHA256":
            # label in the normal font, only the hash in monospace so it can be copied exactly
            pdf.set_font("Courier", "", 8)
            pdf.set_text_color(*CTP_SUBTEXT)
            pdf.write(5, value)
            pdf.ln(5)
        else:
            pdf.set_font("GoogleSans", "", 9)
            pdf.set_text_color(*CTP_TEXT)
            pdf.multi_cell(0, 5, value, new_x="LMARGIN", new_y="NEXT")

    # Body Preview
    pdf.ln(3)
    pdf.set_font("GoogleSans", "", 11)
    pdf.set_text_color(*CTP_BLUE)
    pdf.cell(0, 7, "  Body Preview", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("GoogleSans", "", 9)
    pdf.set_text_color(*CTP_TEXT)
    pdf.multi_cell(0, 5, f" {defang(body_preview)}", new_x="LMARGIN", new_y="NEXT")

    # AI Summary
    pdf.ln(3)
    pdf.set_font("GoogleSans", "", 11)
    pdf.set_text_color(*CTP_BLUE)
    pdf.cell(0, 7, "󰚩  AI Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("GoogleSans", "", 9)
    pdf.set_text_color(*CTP_TEXT)
    pdf.multi_cell(0, 5, f" {defang(ai_summary)}", new_x="LMARGIN", new_y="NEXT")

    if ai_verdict:
        pdf.ln(1)
        pdf.set_font("GoogleSans", "", 8.5)
        pdf.set_text_color(*CTP_RED)
        pdf.multi_cell(
            0,
            5,
            "Note: Never trust an AI blindly. Always check headers, links, and details before taking serious action.",
            new_x="LMARGIN",
            new_y="NEXT",
        )

    # Findings
    pdf.ln(4)
    pdf.set_font("GoogleSans", "", 11)
    pdf.set_text_color(*CTP_BLUE)
    pdf.cell(0, 7, "  Findings", new_x="LMARGIN", new_y="NEXT")
    for check_name, status, detail in findings:
        key = str(status or "").strip().lower()
        badge = _badge(status)
        rest = f"{clean(check_name)}: {defang(detail)}"

        y_before = pdf.get_y()
        badge_w = 16

        pdf.set_font("GoogleSans", "", 9)
        pdf.set_text_color(*STATUS_COLORS.get(key, CTP_TEXT))
        pdf.cell(badge_w, 5, badge)

        pdf.set_xy(left_x + badge_w + 1, y_before)
        pdf.set_font("GoogleSans", "", 9)
        pdf.set_text_color(*CTP_TEXT)
        pdf.multi_cell(usable_w - badge_w - 1, 5, rest, new_x="LMARGIN", new_y="NEXT")

    warning_count = sum(1 for f in findings if f[1] == "warn")
    pdf.ln(2)
    pdf.set_font("GoogleSans", "", 9)
    pdf.set_text_color(*CTP_RED if warning_count else CTP_TEXT)
    pdf.cell(0, 6, f" {len(findings)} findings, 󰉀 {warning_count} warnings", new_x="LMARGIN", new_y="NEXT")

    pdf.output(str(target))
