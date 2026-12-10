from email import policy
from email.parser import BytesParser
from bs4 import BeautifulSoup

def html_to_text(html):
    """Visible text of an HTML email (scripts and styles removed)."""
    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    return " ".join(soup.get_text(" ", strip=True).split())

def parse_eml(path):
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    body = msg.get_body(preferencelist=("plain",))
    body_html = msg.get_body(preferencelist=("html",))

    plain = body.get_content() if body else ""
    html = body_html.get_content() if body_html else ""

    body_text = html_to_text(html) if html.strip() else plain

    return {
        "from": msg["From"],
        "to": msg["To"],
        "subject": msg["Subject"],
        "date": msg["Date"],
        "auth_results": str(msg["Authentication-Results"]) if msg["Authentication-Results"] else None,
        "reply_to": msg["Reply-To"],
        "return_path": msg["Return-Path"],
        "body": plain,
        "body_html": html,
        "body_text": body_text,
        "attachments": [a.get_filename() or "(no name)" for a in msg.iter_attachments()],
    }
