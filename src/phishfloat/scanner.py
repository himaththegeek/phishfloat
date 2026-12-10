from .parser import parse_eml
from .headers import check_mismatch, get_domain
from .auth import parse_auth, auth_findings
from .url import extract_urls, extract_html_links, host, looks_like_urls
from .score import calculate_score
from .db import save_analysis, save_finding
from .ai import ai_overview

# exit codes for automation - 0 clean, 1 suspicious, 2 high risk (3 is used for tool errors)
EXIT_CODES = {"low": 0, "suspicious": 1, "high": 2}

def scan_email(path, conn, use_ai=True):
    """Run every check on one .eml file, save it to the database, and return everything found."""
    data = parse_eml(path)
    findings = []

    # Header mismatches
    warnings = check_mismatch(data)
    for w in warnings:
        findings.append(("header_mismatch", "warn", w))
    if not warnings:
        findings.append(("header_mismatch", "ok", "No header mismatches"))

    # SPF/DKIM/DMARC
    auth = parse_auth(data.get("auth_results"), get_domain(data.get("from")))
    auth_items = auth_findings(auth)
    findings.extend(auth_items)

    # URLs in the plain body
    urls = extract_urls(data.get("body", ""))
    for u in urls:
        findings.append(("url_found_body", "info", u))
    if not urls:
        findings.append(("url_found_body", "info", "No URLs found in the email body"))

    # Links in the HTML body
    html_links = extract_html_links(data.get("body_html", ""))
    html_rows = []
    for shown, real in html_links:
        findings.append(("html_link", "info", f"{shown} -> {real}"))
        mismatch = looks_like_urls(shown) and host(shown) != host(real)
        if mismatch:
            findings.append(("link_mismatch", "warn", f"{shown} -> {real}"))
        html_rows.append((shown, real, mismatch))
    if not html_links:
        findings.append(("html_link", "info", "No HTML links found in the email"))

    # Rule score
    score, level, reasons = calculate_score(findings)

    # AI overview
    ai_result, ai_error = (None, None)
    if use_ai:
        ai_result, ai_error = ai_overview(data, findings)

    # Save
    analysis_id = save_analysis(conn, path, data, score, level, ai_result)
    for check_name, status, detail in findings:
        save_finding(conn, analysis_id, check_name, status, detail)
    if ai_result:
        for reason in ai_result["reasons"]:
            save_finding(conn, analysis_id, "ai_reason", "info", reason)

    return {
        "path": path,
        "data": data,
        "findings": findings,
        "warnings": warnings,
        "auth": auth,
        "auth_items": auth_items,
        "urls": urls,
        "html_rows": html_rows,
        "score": score,
        "level": level,
        "reasons": reasons,
        "ai_result": ai_result,
        "ai_error": ai_error,
        "analysis_id": analysis_id,
    }
