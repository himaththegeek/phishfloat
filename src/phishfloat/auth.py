import re

def _domain_of(value):
    """Domain from 'user@domain', '@domain' or 'domain'."""
    if not value:
        return None
    return str(value).strip("<>").split("@")[-1].strip().lower() or None


def aligned(a, b):
    """Same domain, or one is a subdomain of the other."""
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _prop(segment, name):
    m = re.search(rf"{re.escape(name)}=([^\s;()]+)", segment)
    return m.group(1) if m else None


def parse_auth(header, from_domain):
    """Read the topmost Authentication-Results header into a dict."""
    result = {
        "present": bool(header),
        "server": None,
        "spf": None,
        "spf_domain": None,
        "dkim": [],
        "dmarc": None,
        "dmarc_policy": None,
        "from_domain": from_domain,
    }
    if not header:
        return result

    segments = [s.strip() for s in str(header).split(";")]
    result["server"] = segments[0] or None

    for seg in segments[1:]:
        m = re.match(r"(spf|dkim|dmarc)=(\w+)", seg, re.IGNORECASE)
        if not m:
            continue
        method, outcome = m.group(1).lower(), m.group(2).lower()

        if method == "spf" and result["spf"] is None:
            result["spf"] = outcome
            result["spf_domain"] = _domain_of(_prop(seg, "smtp.mailfrom") or _prop(seg, "smtp.helo"))
        elif method == "dkim":
            result["dkim"].append((outcome, _domain_of(_prop(seg, "header.d") or _prop(seg, "header.i"))))
        elif method == "dmarc" and result["dmarc"] is None:
            result["dmarc"] = outcome
            pm = re.search(r"\bp=(\w+)", seg, re.IGNORECASE)
            result["dmarc_policy"] = pm.group(1).lower() if pm else None

    return result


def auth_findings(r):
    """Turn the parsed result into findings: (check_name, status, detail)."""
    if not r["present"]:
        return [("email_auth", "info", "No Authentication-Results header, SPF/DKIM/DMARC could not be confirmed")]

    out = []

    # SPF
    spf, spf_domain = r["spf"], r["spf_domain"] or "-"
    if spf is None:
        out.append(("spf_check", "info", "SPF: no result"))
    elif spf == "pass":
        out.append(("spf_check", "ok", f"SPF pass (domain: {spf_domain})"))
    elif spf == "fail":
        out.append(("spf_check", "warn", f"SPF fail (domain: {spf_domain})"))
    else:
        out.append(("spf_check", "info", f"SPF {spf} (domain: {spf_domain})"))

    # DKIM
    dkim = r["dkim"]
    domains = ", ".join(sorted({d or "-" for _, d in dkim}))
    if not dkim:
        out.append(("dkim_check", "info", "DKIM: no signature result"))
    elif any(res == "pass" for res, _ in dkim):
        out.append(("dkim_check", "ok", f"DKIM pass (signed by: {domains})"))
    elif any(res == "fail" for res, _ in dkim):
        out.append(("dkim_check", "warn", f"DKIM fail (signed by: {domains})"))
    else:
        out.append(("dkim_check", "info", f"DKIM {dkim[0][0]} (signed by: {domains})"))

    # DMARC
    dmarc, policy = r["dmarc"], r["dmarc_policy"]
    policy_text = f", policy: {policy}" if policy else ""
    if dmarc is None:
        out.append(("dmarc_check", "info", "DMARC: no result"))
    elif dmarc == "pass":
        out.append(("dmarc_check", "ok", f"DMARC pass{policy_text}"))
    elif dmarc == "fail":
        out.append(("dmarc_check", "warn", f"DMARC fail{policy_text}"))
    else:
        out.append(("dmarc_check", "info", f"DMARC {dmarc}{policy_text}"))

    frm = r["from_domain"]
    spf_aligned = spf == "pass" and aligned(r["spf_domain"], frm)
    dkim_aligned = any(res == "pass" and aligned(d, frm) for res, d in dkim)
    any_pass = spf == "pass" or any(res == "pass" for res, _ in dkim)

    if spf_aligned or dkim_aligned:
        out.append(("auth_alignment", "ok", f"Aligned with From domain ({frm})"))
    elif any_pass:
        out.append(("auth_alignment", "warn", f"SPF/DKIM passed, but for a different domain than From ({frm})"))
    else:
        out.append(("auth_alignment", "info", f"No aligned SPF/DKIM pass for From domain ({frm})"))

    return out
