WEIGHTS = {
    "link_mismatch": 40,
    "header_mismatch": 25,
    "spf_check": 20,
    "dkim_check": 15,
    "dmarc_check": 30,
    "auth_alignment": 25,
}

def calculate_score(findings):
    """Turn the findings list into (score, level, reasons)."""
    score = 0
    reasons = []

    for check_name, status, detail in findings:
        if status != "warn":
            continue
        points = WEIGHTS.get(check_name, 0)
        score = score + points
        reasons.append(f"{detail} (+{points})")

    score = min(score, 100)

    if score >= 60:
        level = "high"
    elif score >= 25:
        level = "suspicious"
    else:
        level = "low"

    return score, level, reasons

