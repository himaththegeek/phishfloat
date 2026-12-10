from email.utils import parseaddr

def get_domain(header_value):
    """Return the lowercase domain from a header like 'Alice <alice@example.com>'."""
    if not header_value:
        return None
    _, addr = parseaddr(str(header_value))
    if "@" not in addr:
        return None
    return addr.split("@")[-1].lower()


def check_mismatch(data):
    """Compare From, Reply-To and Return-Path domains. Returns a list of warnings."""
    from_domain = get_domain(data["from"])
    warnings = []

    for name in ("reply_to", "return_path"):
        other = get_domain(data[name])
        if other and from_domain and other != from_domain:
            warnings.append(f"{name} domain ({other}) does not match From domain ({from_domain})")
    return warnings
