import re
from urllib.parse import urlparse
from bs4 import BeautifulSoup

extract_pattern = r"https?://\S+"
clean_elements = ".,)"

def extract_urls(text):
    extract = re.findall(extract_pattern, text) 
    cleaned = [u.rstrip(clean_elements) for u in extract]
    return list(dict.fromkeys(cleaned))


def extract_html_links(html):
    if not html:
        return []
    soup = BeautifulSoup(html, "html.parser")
    links = []
    for tag in soup.find_all("a", href=True):
        links.append((tag.get_text(strip=True), tag["href"]))
    return links

def host(text):
    if not text.lower().startswith("http"):
        text = "http://" + text
    try:
        name = urlparse(text).hostname
    except ValueError:   # for malformed links (eg: http://[bad)
        return None
    return name.removeprefix("www.") if name else None

def looks_like_urls(s):
    return s.startswith(("http", "www.")) or ("." in s and " " not in s)
