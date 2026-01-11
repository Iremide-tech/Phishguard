import re
import validators
from urllib.parse import urlparse
from utils.url_utils import normalize_url, extract_domain_info

SUSPICIOUS_KEYWORDS = ['login', 'verify', 'update', 'secure', 'account', 'banking', 'bank', 'signin', 'ebayisapi', 'wallet']

def check_url_intelligence(url: str):
    url = normalize_url(url)
    score = 0
    reasons = []

    # 1. URL Length
    if len(url) > 75:
        score += 10
        reasons.append(f"URL is unusually long ({len(url)} chars)")

    # 2. IP-based URL
    path = urlparse(url).netloc
    ip_pattern = r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$'
    if re.match(ip_pattern, path):
        score += 30
        reasons.append("URL is IP-based")

    # 3. Suspicious Keywords
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url]
    if found_keywords:
        score += 15
        reasons.append(f"Suspicious keywords found: {', '.join(found_keywords)}")

    # 4. Excessive Subdomains
    domain_info = extract_domain_info(url)
    subdomains = domain_info['subdomain'].split('.') if domain_info['subdomain'] else []
    if len(subdomains) > 2:
        score += 15
        reasons.append(f"Excessive subdomains: {len(subdomains)}")

    # 5. Encoding tricks / @ symbol
    if '@' in url:
        score += 20
        reasons.append("URL contains '@' symbol (often used for redirection)")

    return {
        "score": min(score, 30),
        "reasons": reasons
    }
