from urllib.parse import urlparse
import tldextract

def normalize_url(url: str) -> str:
    """Normalize URL for consistency."""
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    return url.strip().lower()

def extract_domain_info(url: str):
    """Extract domain, subdomain, and suffix using tldextract."""
    ext = tldextract.extract(url)
    return {
        "subdomain": ext.subdomain,
        "domain": ext.domain,
        "suffix": ext.suffix,
        "full_domain": f"{ext.domain}.{ext.suffix}"
    }
