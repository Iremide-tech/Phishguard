import whois
import dns.resolver
import tldextract
from datetime import datetime
from utils.url_utils import extract_domain_info

SUSPICIOUS_TLDS = ['.tk', '.xyz', '.top', '.ga', '.cf', '.ml', '.gq', '.zip', '.mov']

import contextlib
import io
import os
import sys

@contextlib.contextmanager
def silence_stderr():
    """Silences any stdout/stderr during the execution of the block."""
    new_target = open(os.devnull, 'w')
    old_target = sys.stderr
    sys.stderr = new_target
    try:
        yield
    finally:
        sys.stderr = old_target

def check_domain_intelligence(url: str):
    domain_info = extract_domain_info(url)
    domain = domain_info['full_domain']
    score = 0
    reasons = []

    # 1. TLD Risk
    suffix = domain_info['suffix'].lower()
    if any(suffix == tld.lstrip('.') for tld in SUSPICIOUS_TLDS):
        score += 15
        reasons.append(f"Suspicious TLD detected: .{suffix}")

    # 2. Domain Age (WHOIS)
    try:
        # WHOIS on subdomains often fails and prints noisy socket errors
        with silence_stderr():
            w = whois.whois(domain)
        
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        if creation_date:
            # Handle timezone-aware vs naive datetimes
            if hasattr(creation_date, 'tzinfo') and creation_date.tzinfo is not None:
                from datetime import timezone
                now = datetime.now(timezone.utc)
            else:
                now = datetime.now()
            
            age_days = (now - creation_date).days
            if age_days < 30:
                score += 25
                reasons.append(f"Newly registered domain (Age: {age_days} days)")
            elif age_days < 180:
                score += 10
                reasons.append(f"Relatively young domain (Age: {age_days} days)")
    except Exception:
        # Silently handle WHOIS failures
        score += 5
        reasons.append("WHOIS data lookup limited or private")

    # 3. DNS Validity
    try:
        dns.resolver.resolve(domain, 'A')
    except Exception:
        score += 15
        reasons.append("No DNS 'A' records found")

    return {
        "score": min(score, 25),
        "reasons": reasons
    }
