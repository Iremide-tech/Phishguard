from scanner.url_checks import check_url_intelligence
from scanner.domain_checks import check_domain_intelligence
from scanner.reputation_checks import check_reputation
from scanner.content_checks import check_content

def calculate_verdict(url: str, api_keys: dict = None):
    results = []
    
    # Run all checks
    results.append(("URL Intelligence", check_url_intelligence(url)))
    results.append(("Domain Intelligence", check_domain_intelligence(url)))
    results.append(("Reputation", check_reputation(url, api_keys)))
    results.append(("Content Analysis", check_content(url)))
    
    total_score = sum(r[1]['score'] for r in results)
    all_reasons = []
    for _, res in results:
        all_reasons.extend(res['reasons'])
    
    # Cap score at 100
    total_score = min(total_score, 100)
    
    if total_score >= 61:
        verdict = "PHISHING"
    elif total_score >= 31:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"
        
    return {
        "verdict": verdict,
        "score": total_score,
        "reasons": all_reasons
    }
