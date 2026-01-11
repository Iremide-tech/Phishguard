from scanner.risk_engine import calculate_verdict

urls_to_test = [
    "https://www.google.com",
    "http://192.168.1.1/login.php",
    "https://secure-login-update-verify.top/account"
]

def run_tests():
    for url in urls_to_test:
        print(f"\nTesting: {url}")
        result = calculate_verdict(url, api_keys={})
        print(f"Verdict: {result['verdict']}")
        print(f"Score: {result['score']}")
        print(f"Reasons: {result['reasons']}")

if __name__ == "__main__":
    # Note: This requires playwright install and other deps to be set up in the env
    print("Pre-verification script ready.")
