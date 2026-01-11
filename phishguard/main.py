import sys
import json
from scanner.risk_engine import calculate_verdict

def main():
    if len(sys.argv) < 2:
        print("Usage: python main.py <url>")
        sys.exit(1)
        
    url = sys.argv[1]
    print(f"[*] Scanning: {url}...")
    
    # For MVP, we pass empty API keys
    result = calculate_verdict(url, api_keys={})
    
    print("\n" + "="*30)
    print(f"VERDICT: {result['verdict']}")
    print(f"SCORE:   {result['score']}/100")
    print("="*30)
    
    if result['reasons']:
        print("\nReasons:")
        for reason in result['reasons']:
            print(f"- {reason}")
    else:
        print("\nNo specific red flags found.")

if __name__ == "__main__":
    main()
