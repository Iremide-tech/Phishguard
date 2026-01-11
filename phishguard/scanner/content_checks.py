from playwright.sync_api import sync_playwright
import re

def check_content(url: str):
    score = 0
    reasons = []
    
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            # Create a secure context
            context = browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
            )
            page = context.new_page()
            
            # Set a timeout for safety
            page.goto(url, wait_until="networkidle", timeout=15000)
            
            content = page.content().lower()
            
            # 1. Detect Login Forms & Password Fields
            inputs = page.query_selector_all("input")
            has_password = False
            for input_el in inputs:
                type_attr = input_el.get_attribute("type")
                if type_attr == "password":
                    has_password = True
                    break
            
            if has_password:
                score += 25
                reasons.append("Password field detected on page")
            
            # 2. External Form Actions
            forms = page.query_selector_all("form")
            for form in forms:
                action = form.get_attribute("action")
                if action and action.startswith("http") and url not in action:
                    score += 15
                    reasons.append(f"Form submits to an external domain: {action}")
            
            # 3. Brand Impersonation Keywords (Meta/Title)
            title = page.title().lower()
            brands = ['paypal', 'microsoft', 'google', 'apple', 'facebook', 'netflix', 'bank of america']
            for brand in brands:
                if brand in title and brand not in url:
                    score += 20
                    reasons.append(f"Brand impersonation detected in title: {brand}")
            
            browser.close()
    except Exception as e:
        reasons.append(f"Content scan failed: {str(e)}")

    return {
        "score": min(score, 35),
        "reasons": reasons
    }
