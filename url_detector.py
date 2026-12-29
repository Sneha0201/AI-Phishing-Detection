from urllib.parse import urlparse
import re

def analyze_url(url):

    score = 0
    reasons = []

    url = url.strip()

    # Check whether URL has a valid format
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed_url = urlparse(url)
    domain = parsed_url.netloc.lower()

    # Check for IP address instead of domain name
    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

    if re.match(ip_pattern, domain):
        score += 30
        reasons.append("URL uses an IP address instead of a domain name.")

    # Check for suspicious keywords
    suspicious_words = [
        "login", "verify", "update", "secure",
        "account", "banking", "password", "confirm"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score += 10
            reasons.append(f"Suspicious keyword found: {word}")

    # Check for URL shortening services
    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly"
    ]

    if any(shortener in domain for shortener in shorteners):
        score += 25
        reasons.append("URL uses a shortening service.")

    # Check for excessive hyphens in domain
    if domain.count("-") >= 2:
        score += 15
        reasons.append("Domain contains multiple hyphens.")

    # Check for @ symbol
    if "@" in url:
        score += 20
        reasons.append("URL contains an @ symbol.")

    # Check for suspicious subdomain depth
    if len(domain.split(".")) > 4:
        score += 15
        reasons.append("URL contains multiple subdomains.")

    score = min(score, 100)

    if score >= 60:
        status = "High Risk"
    elif score >= 30:
        status = "Suspicious"
    else:
        status = "Low Risk"

    return {
        "url": url,
        "score": score,
        "status": status,
        "reasons": reasons
    }