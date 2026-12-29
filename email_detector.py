import re

def analyze_email(email_text):

    score = 0
    reasons = []

    text = email_text.lower()

    # Suspicious phrases
    suspicious_phrases = [
        "verify your account",
        "reset your password",
        "account suspended",
        "urgent action required",
        "click here immediately",
        "claim your reward",
        "you have won",
        "confirm your identity"
    ]

    for phrase in suspicious_phrases:
        if phrase in text:
            score += 15
            reasons.append(
                f"Suspicious phrase detected: {phrase}"
            )

    # Requests for sensitive information
    sensitive_words = [
        "password",
        "credit card",
        "bank details",
        "otp",
        "social security"
    ]

    for word in sensitive_words:
        if word in text:
            score += 15
            reasons.append(
                f"Sensitive information requested: {word}"
            )

    # Urgency-related words
    urgency_words = [
        "immediately",
        "urgent",
        "limited time",
        "act now",
        "within 24 hours"
    ]

    for word in urgency_words:
        if word in text:
            score += 10
            reasons.append(
                f"Urgency-related language detected: {word}"
            )

    # Detect URLs in email content
    urls = re.findall(
        r'https?://[^\s<>"\']+',
        email_text
    )

    if urls:
        score += 10
        reasons.append("Email contains clickable URLs.")

    score = min(score, 100)

    if score >= 60:
        status = "High Risk"
    elif score >= 30:
        status = "Suspicious"
    else:
        status = "Low Risk"

    return {
        "score": score,
        "status": status,
        "reasons": reasons,
        "urls": urls
    }
