"""
Email Risk Analyzer
A beginner-friendly, rule-based program that checks sample emails for
common phishing warning signs. It uses fictional sample messages only.
"""

import re
from urllib.parse import urlparse
import ipaddress


# Ten fictional sample emails: five safe and five suspicious.
SAMPLE_EMAILS = [
    {
        "name": "Email 1 - Class notes",
        "text": "Hi, I have attached the class notes from today's lecture. See you tomorrow."
    },
    {
        "name": "Email 2 - Meeting update",
        "text": "Our team meeting is moved to 3 PM on Friday. Please let me know if you can attend."
    },
    {
        "name": "Email 3 - Library reminder",
        "text": "This is a reminder that your library book is due next week. Thank you."
    },
    {
        "name": "Email 4 - Birthday invitation",
        "text": "You are invited to my birthday party this Saturday. Hope you can come!"
    },
    {
        "name": "Email 5 - Project discussion",
        "text": "Please review the project outline during our next class discussion."
    },
    {
        "name": "Email 6 - Urgent account warning",
        "text": "URGENT! Your account will be suspended immediately. Click https://tinyurl.com/example and act now."
    },
    {
        "name": "Email 7 - Password request",
        "text": "Your mailbox is blocked. Reply with your password and OTP immediately to restore access."
    },
    {
        "name": "Email 8 - Bank details request",
        "text": "Your bank account has a problem. Send your bank details immediately using this link: http://192.0.2.10/login"
    },
    {
        "name": "Email 9 - Fake brand link",
        "text": "Your PayPal payment failed. Sign in at https://paypal1.com/account to avoid account suspension."
    },
    {
        "name": "Email 10 - Unexpected attachment",
        "text": "Open the attached invoice immediately and confirm your payment. Visit https://bit.ly/example for details."
    },
]


URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

URGENT_WORDS = [
    "urgent", "immediately", "account suspended", "suspended",
    "act now", "within 24 hours", "final warning"
]

SENSITIVE_REQUESTS = [
    "password", "otp", "one-time password", "bank details",
    "credit card", "debit card", "pin number", "security code"
]

SHORTENED_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "shorturl.at"
}

BRAND_NAMES = ["paypal", "google", "microsoft", "amazon", "apple", "netflix"]


def extract_links(email_text):
    """Return all web links found in an email."""
    return URL_PATTERN.findall(email_text)


def get_domain(link):
    """Get the domain name from a URL."""
    domain = urlparse(link).netloc.lower()
    if "@" in domain:
        domain = domain.rsplit("@", 1)[-1]
    return domain.split(":")[0]


def is_ip_address(domain):
    """Check whether a link uses an IP address instead of a domain name."""
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def looks_like_brand_imitation(domain):
    """
    Simple beginner-level check for domains containing a known brand name
    with extra characters, such as paypal1.com.
    This is only a warning heuristic, not proof of fraud.
    """
    for brand in BRAND_NAMES:
        if brand in domain and domain != brand + ".com":
            return True
    return False


def analyze_email(email_text):
    """Calculate a risk score and return the label, score, and reasons."""
    score = 0
    reasons = []
    lower_text = email_text.lower()

    # Check for urgent or threatening language.
    if any(word in lower_text for word in URGENT_WORDS):
        score += 1
        reasons.append("Uses urgent or threatening language")

    # Check for requests for private information.
    if any(item in lower_text for item in SENSITIVE_REQUESTS):
        score += 3
        reasons.append("Requests sensitive information (password, OTP, or bank details)")

    # Check for links.
    links = extract_links(email_text)
    if links:
        score += 1
        reasons.append("Contains a link")

    # Check each link for additional warning signs.
    for link in links:
        domain = get_domain(link)

        if domain in SHORTENED_DOMAINS:
            score += 2
            reasons.append("Contains a shortened link: " + domain)

        if is_ip_address(domain):
            score += 3
            reasons.append("Link uses a raw IP address instead of a domain")

        if looks_like_brand_imitation(domain):
            score += 3
            reasons.append("Domain may imitate a known brand: " + domain)

    # Check for attachment-related wording.
    if "attachment" in lower_text or "attached" in lower_text or "open the attached" in lower_text:
        score += 1
        reasons.append("Mentions an attachment")

    # Avoid showing the same reason more than once.
    reasons = list(dict.fromkeys(reasons))

    if score >= 4:
        label = "High"
    elif score >= 2:
        label = "Medium"
    else:
        label = "Low"

    return score, label, reasons


def main():
    print("=" * 65)
    print("                 EMAIL RISK ANALYZER")
    print("=" * 65)

    for email in SAMPLE_EMAILS:
        score, label, reasons = analyze_email(email["text"])

        print("\n" + email["name"])
        print("Risk score:", score)
        print("Risk label:", label)

        if reasons:
            print("Reasons:")
            for reason in reasons:
                print(" -", reason)
        else:
            print("Reasons: No warning signs found by these simple rules.")

    print("\n" + "=" * 65)
    print("Note: This is a basic educational checker, not a guarantee that")
    print("an email is safe. Do not click suspicious links or share private data.")
    print("=" * 65)


if __name__ == "__main__":
    main()
