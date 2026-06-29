# ============================================================
# Task 3: Email Risk Analyzer
# Internship: VirtualWorks by Emogi | Cyber Security
# Author: Kalle Johnknox | ID: task3
# ============================================================

import re


# ── Suspicious Pattern Definitions ──────────────────────────

URGENCY_PHRASES = [
    r'\burgent\b', r'\bimmediately\b', r'\bact now\b', r'\baction required\b',
    r'\bimportant notice\b', r'\byour account (will be|has been) (suspended|deactivated|locked)',
    r'\bverify (now|immediately|your account)\b', r'\blimited time\b', r'\bexpires? (today|soon|in \d+ hours?)\b',
    r'\bdo not ignore\b', r'\byou must respond\b', r'\bfinal (warning|notice|reminder)\b',
    r'\bwithin \d+ (hours?|days?)\b', r'\bfailure to (respond|act|verify)\b',
]

SENSITIVE_DATA_PHRASES = [
    r'\bsocial security\b', r'\bssn\b', r'\bpassword\b', r'\bpin\b',
    r'\bcredit card\b', r'\bdebit card\b', r'\bbank (account|details|number)\b',
    r'\bdate of birth\b', r'\bmother\'?s maiden name\b', r'\bsecurity question\b',
    r'\bconfirm (your|account) (details|information|password)\b',
    r'\benter (your|account) (credentials?|password|details)\b',
    r'\bprovide (your|personal|sensitive) (information|details|data)\b',
    r'\bverify (your identity|your account|your details)\b',
]

PHISHING_PHRASES = [
    r'\bclick (here|below|the link)\b',
    r'\byou (have|\'ve) won\b', r'\bcongratulations\b', r'\bprize\b',
    r'\bfree (gift|money|iphone|reward)\b',
    r'\bunsubscribe\b.{0,40}(below|here|link)',
    r'\bdear (customer|user|account holder|sir|madam)\b',
    r'\bwe noticed (unusual|suspicious) (activity|login|access)\b',
    r'\byour (account|information) needs? (to be )?(updated|verified|confirmed)\b',
    r'\bthis is (not )?a (scam|spam|phishing)\b',
    r'\bsecure (your account|your details) (now|immediately)\b',
    r'\bnigerian?\b.{0,40}(prince|million|transfer)',
    r'\bwire transfer\b', r'\bmoney transfer\b',
    r'\blottery\b', r'\binheritance\b',
]

SUSPICIOUS_LINK_PATTERNS = [
    r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',  # Raw IP links
    r'https?://[^\s]*\.(tk|ml|ga|cf|gq|xyz|top|click|link|work|date|loan)(/|\s|$)',  # Suspicious TLDs
    r'https?://[^\s]*(login|signin|verify|update|secure|account|banking)[^\s]*',  # Phishing keywords in URL
    r'bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly',  # URL shorteners
    r'https?://[^\s]*@[^\s]*',  # URL with @ symbol (credential bypass)
]

SPOOFED_SENDER_PATTERNS = [
    r'(paypal|amazon|google|microsoft|apple|netflix|bank|irs|support).*@(?!paypal\.com|amazon\.com|google\.com|microsoft\.com|apple\.com|netflix\.com)',
]


def analyze_email(subject, sender, body):
    """
    Analyzes email content for risk indicators.
    Returns risk_level, score, findings.
    """
    findings = []
    score = 0
    full_text = f"{subject} {body}".lower()

    # --- Check 1: Urgency/Pressure Tactics ---
    urgency_hits = []
    for pattern in URGENCY_PHRASES:
        matches = re.findall(pattern, full_text, re.IGNORECASE)
        if matches:
            urgency_hits.extend(matches)
    if urgency_hits:
        score += 2 * len(urgency_hits)
        findings.append({
            "category": "🚨 Urgency / Pressure Tactics",
            "detail": f"Detected {len(urgency_hits)} urgency phrase(s). Attackers create urgency to rush victims.",
            "examples": list(set(urgency_hits))[:3]
        })

    # --- Check 2: Requests for Sensitive Data ---
    sensitive_hits = []
    for pattern in SENSITIVE_DATA_PHRASES:
        matches = re.findall(pattern, full_text, re.IGNORECASE)
        if matches:
            sensitive_hits.extend(matches)
    if sensitive_hits:
        score += 3 * len(sensitive_hits)
        findings.append({
            "category": "🔐 Sensitive Data Request",
            "detail": f"Email asks for sensitive information ({len(sensitive_hits)} instance(s)). Legitimate orgs rarely request credentials via email.",
            "examples": list(set(str(h) for h in sensitive_hits))[:3]
        })

    # --- Check 3: Phishing Keywords ---
    phish_hits = []
    for pattern in PHISHING_PHRASES:
        matches = re.findall(pattern, full_text, re.IGNORECASE)
        if matches:
            phish_hits.extend(matches)
    if phish_hits:
        score += 2 * len(phish_hits)
        findings.append({
            "category": "🎣 Phishing Language",
            "detail": f"Found {len(phish_hits)} phishing-style phrase(s). Common in social engineering attacks.",
            "examples": list(set(str(h) for h in phish_hits))[:3]
        })

    # --- Check 4: Suspicious Links ---
    link_hits = []
    for pattern in SUSPICIOUS_LINK_PATTERNS:
        matches = re.findall(pattern, full_text, re.IGNORECASE)
        if matches:
            link_hits.extend(matches)
    if link_hits:
        score += 4 * len(link_hits)
        findings.append({
            "category": "🔗 Suspicious URL/Link",
            "detail": f"Found {len(link_hits)} suspicious link(s). May redirect to fake sites or download malware.",
            "examples": list(set(link_hits))[:3]
        })

    # --- Check 5: Spoofed Sender ---
    spoof_hits = []
    for pattern in SPOOFED_SENDER_PATTERNS:
        matches = re.findall(pattern, sender, re.IGNORECASE)
        if matches:
            spoof_hits.extend(matches)
    if spoof_hits:
        score += 5
        findings.append({
            "category": "📧 Spoofed Sender Address",
            "detail": "Sender appears to impersonate a trusted brand. Check the actual domain carefully.",
            "examples": [sender]
        })

    # --- Classify Risk ---
    if score == 0:
        risk_level = "🟢 SAFE"
        verdict = "No suspicious patterns detected. This email appears safe."
    elif score <= 5:
        risk_level = "🟡 LOW RISK"
        verdict = "Minor suspicious elements found. Proceed with caution."
    elif score <= 15:
        risk_level = "🟠 MEDIUM RISK"
        verdict = "Several suspicious patterns detected. Do NOT click links or provide information."
    elif score <= 30:
        risk_level = "🔴 HIGH RISK"
        verdict = "This email shows strong signs of phishing or fraud. Avoid all interaction."
    else:
        risk_level = "🚫 CRITICAL — PHISHING DETECTED"
        verdict = "Extremely high risk. This is almost certainly a malicious email. Delete immediately and report to IT."

    return risk_level, score, findings, verdict


def display_analysis(subject, sender, body):
    risk_level, score, findings, verdict = analyze_email(subject, sender, body)

    print("\n" + "=" * 60)
    print("        EMAIL RISK ANALYSIS REPORT")
    print("        VirtualWorks by Emogi | task3")
    print("=" * 60)
    print(f"  📧 From    : {sender}")
    print(f"  📌 Subject : {subject}")
    print(f"  🔢 Risk Score  : {score}")
    print(f"  ⚠️  Risk Level  : {risk_level}")
    print(f"\n  📋 Verdict: {verdict}")

    if findings:
        print("\n  🔍 Suspicious Findings:")
        print("  " + "-" * 56)
        for i, f in enumerate(findings, 1):
            print(f"\n  [{i}] {f['category']}")
            print(f"      {f['detail']}")
            if f['examples']:
                print(f"      Examples: {', '.join(str(e) for e in f['examples'])}")
    else:
        print("\n  ✅ No suspicious patterns found in the email content.")

    print("\n" + "=" * 60)
    print("  ⚠️  SAFETY TIPS:")
    print("  • Never click links in unexpected emails.")
    print("  • Verify sender domain carefully (not just the name).")
    print("  • Legit companies never ask for passwords via email.")
    print("  • When in doubt, contact the company directly.")
    print("=" * 60)


def main():
    print("\n╔══════════════════════════════════════════════════════╗")
    print("║        EMAIL RISK ANALYZER                          ║")
    print("║        VirtualWorks by Emogi | Cyber Security       ║")
    print("╚══════════════════════════════════════════════════════╝")
    print("\nThis tool scans email content for phishing and fraud indicators.")
    print("Type 'quit' as subject to exit.\n")

    # Demo test emails
    demo_emails = [
        {
            "sender": "support@paypal-secure-login.tk",
            "subject": "URGENT: Your PayPal account will be suspended",
            "body": "Dear customer, we noticed unusual activity on your account. "
                    "You must verify your account immediately or it will be deactivated within 24 hours. "
                    "Click here to confirm your details: http://192.168.1.1/paypal/login "
                    "Please provide your password and bank account number to restore access."
        },
        {
            "sender": "hr@yourcompany.com",
            "subject": "Team meeting tomorrow at 10 AM",
            "body": "Hi team, please join the weekly standup meeting tomorrow at 10 AM in conference room B. "
                    "Agenda: project updates and Q3 planning. See you there!"
        }
    ]

    print("Would you like to run a DEMO first? (yes/no)")
    demo_choice = input("> ").strip().lower()

    if demo_choice in ('yes', 'y'):
        for i, email in enumerate(demo_emails, 1):
            print(f"\n{'='*60}")
            print(f"  DEMO EMAIL {i}")
            display_analysis(email["subject"], email["sender"], email["body"])
        print("\n--- End of Demo ---\n")

    while True:
        print("\nEnter email details to analyze (or 'quit' to exit):")
        subject = input("  Subject  : ").strip()

        if subject.lower() == 'quit':
            print("\n👋 Exiting Email Risk Analyzer. Stay safe online!")
            break

        sender = input("  From     : ").strip()
        print("  Body (press Enter twice when done):")

        body_lines = []
        while True:
            line = input("  > ")
            if line == "":
                if body_lines:
                    break
            else:
                body_lines.append(line)
        body = " ".join(body_lines)

        display_analysis(subject, sender, body)

        again = input("\nAnalyze another email? (yes/no): ").strip().lower()
        if again not in ('yes', 'y'):
            print("\n👋 Goodbye! Always think before you click.")
            break


if __name__ == "__main__":
    main()
