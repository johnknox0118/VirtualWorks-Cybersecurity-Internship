# ============================================================
# Task 1: Password Strength Checker
# Internship: VirtualWorks by Emogi | Cyber Security
# Author: Kalle Johnknox | ID: task1
# ============================================================

import re
import string


def check_password_strength(password):
    """
    Evaluates password strength based on multiple security criteria.
    Returns a score, strength label, and detailed feedback.
    """
    score = 0
    feedback = []
    passed = []

    # --- Check 1: Length ---
    length = len(password)
    if length < 6:
        feedback.append("❌ Too short — use at least 8 characters (you have {}).".format(length))
    elif length < 8:
        feedback.append("⚠️  Minimum length met (6-7 chars) — aim for 12+ for better security.")
        score += 1
    elif length < 12:
        passed.append("✅ Good length ({} characters).".format(length))
        score += 2
    else:
        passed.append("✅ Excellent length ({} characters).".format(length))
        score += 3

    # --- Check 2: Uppercase Letters ---
    if re.search(r'[A-Z]', password):
        passed.append("✅ Contains uppercase letters.")
        score += 1
    else:
        feedback.append("❌ Add at least one uppercase letter (A-Z).")

    # --- Check 3: Lowercase Letters ---
    if re.search(r'[a-z]', password):
        passed.append("✅ Contains lowercase letters.")
        score += 1
    else:
        feedback.append("❌ Add at least one lowercase letter (a-z).")

    # --- Check 4: Numbers ---
    if re.search(r'[0-9]', password):
        passed.append("✅ Contains numbers.")
        score += 1
    else:
        feedback.append("❌ Add at least one number (0-9).")

    # --- Check 5: Special Characters ---
    special_chars = string.punctuation
    if re.search(r'[!@#$%^&*(),.?":{}|<>_\-\[\]/\\+=~`\';&]', password):
        passed.append("✅ Contains special characters.")
        score += 2
    else:
        feedback.append("❌ Add at least one special character (e.g., @, #, $, !, %).")

    # --- Check 6: No Common Patterns ---
    common_patterns = [
        "password", "123456", "qwerty", "abc123", "admin",
        "letmein", "welcome", "monkey", "dragon", "master"
    ]
    if any(pattern in password.lower() for pattern in common_patterns):
        feedback.append("❌ Avoid common words like 'password', '123456', 'admin', etc.")
        score -= 2
    else:
        passed.append("✅ No common weak patterns detected.")

    # --- Check 7: No Repeated Characters ---
    if re.search(r'(.)\1{2,}', password):  # 3+ consecutive same chars
        feedback.append("⚠️  Avoid repeating the same character 3+ times in a row (e.g., 'aaa').")
        score -= 1
    else:
        passed.append("✅ No excessive character repetition.")

    # --- Classify Strength ---
    score = max(0, score)  # clamp to 0
    if score <= 2:
        strength = "🔴 VERY WEAK"
    elif score <= 4:
        strength = "🟠 WEAK"
    elif score <= 6:
        strength = "🟡 MODERATE"
    elif score <= 8:
        strength = "🟢 STRONG"
    else:
        strength = "🔵 VERY STRONG"

    return score, strength, passed, feedback


def display_result(password):
    print("\n" + "=" * 55)
    print("        PASSWORD STRENGTH CHECKER")
    print("        VirtualWorks Internship | task1")
    print("=" * 55)

    # Mask password for display
    masked = password[0] + "*" * (len(password) - 2) + password[-1] if len(password) > 2 else "***"
    print(f"\n🔑 Password: {masked}  (length: {len(password)})")

    score, strength, passed, feedback = check_password_strength(password)

    print(f"\n📊 Strength Score : {score}/10")
    print(f"📋 Strength Level : {strength}")

    if passed:
        print("\n✔️  What's Good:")
        for p in passed:
            print(f"   {p}")

    if feedback:
        print("\n⚠️  Suggestions to Improve:")
        for f in feedback:
            print(f"   {f}")

    print("\n" + "=" * 55)


def main():
    print("\n╔══════════════════════════════════════════════════════╗")
    print("║        PASSWORD STRENGTH CHECKER                    ║")
    print("║        VirtualWorks by Emogi | Cyber Security       ║")
    print("╚══════════════════════════════════════════════════════╝")
    print("\nThis tool evaluates how secure your password is.")
    print("Type 'quit' to exit.\n")

    while True:
        password = input("Enter a password to check: ").strip()

        if password.lower() == 'quit':
            print("\n👋 Exiting Password Strength Checker. Stay secure!")
            break

        if not password:
            print("⚠️  Please enter a password.\n")
            continue

        display_result(password)

        again = input("\nCheck another password? (yes/no): ").strip().lower()
        if again not in ('yes', 'y'):
            print("\n👋 Goodbye! Remember: strong passwords = strong security.")
            break
        print()


if __name__ == "__main__":
    main()
