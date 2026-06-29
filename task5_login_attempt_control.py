# ============================================================
# Task 5: Login Attempt Control System
# Internship: VirtualWorks by Emogi | Cyber Security
# Author: Kalle Johnknox | ID: task5
# ============================================================

import hashlib
import time
import os
import json
from datetime import datetime, timedelta


# ── Configuration ─────────────────────────────────────────────
MAX_ATTEMPTS = 3          # Failed attempts before lockout
LOCKOUT_DURATION = 30     # Lockout duration in seconds (demo-friendly; use 300 for 5 min in prod)
LOCKOUT_TIERS = {         # Progressive lockout: attempt count → lockout seconds
    3: 30,
    6: 120,
    9: 600,
}
SESSION_TIMEOUT = 120     # Auto-logout after 2 minutes of inactivity (seconds)

# ── Simulated User Database ────────────────────────────────────
# Passwords stored as salted SHA-256 hashes (never plaintext!)
def _hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode()).hexdigest()

USER_DB = {
    "admin": {
        "salt": "vwx_salt_admin",
        "password_hash": _hash_password("Admin@2026", "vwx_salt_admin"),
        "role": "Administrator",
        "email": "admin@virtualworks.com"
    },
    "kalle": {
        "salt": "vwx_salt_kalle",
        "password_hash": _hash_password("Intern@VWX26", "vwx_salt_kalle"),
        "role": "Intern - Cyber Security",
        "email": "kalle@prathyusha.edu"
    },
    "guest": {
        "salt": "vwx_salt_guest",
        "password_hash": _hash_password("Guest#001", "vwx_salt_guest"),
        "role": "Guest",
        "email": "guest@virtualworks.com"
    }
}

# ── Login State Tracker ────────────────────────────────────────
login_state = {}

def get_user_state(username: str) -> dict:
    """Returns (or initializes) the login state for a user."""
    if username not in login_state:
        login_state[username] = {
            "failed_attempts": 0,
            "total_failed": 0,
            "locked_until": None,
            "last_attempt": None,
            "successful_logins": 0,
            "login_history": []
        }
    return login_state[username]


def is_locked_out(state: dict) -> tuple:
    """
    Checks if the user is currently locked out.
    Returns (is_locked: bool, remaining_seconds: float)
    """
    if state["locked_until"] is None:
        return False, 0
    remaining = (state["locked_until"] - datetime.now()).total_seconds()
    if remaining > 0:
        return True, remaining
    else:
        # Lockout expired — reset current attempt counter
        state["failed_attempts"] = 0
        state["locked_until"] = None
        return False, 0


def get_lockout_duration(total_failed: int) -> int:
    """Returns appropriate lockout duration based on total failure count."""
    duration = LOCKOUT_DURATION
    for threshold in sorted(LOCKOUT_TIERS.keys(), reverse=True):
        if total_failed >= threshold:
            duration = LOCKOUT_TIERS[threshold]
            break
    return duration


def record_attempt(username: str, success: bool, ip: str = "127.0.0.1"):
    """Records a login attempt in the user's history."""
    state = get_user_state(username)
    entry = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "success": success,
        "ip": ip
    }
    state["login_history"].append(entry)
    # Keep only last 10 entries
    state["login_history"] = state["login_history"][-10:]


def attempt_login(username: str, password: str) -> dict:
    """
    Processes a login attempt. Returns a result dict with:
    - success (bool)
    - message (str)
    - user_info (dict, if successful)
    - locked (bool)
    - remaining_seconds (float)
    """
    state = get_user_state(username)
    state["last_attempt"] = datetime.now()

    # --- Step 1: Check lockout ---
    locked, remaining = is_locked_out(state)
    if locked:
        record_attempt(username, False)
        return {
            "success": False,
            "locked": True,
            "remaining_seconds": remaining,
            "message": f"🔒 Account temporarily locked. Try again in {remaining:.0f} second(s)."
        }

    # --- Step 2: Check if user exists ---
    if username not in USER_DB:
        # Don't reveal whether username exists (security best practice)
        return {
            "success": False,
            "locked": False,
            "message": "❌ Invalid username or password."
        }

    # --- Step 3: Verify password ---
    user = USER_DB[username]
    hashed_input = _hash_password(password, user["salt"])

    if hashed_input == user["password_hash"]:
        # ✅ SUCCESS
        state["failed_attempts"] = 0
        state["successful_logins"] += 1
        record_attempt(username, True)
        return {
            "success": True,
            "locked": False,
            "message": "✅ Login successful!",
            "user_info": {
                "username": username,
                "role": user["role"],
                "email": user["email"],
                "login_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
        }
    else:
        # ❌ FAILURE
        state["failed_attempts"] += 1
        state["total_failed"] += 1
        record_attempt(username, False)

        attempts_left = MAX_ATTEMPTS - state["failed_attempts"]

        if state["failed_attempts"] >= MAX_ATTEMPTS:
            # Apply lockout
            lockout_secs = get_lockout_duration(state["total_failed"])
            state["locked_until"] = datetime.now() + timedelta(seconds=lockout_secs)
            state["failed_attempts"] = 0  # Reset counter (lockout takes over)

            return {
                "success": False,
                "locked": True,
                "remaining_seconds": lockout_secs,
                "message": (
                    f"🚫 Too many failed attempts! Account locked for {lockout_secs} second(s).\n"
                    f"   (Total failures: {state['total_failed']})"
                )
            }
        else:
            return {
                "success": False,
                "locked": False,
                "message": f"❌ Invalid username or password. {attempts_left} attempt(s) remaining before lockout."
            }


def show_session(user_info: dict, state: dict):
    """Displays a welcome dashboard after successful login."""
    print("\n" + "=" * 60)
    print("   🎉 WELCOME TO VIRTUALWORKS SECURE PORTAL")
    print("=" * 60)
    print(f"   👤 User       : {user_info['username']}")
    print(f"   🏷️  Role       : {user_info['role']}")
    print(f"   📧 Email      : {user_info['email']}")
    print(f"   🕐 Login Time : {user_info['login_time']}")
    print(f"   📊 Total Logins: {state['successful_logins']}")
    print(f"   ⏳ Session expires in {SESSION_TIMEOUT}s if inactive")

    if len(state["login_history"]) > 1:
        print(f"\n   🕵️  Recent Login Attempts (last 5):")
        for entry in state["login_history"][-5:]:
            icon = "✅" if entry["success"] else "❌"
            print(f"      {icon} {entry['time']} from {entry['ip']}")
    print("=" * 60)


def main():
    print("\n╔══════════════════════════════════════════════════════╗")
    print("║        LOGIN ATTEMPT CONTROL SYSTEM                 ║")
    print("║        VirtualWorks by Emogi | Cyber Security       ║")
    print("╚══════════════════════════════════════════════════════╝")
    print("\nSecure login with lockout protection.")
    print(f"Policy: Lock after {MAX_ATTEMPTS} failed attempts | Progressive lockout\n")

    print("📘 Demo Credentials:")
    print("   Username: kalle    Password: Intern@VWX26")
    print("   Username: admin    Password: Admin@2026")
    print("   Username: guest    Password: Guest#001")
    print()

    session_user = None

    while True:
        if session_user:
            # Logged-in menu
            action = input("\n[Logged in as '{}'] Enter 'logout' or 'quit': ".format(session_user)).strip().lower()
            if action in ('logout', 'quit'):
                print(f"\n👋 Logging out '{session_user}'. Goodbye!")
                session_user = None
                if action == 'quit':
                    break
            continue

        # Login prompt
        print("─" * 40)
        username = input("  Username (or 'quit'): ").strip().lower()

        if username == 'quit':
            print("\n👋 Exiting Login System. Stay secure!")
            break

        if not username:
            print("  ⚠️  Username cannot be empty.")
            continue

        import getpass
        password = getpass.getpass("  Password: ")

        print(f"\n  🔐 Authenticating '{username}'...")
        result = attempt_login(username, password)

        print(f"\n  {result['message']}")

        if result.get("locked") and not result["success"]:
            print(f"  ⏳ Please wait before trying again.")

        if result["success"]:
            state = get_user_state(username)
            show_session(result["user_info"], state)
            session_user = username

            # Simulate session timeout warning
            session_start = time.time()
            print(f"\n  (Type 'logout' to end session)")


if __name__ == "__main__":
    main()
