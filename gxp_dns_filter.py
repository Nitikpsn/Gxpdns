import datetime
import os
import time
from collections import deque

BANNED_FILE = "banned_domains.txt"
LOG_FILE = "blocked_attempts.txt"

BANNED_EXTENSIONS = [".xyz", ".top", ".click", ".download", ".zip"]

RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW = 5

PHISHING_KEYWORDS = [
    "login", "signin", "verify", "account", "secure",
    "bank", "paypal", "password", "credit", "refund",
    "update-billing", "confirm-identity", "unlock-account",
    "apple-id", "microsoft", "support", "recovery",
    "2fa", "two-factor", "authenticator", "wallet",
    "reset-password", "billing", "invoice", "payment",
    "alert", "suspicious", "limited", "restricted"
]

metrics = {
    "total_checked": 0,
    "allowed": 0,
    "blocked": 0,
    "rate_limited": 0,
    "phishing_blocked": 0
}

_request_timestamps = deque()

def load_banned_strings():
    if not os.path.exists(BANNED_FILE):
        return ["malware", "phishing-scam", "free-robux"]
    with open(BANNED_FILE, "r") as file:
        return [line.strip().lower() for line in file if line.strip()]

def log_blocked_attempt(requested_url, reason):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a") as log:
        log.write(f"[{timestamp}] BLOCKED: {requested_url} (Reason: {reason})\n")

def _check_rate_limit():
    now = time.time()
    while _request_timestamps and _request_timestamps[0] < now - RATE_LIMIT_WINDOW:
        _request_timestamps.popleft()
    if len(_request_timestamps) >= RATE_LIMIT_MAX:
        metrics["rate_limited"] += 1
        wait = int(_request_timestamps[0] + RATE_LIMIT_WINDOW - now) + 1
        print(f"[RATE LIMIT] Too many requests. Cooling down for {wait}s...")
        time.sleep(wait)
        return _check_rate_limit()
    _request_timestamps.append(now)

def filter_url(requested_url, banned_list):
    _check_rate_limit()

    metrics["total_checked"] += 1
    clean_url = requested_url.lower().strip()

    if clean_url.startswith("https://"):
        clean_url = clean_url.split("https://")[1]
    elif clean_url.startswith("http://"):
        clean_url = clean_url.split("http://")[1]

    base_domain = clean_url.split("/")[0]

    for ext in BANNED_EXTENSIONS:
        if base_domain.endswith(ext):
            print(f"\U0001f6d1 [ALERT] Access Denied: '{requested_url}' uses a banned TLD extension '{ext}'!")
            log_blocked_attempt(requested_url, f"Banned TLD {ext}")
            metrics["blocked"] += 1
            return False

    for banned in banned_list:
        if banned in clean_url:
            print(f"\U0001f6d1 [ALERT] Access Denied: '{requested_url}' matches keyword '{banned}'!")
            log_blocked_attempt(requested_url, f"Keyword match: {banned}")
            metrics["blocked"] += 1
            return False

    phishing_score = 0
    for word in PHISHING_KEYWORDS:
        if word in clean_url:
            phishing_score += 1
    if phishing_score >= 2:
        print(f"[PHISHING] Blocked '{requested_url}' - detected {phishing_score} phishing indicators!")
        log_blocked_attempt(requested_url, f"Phishing (score: {phishing_score})")
        metrics["blocked"] += 1
        metrics["phishing_blocked"] += 1
        return False

    print(f"\u2705 [ALLOWED] Access Granted: '{requested_url}'.")
    metrics["allowed"] += 1
    return True

def _count_log_entries():
    if not os.path.exists(LOG_FILE):
        return 0
    with open(LOG_FILE, "r") as f:
        return sum(1 for line in f if line.strip())

def _bar(value, max_val, width=20):
    if max_val == 0:
        return "░" * width
    filled = int((value / max_val) * width)
    return "█" * filled + "░" * (width - filled)

def print_dashboard_summary():
    from datetime import datetime as dt

    log_count = _count_log_entries()
    session_visitors = metrics["total_checked"]
    peak = max(metrics["allowed"], metrics["blocked"], metrics["rate_limited"], 1)

    print("\n" + "╔" + "═" * 48 + "╗")
    print("║         Gxpdns Visitor Analytics Panel          ║")
    print("╠" + "═" * 48 + "╣")
    print(f"║  [i] Total Visitors (URLs Scanned)  : {metrics['total_checked']:<5}              ║")
    print(f"║  [*] Allowed Visitors               : {metrics['allowed']:<5}              ║")
    print(f"║  [X] Blocked Visitors               : {metrics['blocked']:<5}              ║")
    print(f"║  [~] Phishing Sites Blocked         : {metrics['phishing_blocked']:<5}              ║")
    print(f"║  [!] Rate Limited                   : {metrics['rate_limited']:<5}              ║")
    print(f"║  [#] Log Entries (blocked_attempts) : {log_count:<5}              ║")
    print("╠" + "═" * 48 + "╣")
    print("║  Traffic Breakdown:                                  ║")
    print(f"║  Allowed  {_bar(metrics['allowed'], peak)}  {metrics['allowed']}               ║")
    print(f"║  Blocked  {_bar(metrics['blocked'], peak)}  {metrics['blocked']}               ║")
    print(f"║  Phish~   {_bar(metrics['phishing_blocked'], peak)}  {metrics['phishing_blocked']}               ║")
    print(f"║  Limited  {_bar(metrics['rate_limited'], peak)}  {metrics['rate_limited']}               ║")
    print("╠" + "═" * 48 + "╣")

    if metrics["total_checked"] > 0:
        block_rate = (metrics["blocked"] / metrics["total_checked"]) * 100
        allow_rate = (metrics["allowed"] / metrics["total_checked"]) * 100
        phish_rate = (metrics["phishing_blocked"] / metrics["total_checked"]) * 100
        print(f"║  Block Rate  : {block_rate:>6.1f}%                                  ║")
        print(f"║  Allow Rate  : {allow_rate:>6.1f}%                                  ║")
        print(f"║  Phish Rate  : {phish_rate:>6.1f}%                                  ║")
    else:
        print(f"║  Block Rate  :   0.0%                                  ║")
        print(f"║  Allow Rate  :   0.0%                                  ║")
        print(f"║  Phish Rate  :   0.0%                                  ║")

    print(f"║  Report generated: {dt.now().strftime('%Y-%m-%d %H:%M:%S')}             ║")
    print("╚" + "═" * 48 + "╝")

if __name__ == "__main__":
    print("=" * 45)
    print("       Gxpdns Internal Filter Active       ")
    print("=" * 45)

    banned_keywords = load_banned_strings()
    print(f"Loaded {len(banned_keywords)} security rules from {BANNED_FILE}.")
    print(f"Monitoring TLD extensions: {', '.join(BANNED_EXTENSIONS)}")
    print(f"Phishing protection active - scanning for {len(PHISHING_KEYWORDS)} phishing indicators")
    print(f"Rate limit: {RATE_LIMIT_MAX} checks per {RATE_LIMIT_WINDOW}s")
    print("Type a URL to test it, or type 'exit' to quit.\n")

    while True:
        user_input = input("Enter URL to check: ").strip()

        cmd = user_input.lower()

        if cmd == 'exit':
            print_dashboard_summary()
            print("\nShutting down Gxpdns filter. Stay safe!")
            break

        if cmd == 'panel' or cmd == 'stats':
            print_dashboard_summary()
            continue

        if not user_input:
            continue

        print("-" * 45)
        filter_url(user_input, banned_keywords)
        print("-" * 45)
