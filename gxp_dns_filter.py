import datetime
import os
import time
from collections import deque

BANNED_FILE = "banned_domains.txt"
LOG_FILE = "blocked_attempts.txt"

BANNED_EXTENSIONS = [".xyz", ".top", ".click", ".download", ".zip"]

RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW = 5

metrics = {
    "total_checked": 0,
    "allowed": 0,
    "blocked": 0,
    "rate_limited": 0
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
        print(f"⚠️  [RATE LIMIT] Too many requests. Cooling down for {wait}s...")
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

    print(f"\u2705 [ALLOWED] Access Granted: '{requested_url}'.")
    metrics["allowed"] += 1
    return True

def print_dashboard_summary():
    print("\n" + "=" * 45)
    print("      \U0001f4ca Gxpdns Session Dashboard Summary     ")
    print("=" * 45)
    print(f" Total URLs Scanned : {metrics['total_checked']}")
    print(f" Safe URLs Allowed  : {metrics['allowed']}")
    print(f" Threats Intercepted: {metrics['blocked']}")
    if metrics["rate_limited"]:
        print(f" Rate Limited       : {metrics['rate_limited']}")

    if metrics["total_checked"] > 0:
        block_rate = (metrics["blocked"] / metrics["total_checked"]) * 100
        print(f" Threat Mitigation  : {block_rate:.1f}% of traffic blocked")
    else:
        print(" Threat Mitigation  : 0% (No traffic evaluated)")
    print("=" * 45)

if __name__ == "__main__":
    print("=" * 45)
    print("      \U0001f6e1\ufe0f Gxpdns Internal Filter Active \U0001f6e1\ufe0f      ")
    print("=" * 45)

    banned_keywords = load_banned_strings()
    print(f"Loaded {len(banned_keywords)} security rules from {BANNED_FILE}.")
    print(f"Monitoring TLD extensions: {', '.join(BANNED_EXTENSIONS)}")
    print(f"Rate limit: {RATE_LIMIT_MAX} checks per {RATE_LIMIT_WINDOW}s")
    print("Type a URL to test it, or type 'exit' to quit.\n")

    while True:
        user_input = input("Enter URL to check: ").strip()

        if user_input.lower() == 'exit':
            print_dashboard_summary()
            print("\nShutting down Gxpdns filter. Stay safe!")
            break

        if not user_input:
            continue

        print("-" * 45)
        filter_url(user_input, banned_keywords)
        print("-" * 45)
