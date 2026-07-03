import datetime
import os

BANNED_FILE = "banned_domains.txt"
LOG_FILE = "blocked_attempts.txt"

# Global dictionary to track live metrics
metrics = {
    "total_checked": 0,
    "allowed": 0,
    "blocked": 0
}

def load_banned_strings():
    """Reads the banned keywords from an external file."""
    if not os.path.exists(BANNED_FILE):
        return ["malware", "phishing-scam", "free-robux"]
        
    with open(BANNED_FILE, "r") as file:
        return [line.strip().lower() for line in file if line.strip()]

def log_blocked_attempt(requested_url):
    """Appends details of a blocked request to a text log file."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a") as log:
        log.write(f"[{timestamp}] BLOCKED: {requested_url}\n")

def filter_url(requested_url, banned_list):
    """Parses and checks if the incoming URL contains any malicious strings."""
    metrics["total_checked"] += 1
    clean_url = requested_url.lower().strip()
    
    if clean_url.startswith("https://"):
        clean_url = clean_url.split("https://")[1]
    elif clean_url.startswith("http://"):
        clean_url = clean_url.split("http://")[1]
        
    for banned in banned_list:
        if banned in clean_url:
            print(f"🛑 [ALERT] Access Denied: '{requested_url}' matches '{banned}'!")
            log_blocked_attempt(requested_url)
            metrics["blocked"] += 1
            return False
            
    print(f"✅ [ALLOWED] Access Granted: '{requested_url}'.")
    metrics["allowed"] += 1
    return True

def print_dashboard_summary():
    """Prints the final session performance metrics."""
    print("\n" + "=" * 45)
    print("      📊 Gxpdns Session Dashboard Summary     ")
    print("=" * 45)
    print(f" Total URLs Scanned : {metrics['total_checked']}")
    print(f" Safe URLs Allowed  : {metrics['allowed']}")
    print(f" Threats Intercepted: {metrics['blocked']}")
    
    # Calculate block rate percentage safely
    if metrics["total_checked"] > 0:
        block_rate = (metrics["blocked"] / metrics["total_checked"]) * 100
        print(f" Threat Mitigation  : {block_rate:.1f}% of traffic blocked")
    else:
        print(" Threat Mitigation  : 0% (No traffic evaluated)")
    print("=" * 45)

if __name__ == "__main__":
    print("=" * 45)
    print("      🛡️ Gxpdns Internal Filter Active 🛡️      ")
    print("=" * 45)
    
    banned_keywords = load_banned_strings()
    print(f"Loaded {len(banned_keywords)} security rules from {BANNED_FILE}.\n")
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