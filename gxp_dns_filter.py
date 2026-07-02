import datetime
import os

BANNED_FILE = "banned_domains.txt"
LOG_FILE = "blocked_attempts.txt"

def load_banned_strings():
    """Reads the banned keywords from an external file."""
    if not os.path.exists(BANNED_FILE):
        # Fallback if file doesn't exist yet
        return ["malware", "phishing-scam", "free-robux"]
        
    with open(BANNED_FILE, "r") as file:
        # Read lines, strip whitespace, and filter out empty lines
        return [line.strip().lower() for line in file if line.strip()]

def log_blocked_attempt(requested_url):
    """Appends details of a blocked request to a text log file."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a") as log:
        log.write(f"[{timestamp}] BLOCKED: {requested_url}\n")

def filter_url(requested_url, banned_list):
    """Parses and checks if the incoming URL contains any malicious strings."""
    clean_url = requested_url.lower().strip()
    
    if clean_url.startswith("https://"):
        clean_url = clean_url.split("https://")[1]
    elif clean_url.startswith("http://"):
        clean_url = clean_url.split("http://")[1]
        
    for banned in banned_list:
        if banned in clean_url:
            print(f"🛑 [ALERT] Access Denied: '{requested_url}' matches '{banned}'!")
            log_blocked_attempt(requested_url)
            return False
            
    print(f"✅ [ALLOWED] Access Granted: '{requested_url}'.")
    return True

if __name__ == "__main__":
    print("=" * 45)
    print("      🛡️ Gxpdns Internal Filter Active 🛡️      ")
    print("=" * 45)
    
    # Load rules from file
    banned_keywords = load_banned_strings()
    print(f"Loaded {len(banned_keywords)} security rules from {BANNED_FILE}.\n")
    print("Type a URL to test it, or type 'exit' to quit.\n")
    
    while True:
        # Accept live user input
        user_input = input("Enter URL to check: ").strip()
        
        # Check for exit command
        if user_input.lower() == 'exit':
            print("\nShutting down Gxpdns filter. Stay safe!")
            break
            
        # Skip empty inputs
        if not user_input:
            continue
            
        # Process the URL
        print("-" * 45)
        filter_url(user_input, banned_keywords)
        print("-" * 45)
