# Gxpdns Internal URL Filter

A lightweight python script that acts as an internal network filter to catch and block malicious traffic before it hits your network.

## What it does

This tool simulates a real time network firewall. It reads incoming address requests and compares them against a database of banned text strings. If a match is found it blocks the request immediately and logs the incident.

## Project Structure

* `gxp_dns_filter.py` - main python script containing the logic
* `banned_domains.txt` - file to store banned keywords (one per line)
* `blocked_attempts.txt` - automatically generated log file that records all blocked requests

## Core Features

* Clean string manipulation to normalize URLs and strip out web protocols
* External rule management so you can update blocklists without touching code
* Persistent logging with automated timestamps for security audits
* Interactive terminal mode for live testing and demonstrations
* Phishing protection - detects URLs with multiple phishing indicators (login, bank, paypal, verify, etc.)
* Rate limiting - prevents abuse with configurable request limits
* Visitor analytics panel - view real-time traffic stats during a session

## How to use it - Step by Step

### Step 1: Prepare banned keywords

Create a file named `banned_domains.txt` in the same directory and add malicious keywords line by line:

```
malware
phishing-scam
free-robux
```

If this file doesn't exist, the script uses built-in defaults.

### Step 2: Run the script

Open a terminal in the project directory and run:

```bash
python3 gxp_dns_filter.py
```

### Step 3: Test URLs

Type any URL to check if it's safe or malicious:

```
Enter URL to check: http://safe-site.com
Enter URL to check: http://malware-distribution.com
```

### Step 4: View the analytics panel

During the session, type `panel` or `stats` to see a detailed visitor dashboard:

```
Enter URL to check: panel
```

The panel shows:
- Total visitors (URLs scanned)
- Allowed vs blocked traffic
- Phishing sites blocked
- Rate limited requests
- Visual bar charts for traffic breakdown
- Block rate and allow rate percentages

### Step 5: Exit

Type `exit` to quit. The dashboard summary will be displayed automatically.

```bash
Enter URL to check: exit
```
