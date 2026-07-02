# Gxpdns Internal URL Filter

A lightweight python script that acts as an internal network filter to catch and block malicious traffic before it hits your network. Perfect for cybersecurity tracks at hackathons.

## What it does

This tool simulates a real time network firewall. It reads incoming address requests and compares them against a database of banned text strings. If a match is found it blocks the request immediately and logs the incident.

## Project Structure

* gxp_dns_filter.py is the main python script containing the logic
* banned_domains.txt is the external file to store banned keywords
* blocked_attempts.txt is the automatically generated text file that logs blocks

## Core Features

* Clean string manipulation to normalize URLs and strip out web protocols
* External rule management so you can update blocklists without touching code
* Persistent logging with automated timestamps for security audits
* Interactive terminal mode for live testing and demonstrations

## How to use it

Create a file named banned_domains.txt and add malicious keywords line by line.

Run the script in your terminal using python3

```bash
python3 gxp_dns_filter.py