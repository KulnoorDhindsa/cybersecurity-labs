# log-analyzer
 
A Python script that parses SSH authentication logs and flags IP addresses that successfully log in after a burst of failed password attempts, a common sign of a successful brute-force attack.
 
> **Status:** Early prototype (v0.1). Tested only on a fictional log. Not suitable for production use. See [Known Limitations](#known-limitations).
 
## What It Detects
 
- **Failed logins per IP and per username**, counted over the whole file.
- **Suspicious IPs:** any IP with 3 or more failed attempts in total (no time window).
- **Successful brute-force logins:** a successful password login from an IP that had **20 or more failures within the preceding 10 minutes**. This is the main detection rule. Failures are tracked per IP in a sliding window, and the window resets after a successful login.
 
Both thresholds (`THRESHOLD = 20`, `WINDOW = 10 minutes`) are constants at the top of the script.
 
## Requirements
 
- Python 3.8+
- No third-party packages (standard library only: `re`, `collections`, `datetime`)
 
## Usage
 
1. Put your log file in the same directory as the script and name it `auth_log.txt`. The filename is currently hardcoded.
2. Run:
 
```bash
python log-analyzer.py
```
 
Expected log line format (standard Linux syslog, e.g. `/var/log/auth.log`):
 
```text
Dec  1 10:22:03 server sshd[1234]: Failed password for invalid user admin from 192.0.2.10 port 52814 ssh2
Dec  1 10:22:41 server sshd[1240]: Accepted password for alice from 192.0.2.10 port 52830 ssh2
```
 
## Example Output
 
```text
Failed login attempts by IP:
192.0.2.10: 24
198.51.100.7: 4
Total failed login attempts: 28
 
Suspicious IP Addresses (3+ total fails):
192.0.2.10: 24 failed attempts
198.51.100.7: 4 failed attempts
 
Failed login attempts by user:
admin: 14
root: 10
bob: 4
 
Successful Brute-Force Attacks (20+ fails within 10 mins before login):
[2026-12-01 10:22:41] IP 192.0.2.10 logged in as 'alice' after 24 failed attempts
```
 
*(Illustrative output. IPs are from reserved documentation ranges.)*
 
## How It Works
 
1. Reads the log line by line, so large files don't need to fit in memory.
2. A compiled regex extracts the timestamp, status (`Failed` or `Accepted`), username and source IP from password-auth lines. All other lines are skipped.
3. Syslog timestamps have no year, so the script assumes the current year and increments it when the month wraps from December to January.
4. For each IP, a `deque` stores timestamps of recent failures. Entries older than 10 minutes are evicted on each new line.
5. On a successful login, if the IP's window holds 20 or more failures, the login is recorded as a suspected brute-force success. The window is then cleared.
 
## Sample Data
 
`auth_log.txt` is **fictional**: hand-written entries using reserved documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`). It contains no data from real systems.
 
## Known Limitations
 
Found through code review. These are not yet fixed:
 
- **Silent parsing gaps:** lines that don't match the regex are dropped without any warning. This includes usernames containing characters outside `[a-zA-Z0-9_-]` (e.g. `john.doe`), IPv6 addresses, and key-based logins (`Accepted publickey`).
- **Single-source detection only:** failures are tracked per IP. Distributed attacks (many IPs, few attempts each) and slow attacks (under 20 attempts per 10 minutes) are not detected.
- **A success after 19 failures is not flagged.** The threshold is a hard cutoff.
- **The "3+ total fails" list has no time window**, so it will include ordinary typos spread over weeks.
- **Assumes chronological input.** Unsorted or concatenated rotated logs can break the window logic.
- **Year is guessed** from the current date, so logs from a previous year may get wrong timestamps. A `Feb 29` entry can crash the script in non-leap years.
- **Crashes on non-UTF-8 bytes** (the file is opened without an error handler).
- **Input filename is hardcoded** and the script is not structured into functions, so it isn't unit-tested.
- **Tested only on fictional data**, never on real server logs.
 
## Roadmap
 
- [ ] Accept the log path as a command-line argument (`argparse`) and read from stdin
- [ ] Count and report lines that mention `sshd` but fail to match the regex
- [ ] Open files with `errors="replace"`
- [ ] Support dotted usernames, IPv6 and `Accepted publickey`
- [ ] Add a distinct-users-per-IP check (password spraying)
- [ ] Refactor into functions and add tests
- [ ] Validate on real logs (sanitized before publishing)
 
## Disclaimer
 
For learning and educational use. Do not rely on it as your only defense. For live protection, use established tools such as `fail2ban` or a SIEM.
 