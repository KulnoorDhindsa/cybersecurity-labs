# log-analyzer
 
A Python script that parses SSH authentication logs and flags IP addresses that successfully log in after a burst of failed password attempts, a common sign of a successful brute-force attack.
 
This is a learning project. It exists to practice log analysis, handling untrusted input, and writing clear Python. It is not a production tool.
 
> **Status:** Work in progress. Tested only on fictional logs. See [Known Limitations](#known-limitations).
 
## What It Detects
 
**Main rule:** a successful password login from an IP that had **20 or more failed password attempts within the preceding 10 minutes**. Failures are tracked per IP in a sliding window, and the window is cleared after any successful login from that IP.
 
The report also shows:
 
- the IPs with the most failed logins
- the usernames most often targeted
- how many lines were read, parsed and skipped, and the time range covered
 
Both rule values (`THRESHOLD = 20`, `WINDOW = 10 minutes`) are constants at the top of the script. The report prints them from those constants, so the rule text can't drift out of sync with the code.
 
## Why This Rule
 
A raw count of failed logins can't separate a user who mistyped a password three times from an attacker. What matters is what happens *next*. A burst of failures followed by a success from the same IP means the guessing may have worked. The time window keeps old, unrelated failures from adding up, and per-IP tracking keeps one attacker's failures from being mixed with another's.
 
## Requirements
 
- Python 3 (standard library only: `re`, `collections`, `datetime`)
 
## Usage
 
1. Put your log in the same directory as the script and name it `auth_log.txt`. The filename is currently hardcoded.
2. Run:
 
```bash
python log-analyzer.py
```
 
Expected line format (standard Linux syslog, e.g. `/var/log/auth.log`):
 
```text
Dec  1 10:22:03 server sshd[1234]: Failed password for invalid user admin from 192.0.2.10 port 52814 ssh2
Dec  1 10:22:41 server sshd[1240]: Accepted password for alice from 192.0.2.10 port 52830 ssh2
```
 
## Example Output
 
Real output from the 50-line test log (see [Test Data](#test-data)):
 
```text
SSH AUTH LOG ANALYSIS
Source: auth_log.txt | Period: 2026-12-31 23:58 to 2027-01-01 11:30
Lines read: 50 | Parsed: 47 | Skipped: 3
Rules: >=20 failures within 10 min before a successful login
 
FINDINGS
[HIGH] Login after 20 failures: 203.0.113.50 as 'admin' at 2027-01-01 03:05:00
 
TOP SOURCES BY FAILURES (top 10)
IP                  Failures
203.0.113.50              20
198.51.100.99             19
198.51.100.5               2
192.0.2.50                 1
192.0.2.77                 1
192.0.2.88                 1
 
TOP TARGETED USERNAMES (top 10)
Username            Failures
'ubuntu'                  19
'admin'                   10
'root'                    10
'deploy'                   2
'john.doe'                 1
'=1+1'                     1
'oracle'                   1
```
 
The years in the output depend on when you run it. Syslog has no year, so the script assumes the current year and moves to the next one when the log passes from December to January.
 
The header states its scope on purpose. "No findings" is only meaningful next to how much of the log was actually understood.
 
## How It Works
 
1. Reads the log line by line, so large files don't need to fit in memory.
2. A compiled regex extracts the timestamp, status (`Failed` or `Accepted`), username and source IP from password-authentication lines. Every other line is skipped and counted.
3. Timestamps are parsed with an assumed year. If a timestamp is more than 180 days earlier than the previous one, the script assumes the year rolled over.
4. For each IP, a `deque` holds the timestamps of recent failures. Entries older than 10 minutes are removed whenever a new line for that IP is processed.
5. On a successful login, if that IP's window holds 20 or more failures, the login is recorded as a finding. The window is then cleared.
6. The report is printed: scope header, findings, then the two ranked tables.
 
## Security Notes
 
Every field in a log line is input from the outside world. A log records what someone else sent to your server, so treat what you parse as hostile until you've checked it.
 
**What the script does about it**
 
- **The username is attacker-controlled.** An attacker chooses it simply by trying to log in with it. The username pattern is `\S+`, which captures any run of non-whitespace characters. That keeps legitimate names like `john.doe` from being silently dropped, but it also admits strings like `=1+1` or text containing terminal escape characters. The test log includes `=1+1` for this reason.
- **Usernames are printed with `repr()`** (the `!r` in the report code), so control and escape characters appear as visible text instead of being interpreted by the terminal.
- **Input is never executed or interpolated.** Log fields are only counted, compared and printed. They are not passed to `eval`, `exec`, a shell, or a database query. Injection needs a place where data gets interpreted as instructions, and this script has none.
- **Dates are validated** by `datetime.strptime`, which rejects malformed timestamps. The IP pattern accepts only digits and dots, so it can't smuggle other characters into the output.
 
**What it does not do yet**
 
- The IP is matched by shape only. A value like `999.1.1.1` would be accepted. Planned fix: capture loosely, then validate with Python's `ipaddress` module.
- There is no length limit on usernames.
- The file is opened without an error handler, so invalid UTF-8 bytes (which attackers can put in usernames) can crash the script.
- If you add an export or automation feature, the same data becomes dangerous in new places:
  - **CSV or spreadsheet export:** a username starting with `=`, `+`, `-` or `@` can run as a formula. Prefix such cells with `'` when exporting.
  - **HTML reports:** escape output to prevent script injection.
  - **Auto-blocking or other commands:** never build shell commands from log fields.
 
**The principle:** validate on the way in, and escape for the specific destination on the way out.
 
## Test Data
 
`auth_log.txt` is **fictional**: 50 generated lines using reserved documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). It contains no data from real systems.
 
| Case | What it tests |
|---|---|
| `Dec 31` to `Jan 1` lines | Year rollover |
| One IP, exactly 20 failures, then a success | Detection threshold (flagged) |
| One IP, 19 failures, then a success | Detection threshold (not flagged; see limitations) |
| Both attackers interleaved | Per-IP windows stay separate |
| Username `john.doe` | Dotted usernames |
| Failure from `2001:db8::1` | IPv6 (currently skipped) |
| Username `=1+1` | Formula-like username |
| `invalid user oracle` | Optional "invalid user" prefix |
| `Accepted publickey` line | A line the regex can't match (skipped) |
| A `CRON` line | Non-sshd noise (skipped) |
 
With the current code, 44 failed logins are counted and 1 finding is reported. The IPv6 line is skipped, and the login after 19 failures is not flagged.
 
## Known Limitations
 
Confirmed by testing or code review. Not yet fixed:
 
- **Skipped lines are counted but not explained.** The "Skipped" figure includes every line that didn't match, including irrelevant non-SSH lines. It doesn't tell you which sshd lines were missed.
- **IPv4 only.** IPv6 sources are skipped. IP addresses are not validated (see Security Notes).
- **Password authentication only.** `Accepted publickey` logins and other sshd messages are not parsed.
- **The threshold is a hard cutoff.** A login after 19 failures is not flagged (the test log demonstrates this). Slow attacks under 20 attempts per 10 minutes also evade the rule.
- **Per-IP tracking only.** An attack spread across many IPs, each making only a few attempts, isn't detected. Neither is one IP trying many usernames.
- **Assumes chronological input.** Unsorted or wrongly concatenated rotated logs will give wrong results, and the script doesn't warn about it.
- **The year is guessed.** Logs from a previous year get the wrong dates. A `Feb 29` entry can crash the script in a non-leap year.
- **Crashes on non-UTF-8 bytes.**
- **The input filename is hardcoded**, and the code is not split into functions, so it isn't unit-tested.
- **The reported period covers only parsed lines**, so skipped lines at the start or end don't extend it.
- **Tested only on fictional data**, never on real server logs.
 
## Roadmap
 
Done:
 
- [x] Usernames with dots and other characters are no longer dropped (`\S+`)
- [x] Report restructured: scope header, findings first, ranked tables, rules printed from constants
 
Planned:
 
- [ ] Capture IPs loosely and validate with `ipaddress` (adds IPv6)
- [ ] Count and report sshd lines that fail to match the regex
- [ ] Open files with `errors="replace"`
- [ ] Accept the log path as a command-line argument
- [ ] Refactor into functions and add an automated test using the test log
- [ ] Make the threshold and window command-line options
- [ ] Validate on a real log (sanitized before publishing)
 
## Disclaimer
 
For learning and educational use. Do not rely on it as your only defense. For live protection, use established tools such as `fail2ban` or a SIEM.
 