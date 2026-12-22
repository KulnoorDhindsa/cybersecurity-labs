from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
import re

log_pattern = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?"
    r"(?P<status>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)

WINDOW = timedelta(minutes=10)
THRESHOLD = 20

failed_ips = Counter()
failed_users = Counter()
recent_fails = defaultdict(deque)
brute_force_successes = []

current_year = datetime.now().year
last_timestamp = None

# REPORT: counters used only for the report header
lines_read = 0
lines_parsed = 0
first_timestamp = None

def parse_timestamp(ts_str, year, prev_dt):
    dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    # Handle Dec -> Jan year rollover in multi-month logs
    if prev_dt and (prev_dt - dt) > timedelta(days=180):
        year += 1
        dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    return dt, year

with open("auth_log.txt", "r") as file:
    for line in file:
        lines_read += 1  # REPORT
        match = log_pattern.search(line)
        if not match:
            continue
        lines_parsed += 1  # REPORT

        status = match.group("status")
        ip = match.group("ip")
        user = match.group("user")
        timestamp, current_year = parse_timestamp(
            match.group("timestamp"), current_year, last_timestamp
        )
        last_timestamp = timestamp
        if first_timestamp is None:  # REPORT
            first_timestamp = timestamp

        # Evict failed attempts older than the 10-minute sliding window
        while recent_fails[ip] and (timestamp - recent_fails[ip][0]) > WINDOW:
            recent_fails[ip].popleft()

        if status == "Failed":
            failed_ips[ip] += 1
            failed_users[user] += 1
            recent_fails[ip].append(timestamp)

        elif status == "Accepted":
            fail_count = len(recent_fails[ip])
            if fail_count >= THRESHOLD:
                brute_force_successes.append((timestamp, ip, user, fail_count))
            recent_fails[ip].clear()

# ---------------------------- REPORT ----------------------------
TOP_N = 10
window_minutes = int(WINDOW.total_seconds() // 60)

if first_timestamp:
    period = f"{first_timestamp:%Y-%m-%d %H:%M} to {last_timestamp:%Y-%m-%d %H:%M}"
else:
    period = "n/a (no parsable lines)"

print("SSH AUTH LOG ANALYSIS")
print(f"Source: {file.name} | Period: {period}")
print(f"Lines read: {lines_read} | Parsed: {lines_parsed} | Skipped: {lines_read - lines_parsed}")
print(f"Rules: >={THRESHOLD} failures within {window_minutes} min before a successful login")

print("\nFINDINGS")
if not brute_force_successes:
    print("No findings under the current rules.")
else:
    for ts, ip, user, count in brute_force_successes:
        print(f"[HIGH] Login after {count} failures: {ip} as {user!r} at {ts}")

print(f"\nTOP SOURCES BY FAILURES (top {TOP_N})")
if not failed_ips:
    print("No failed logins recorded.")
else:
    print(f"{'IP':<20}{'Failures':>8}")
    for ip, count in failed_ips.most_common(TOP_N):
        print(f"{ip:<20}{count:>8}")

print(f"\nTOP TARGETED USERNAMES (top {TOP_N})")
if not failed_users:
    print("No failed logins recorded.")
else:
    print(f"{'Username':<20}{'Failures':>8}")
    for username, count in failed_users.most_common(TOP_N):
        print(f"{username!r:<20}{count:>8}")