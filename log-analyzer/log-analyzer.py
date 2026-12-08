from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
import re

log_pattern = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?"
    r"(?P<status>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>[a-zA-Z0-9_-]+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)

WINDOW = timedelta(minutes=10)
THRESHOLD = 20

failed_ips = Counter()
failed_users = Counter()
recent_fails = defaultdict(deque)
brute_force_successes = []

current_year = datetime.now().year
last_timestamp = None

def parse_timestamp(ts_str, year, prev_dt):
    dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    # Handle Dec -> Jan year rollover in multi-month logs
    if prev_dt and (prev_dt - dt) > timedelta(days=180):
        year += 1
        dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    return dt, year

with open("auth_log.txt", "r") as file:
    for line in file:
        match = log_pattern.search(line)
        if not match:
            continue

        status = match.group("status")
        ip = match.group("ip")
        user = match.group("user")
        timestamp, current_year = parse_timestamp(
            match.group("timestamp"), current_year, last_timestamp
        )
        last_timestamp = timestamp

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

print("Failed login attempts by IP:")
for ip, count in failed_ips.items():
    print(f"{ip}: {count}")
print(f"Total failed login attempts: {sum(failed_ips.values())}")

print("\nSuspicious IP Addresses (3+ total fails):")
for ip, count in failed_ips.items():
    if count >= 3:
        print(f"{ip}: {count} failed attempts")

print("\nFailed login attempts by user:")
for username, count in failed_users.items():
    print(f"{username}: {count}")

print("\nSuccessful Brute-Force Attacks (20+ fails within 10 mins before login):")
if not brute_force_successes:
    print("None detected.")
else:
    for ts, ip, user, count in brute_force_successes:
        print(f"[{ts}] IP {ip} logged in as '{user}' after {count} failed attempts")
