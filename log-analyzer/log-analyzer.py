from collections import Counter
import re

ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

failed_ips = Counter()
failed_users = Counter()

with open("auth_log.txt", "r") as file:
    for line in file:
        if "Failed password" in line:
            match = ip_pattern.search(line)
            if not match:
                continue

            ip_address = match.group(0)
            parts = line.split()
            username = parts[8] if len(parts) > 8 else "unknown"

            failed_ips[ip_address] += 1
            failed_users[username] += 1

print("Failed login attempts by IP:")
for ip, count in failed_ips.items():
    print(f"{ip}: {count}")
print(f"Total failed login attempts: {sum(failed_ips.values())}")

print("\nSuspicious IP Addresses:")
for ip, count in failed_ips.items():
    if count >= 3:
        print(f"{ip}: {count} failed attempts")

print("\nFailed login attempts by user:")
for username, count in failed_users.items():
    print(f"{username}: {count}")