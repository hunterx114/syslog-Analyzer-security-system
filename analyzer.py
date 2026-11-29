
from pathlib import Path
from collections import Counter, defaultdict
import ipaddress
import re
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "syslog.log"

SUMMARY_FILE = BASE_DIR / "failed_login_report.csv"
EVENTS_FILE = BASE_DIR / "security_events.csv"

IP_PATTERN = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
)

FAILED_PATTERNS = [
    re.compile(r"Failed password", re.I),
    re.compile(r"Failed keyboard-interactive/pam", re.I),
    re.compile(r"PAM:\s*Authentication failed", re.I),
    re.compile(r"authentication failure", re.I),
]

SUCCESS_PATTERNS = [
    re.compile(r"Accepted password", re.I),
    re.compile(r"Accepted publickey", re.I),
    re.compile(r"Accepted keyboard-interactive/pam", re.I),
]

INVALID_PATTERN = re.compile(r"invalid user", re.I)

USER_PATTERN = re.compile(
    r"(?:for (?:invalid user )?|"
    r"authentication failed for )"
    r"([A-Za-z0-9_.@-]+)",
    re.I,
)

def extract_ips(line):
    valid_ips = set()

    for ip in IP_PATTERN.findall(line):
        try:
            ipaddress.IPv4Address(ip)
            valid_ips.add(ip)
        except ipaddress.AddressValueError:
            continue

    return valid_ips


def classify_event(line):
    if any(p.search(line) for p in FAILED_PATTERNS):
        if INVALID_PATTERN.search(line):
            return "Failed Login - Invalid User", "Medium"
        return "Failed Login", "Medium"

    if any(p.search(line) for p in SUCCESS_PATTERNS):
        if re.search(r"Accepted \S+ for root\b", line, re.I):
            return "Successful Root Login", "Medium"
        return "Successful Login", "Info"

    return None, None


def extract_source_ip(line):
    # SSH authentication logs normally identify the
    # remote client using "from <IP>".
    match = re.search(
        r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b",
        line,
        re.I,
    )

    if match:
        try:
            return str(ipaddress.IPv4Address(match.group(1)))
        except ipaddress.AddressValueError:
            return None

    return None


def analyze_syslog():
    if not LOG_FILE.is_file():
        print(f"ERROR: Log file not found: {LOG_FILE}")
        return

    all_ips = set()
    failed_ips = Counter()
    events = []
    failed_users = defaultdict(set)

    with LOG_FILE.open(
        "r",
        encoding="utf-8",
        errors="replace",
    ) as file:

        for line_number, line in enumerate(file, start=1):
            all_ips.update(extract_ips(line))

            event_type, severity = classify_event(line)

            if event_type is None:
                continue

            source_ip = extract_source_ip(line)

            # Avoid attributing an event to an unrelated IP.
            if source_ip is None:
                continue

            user_match = USER_PATTERN.search(line)
            username = (
                user_match.group(1)
                if user_match
                else "Unknown"
            )

            if event_type.startswith("Failed Login"):
                failed_ips[source_ip] += 1
                failed_users[source_ip].add(username)

            events.append({
                "Line Number": line_number,
                "IP Address": source_ip,
                "Username": username,
                "Event Type": event_type,
                "Severity": severity,
                "Raw Log": line.strip(),
            })

    # Preserve the columns expected by the existing dashboard.
    summary = pd.DataFrame(
        failed_ips.items(),
        columns=["IP Address", "Failed Logins"],
    )

    summary = summary.sort_values(
        "Failed Logins",
        ascending=False,
    )

    summary.to_csv(SUMMARY_FILE, index=False)

    events_df = pd.DataFrame(
        events,
        columns=[
            "Line Number",
            "IP Address",
            "Username",
            "Event Type",
            "Severity",
            "Raw Log",
        ],
    )

    events_df.to_csv(EVENTS_FILE, index=False)

    print("\n=== SYSLOG SECURITY ANALYSIS ===")
    print(f"Unique IP addresses: {len(all_ips)}")
    print(f"Failed login IPs: {len(failed_ips)}")
    print(f"Matched security events: {len(events)}")
    print(f"Summary report: {SUMMARY_FILE}")
    print(f"Event report: {EVENTS_FILE}")
    print("Analysis completed successfully!")


if __name__ == "__main__":
    analyze_syslog()
