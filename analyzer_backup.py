
from pathlib import Path
import re
import ipaddress
from collections import Counter
import pandas as pd

LOG_FILE = Path(__file__).parent / "syslog.log"

def analyze_syslog():
    if not LOG_FILE.exists():
        print("ERROR: syslog.log file not found!")
        return

    failed_ips = Counter()
    all_ips = set()

    ip_pattern = re.compile(
        r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
    )

    with LOG_FILE.open(
        "r", encoding="utf-8", errors="replace"
    ) as file:
        for line in file:
            matches = ip_pattern.findall(line)

            for ip in matches:
                try:
                    ipaddress.IPv4Address(ip)
                    all_ips.add(ip)

                    if re.search(
                        r"failed password|authentication failure",
                        line, re.IGNORECASE
                    ):
                        failed_ips[ip] += 1

                except ipaddress.AddressValueError:
                    continue

    df = pd.DataFrame(
        failed_ips.items(),
        columns=["IP Address", "Failed Logins"]
    )

    df = df.sort_values(
        "Failed Logins", ascending=False
    )

    output = LOG_FILE.parent / "failed_login_report.csv"
    df.to_csv(output, index=False)

    print("Analysis completed successfully!")
    print(f"Unique IP addresses: {len(all_ips)}")
    print(f"Failed login IPs: {len(failed_ips)}")
    print(f"Report saved: {output}")

if __name__ == "__main__":
    analyze_syslog()