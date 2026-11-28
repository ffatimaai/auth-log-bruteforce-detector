import argparse
import re
from collections import Counter

IP_PATTERN = re.compile(r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)")


def analyze_log(file_path, threshold):
    failed_counts = Counter()

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if "Failed password" in line:
                match = IP_PATTERN.search(line)
                if match:
                    failed_counts[match.group(1)] += 1

    print(f"Threshold: {threshold} failed attempts\n")
    flagged = False
    for ip, count in failed_counts.most_common():
        if count >= threshold:
            flagged = True
            print(f"[ALERT] {ip} -> {count} failed SSH attempts")

    if not flagged:
        print("No suspicious IPs met the threshold.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Detect SSH brute-force attempts in auth logs.")
    parser.add_argument("logfile", help="Path to auth log file")
    parser.add_argument("--threshold", type=int, default=5, help="Minimum failed attempts to alert")
    args = parser.parse_args()
    analyze_log(args.logfile, args.threshold)
