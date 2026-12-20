#!/usr/bin/env python3
import argparse
import json
from pathlib import Path

from cloudtrail import run_cloudtrail_rules
from parsers import parse_file
from rules import run_ssh_rules

ORDER = {"high": 0, "medium": 1, "low": 2}


def key(alert):
    return (alert["rule"], alert["time"], alert["source"], alert["detail"])


def load_keys(path):
    if not path.exists():
        return set()
    return {key(json.loads(line)) for line in path.read_text().splitlines() if line}


def save_new(alerts, path):
    #Append alerts not seen before, and return them.
    seen = load_keys(path)
    new = []
    for a in alerts:
        if key(a) not in seen:
            seen.add(key(a))
            new.append(a)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as handle:
        for a in new:
            handle.write(json.dumps(a) + "\n")
    return new


def main():
    parser = argparse.ArgumentParser(description="Detect attacks in logs")
    parser.add_argument("--ssh", help="SSH log file")
    parser.add_argument("--cloudtrail", help="CloudTrail JSON file")
    parser.add_argument("--out", default="alerts/alerts.jsonl", help="where to save alerts")
    args = parser.parse_args()
    if not (args.ssh or args.cloudtrail):
        parser.error("give --ssh, --cloudtrail or both")

    alerts = []
    if args.ssh:
        alerts += run_ssh_rules(parse_file(args.ssh))
    if args.cloudtrail:
        alerts += run_cloudtrail_rules(args.cloudtrail)

    new = save_new(alerts, Path(args.out))
    for a in sorted(new, key=lambda a: ORDER[a["severity"]]):
        print(f"{a['severity'].upper():6} {a['rule']:28} {a['source']} - {a['detail']}")
    print(f"{len(alerts)} alerts found, {len(new)} new")


if __name__ == "__main__":
    main()
