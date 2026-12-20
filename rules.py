import sys
from datetime import timedelta

from parsers import parse_file

THRESHOLD = 5                    # failures needed to raise an alert
WINDOW = timedelta(minutes=5)    # in 5 minutes


def failures(events):
    """Keep failed attempts, without counting one connection twice."""
    had_password_failure = {e["pid"] for e in events if e["kind"] == "failed_password"}
    for e in events:
        if e["kind"] in ("failed_password", "invalid_user"):
            yield e
        elif e["kind"] == "closed" and e["pid"] not in had_password_failure:
            yield e


def alert(rule, severity, when, source, detail):
    return {"rule": rule, "severity": severity, "time": when.isoformat(),
            "source": source, "detail": detail}


def brute_force(events):
    alerts = []
    recent = {}        # ip -> times of recent failures
    reported = {}      # ip -> time of the last alert
    for e in sorted(failures(events), key=lambda e: e["time"]):
        ip, now = e["ip"], e["time"]
        times = [t for t in recent.get(ip, []) if now - t <= WINDOW] + [now]
        recent[ip] = times
        quiet = ip not in reported or now - reported[ip] > WINDOW
        if len(times) >= THRESHOLD and quiet:
            reported[ip] = now
            alerts.append(alert("ssh-brute-force", "medium", now, ip,
                                f"{len(times)} failed attempts within 5 minutes"))
    return alerts


def success_after_failures(events):
    alerts = []
    bad = list(failures(events))
    for e in events:
        if e["kind"] != "success":
            continue
        before = [f for f in bad
                  if f["ip"] == e["ip"] and timedelta(0) <= e["time"] - f["time"] <= WINDOW]
        if len(before) >= THRESHOLD:
            alerts.append(alert("ssh-success-after-failures", "high", e["time"], e["ip"],
                                f"login as {e['user']} after {len(before)} failures"))
    return alerts


def run_ssh_rules(events):
    return brute_force(events) + success_after_failures(events)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 rules.py LOGFILE")
    for a in run_ssh_rules(parse_file(sys.argv[1])):
        print(a["severity"].upper(), a["rule"], a["source"], "-", a["detail"])
