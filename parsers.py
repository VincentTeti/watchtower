import re
import sys
from datetime import datetime

# The start of every line: time, host, program[process id]: message
LINE = re.compile(r"^(?P<time>\S+) \S+ sshd(?:-session)?\[(?P<pid>\d+)\]: (?P<msg>.*)$")

PATTERNS = [
    ("success", re.compile(r"^Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)")),
    ("failed_password", re.compile(r"^Failed password for (?!invalid user )(?P<user>\S+) from (?P<ip>\S+)")),
    ("invalid_user", re.compile(r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)")),
    ("closed", re.compile(r"^Connection closed by authenticating user (?P<user>\S+) (?P<ip>\S+)")),
]


def parse_line(text):
    """Return an event dictionary, or None."""
    found = LINE.match(text.strip())
    if not found:
        return None
    try:
        when = datetime.fromisoformat(found["time"])
    except ValueError:
        return None
    for kind, pattern in PATTERNS:
        match = pattern.match(found["msg"])
        if match:
            return {"time": when, "pid": found["pid"], "kind": kind,
                    "user": match["user"], "ip": match["ip"]}
    return None


def parse_file(path):
    with open(path, errors="replace") as handle:
        return [event for event in map(parse_line, handle) if event]


if __name__ == "__main__":
    for e in parse_file(sys.argv[0]):
        print(e["time"].strftime("%H:%M:%S"), e["kind"], e["user"], e["ip"])
