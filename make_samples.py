"""fake logs for practice. All addresses are reserved documentation IPs."""
import json
from datetime import datetime, timedelta
from pathlib import Path

start = datetime.fromisoformat("2026-12-13T09:00:00+03:00")
ssh = []


def line(seconds, pid, message):
    when = (start + timedelta(seconds=seconds)).isoformat()
    ssh.append(f"{when} Sherrif sshd-session[{pid}]: {message}")


# A normal login
line(0, 100, "Accepted publickey for admin_mjumbe from 192.0.2.10 port 50000 ssh2")
# Password guessing: six different usernames in one minute
for i, name in enumerate(["root", "admin", "test", "oracle", "git", "ubuntu"]):
    line(60 + i * 10, 200 + i, f"Invalid user {name} from 203.0.113.5 port 40000")
# Guessing that ends in a successful login
for i in range(5):
    line(600 + i * 20, 300, "Failed password for deploy from 198.51.100.7 port 41000 ssh2")
line(720, 300, "Accepted password for deploy from 198.51.100.7 port 41000 ssh2")
# A typo, that should not raise an alert
line(900, 400, "Failed password for admin_mjumbe from 192.0.2.10 port 50001 ssh2")

Path("samples").mkdir(exist_ok=True)
Path("samples/auth.log").write_text("\n".join(ssh) + "\n")


def event(name, user_type="IAMUser", user="vault-test", ip="203.0.113.5", **extra):
    return {
        "eventTime": "2026-12-13T06:30:00Z",
        "eventName": name,
        "sourceIPAddress": ip,
        "userIdentity": {"type": user_type, "userName": user},
        **extra,
    }


records = [
    event("DescribeInstances"),
    event("ConsoleLogin", user_type="Root", user="root",
          responseElements={"ConsoleLogin": "Success"},
          additionalEventData={"MFAUsed": "No"}),
    event("StopLogging"),
    event("CreateAccessKey"),
    event("AuthorizeSecurityGroupIngress", requestParameters={
        "ipPermissions": {"items": [
            {"fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}
        ]}}),
    event("AuthorizeSecurityGroupIngress", requestParameters={
        "ipPermissions": {"items": [
            {"fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/16"}]}}
        ]}}),
]
Path("samples/cloudtrail.json").write_text(json.dumps({"Records": records}, indent=2))
print("Created samples/auth.log and samples/cloudtrail.json")
