import json
import sys

OPEN_RANGES = {"0.0.0.0/0", "::/0"}


def opened_to_world(event):
    params = event.get("requestParameters") or {}
    for rule in params.get("ipPermissions", {}).get("items", []):
        ranges = [r.get("cidrIp") for r in rule.get("ipRanges", {}).get("items", [])]
        ranges += [r.get("cidrIpv6") for r in rule.get("ipv6Ranges", {}).get("items", [])]
        if OPEN_RANGES.intersection(ranges):
            return rule.get("fromPort", "all")
    return None


def check(event):
    """Return (rule, severity, detail) for every rule the event breaks."""
    name = event.get("eventName")
    identity = event.get("userIdentity") or {}
    if name in ("StopLogging", "DeleteTrail"):
        yield "cloudtrail-tampering", "high", f"{name} was called"
    if name == "ConsoleLogin":
        result = (event.get("responseElements") or {}).get("ConsoleLogin")
        mfa = (event.get("additionalEventData") or {}).get("MFAUsed")
        if result == "Success" and identity.get("type") == "Root":
            yield "root-login", "high", "the root user signed in to the console"
        if result == "Success" and mfa == "No":
            yield "login-without-mfa", "medium", "console login without MFA"
    if name == "CreateAccessKey":
        yield "new-access-key", "medium", "a new access key was created"
    if name == "AuthorizeSecurityGroupIngress":
        port = opened_to_world(event)
        if port is not None:
            yield "open-to-world", "high", f"port {port} opened to the internet"


def run_cloudtrail_rules(path):
    with open(path) as handle:
        records = json.load(handle)["Records"]
    alerts = []
    for event in records:
        identity = event.get("userIdentity") or {}
        who = identity.get("userName") or identity.get("type", "unknown")
        source = f"{who} from {event.get('sourceIPAddress', '?')}"
        for rule, severity, detail in check(event):
            alerts.append({"rule": rule, "severity": severity, "time": event.get("eventTime"),
                           "source": source, "detail": detail})
    return alerts


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 cloudtrail.py CLOUDTRAIL_FILE")
    for a in run_cloudtrail_rules(sys.argv[1]):
        print(a["severity"].upper(), a["rule"], a["source"], "-", a["detail"])
