import unittest

from cloudtrail import check
from parsers import parse_line
from rules import run_ssh_rules


def ssh(second, message, pid=1):
    return parse_line(f"2026-12-13T10:00:{second:02d}+03:00 host sshd[{pid}]: {message}")


class SshRules(unittest.TestCase):
    FAIL = "Failed password for Vin from 203.0.113.9 port 1 ssh2"

    def test_five_failures_alert(self):
        events = [ssh(i, self.FAIL) for i in range(5)]
        self.assertEqual([a["rule"] for a in run_ssh_rules(events)], ["ssh-brute-force"])

    def test_four_failures_stay_quiet(self):
        self.assertEqual(run_ssh_rules([ssh(i, self.FAIL) for i in range(4)]), [])

    def test_success_after_failures(self):
        events = [ssh(i, self.FAIL) for i in range(5)]
        events.append(ssh(9, "Accepted password for Vin from 203.0.113.9 port 1 ssh2"))
        self.assertIn("ssh-success-after-failures", [a["rule"] for a in run_ssh_rules(events)])

    def test_other_programs_ignored(self):
        self.assertIsNone(parse_line("2026-12-13T10:00:00+03:00 host sudo[5]: hello"))


class CloudTrailRules(unittest.TestCase):
    def test_stop_logging(self):
        self.assertEqual(next(check({"eventName": "StopLogging"}))[0], "cloudtrail-tampering")

    def test_harmless_event(self):
        self.assertEqual(list(check({"eventName": "DescribeInstances"})), [])


if __name__ == "__main__":
    unittest.main()
