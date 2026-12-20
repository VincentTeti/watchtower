# Watchtower

A small threat detection tool in Python (standard library only).

# What it detects
| Rule | Severity |
|---|---|
| ssh-brute-force: 5 failures from one address in 5 minutes | medium |
| ssh-success-after-failures | high |
| cloudtrail-tampering (StopLogging, DeleteTrail) | high |
| root-login | high |
| login-without-mfa | medium |
| new-access-key | medium |
| open-to-world (security group open to the internet) | high |

# How to run it
    python3 make_samples.py
    python3 watchtower.py --ssh samples/auth.log --cloudtrail samples/cloudtrail.json
    python3 -m unittest discover -s tests

# Limitations
- CloudTrail testing uses made-up sample events, not a live AWS account.
- A burst of failures that crosses midnight can be missed by run.sh.
- Slow guessing (fewer than 5 tries in 5 minutes) is not detected which poses a security threat so this is for practice only. 
