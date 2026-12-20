#!/usr/bin/env bash
# Collect today's SSH messages and check them.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
mkdir -p logs
journalctl -t sshd -t sshd-session --since today -o short-iso --no-pager > logs/ssh.log
python3 watchtower.py --ssh logs/ssh.log
