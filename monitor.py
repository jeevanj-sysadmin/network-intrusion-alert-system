#!/usr/bin/env python3
"""
Network Intrusion Alert System
--------------------------------
Monitors Linux authentication logs for repeated failed SSH login attempts.
When a single IP exceeds a configurable threshold within a time window,
it triggers an alert and (optionally) blocks the IP using firewalld.

Author: (Your Name)
Usage: sudo python3 monitor.py
"""

import re
import time
import subprocess
import logging
from collections import defaultdict, deque
from datetime import datetime
import smtplib
from email.mime.text import MIMEText
import json
import os

# ---------------------- CONFIGURATION ----------------------
CONFIG_FILE = "config.json"

DEFAULT_CONFIG = {
    "log_file": "/var/log/secure",        # use /var/log/auth.log on Debian/Ubuntu
    "failed_attempt_threshold": 5,        # number of failures to trigger a block
    "time_window_seconds": 120,           # window in which failures are counted
    "block_duration_seconds": 3600,       # how long an IP stays blocked (0 = permanent)
    "whitelist": ["127.0.0.1"],           # IPs that should never be blocked
    "enable_email_alerts": False,
    "email": {
        "smtp_server": "smtp.gmail.com",
        "smtp_port": 587,
        "sender": "your_email@gmail.com",
        "password": "your_app_password",
        "receiver": "admin_email@gmail.com"
    },
    "enable_auto_block": True
}

# ---------------------- LOGGING SETUP ----------------------
logging.basicConfig(
    filename="intrusion_alerts.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
console = logging.StreamHandler()
console.setLevel(logging.INFO)
logging.getLogger().addHandler(console)

# Regex for detecting failed SSH password attempts in /var/log/secure or auth.log
FAILED_LOGIN_PATTERN = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def load_config():
    """Load config.json if present, otherwise create it with defaults."""
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    else:
        with open(CONFIG_FILE, "w") as f:
            json.dump(DEFAULT_CONFIG, f, indent=4)
        return DEFAULT_CONFIG


def send_email_alert(config, ip, user, attempts):
    """Send an email notification about a detected intrusion attempt."""
    if not config.get("enable_email_alerts"):
        return
    try:
        email_cfg = config["email"]
        subject = f"[ALERT] Possible SSH Brute-Force from {ip}"
        body = (
            f"Suspicious activity detected!\n\n"
            f"IP Address: {ip}\n"
            f"Target User: {user}\n"
            f"Failed Attempts: {attempts}\n"
            f"Time: {datetime.now()}\n\n"
            f"This IP has been automatically blocked (if auto-block is enabled)."
        )
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = email_cfg["sender"]
        msg["To"] = email_cfg["receiver"]

        with smtplib.SMTP(email_cfg["smtp_server"], email_cfg["smtp_port"]) as server:
            server.starttls()
            server.login(email_cfg["sender"], email_cfg["password"])
            server.sendmail(email_cfg["sender"], email_cfg["receiver"], msg.as_string())
        logging.info(f"Email alert sent for IP {ip}")
    except Exception as e:
        logging.error(f"Failed to send email alert: {e}")


def block_ip(ip, config):
    """Block an IP address using firewalld's rich rules."""
    if ip in config.get("whitelist", []):
        logging.info(f"IP {ip} is whitelisted, skipping block.")
        return
    if not config.get("enable_auto_block"):
        logging.info(f"Auto-block disabled. Would have blocked {ip}.")
        return
    try:
        cmd = [
            "firewall-cmd",
            "--add-rich-rule",
            f'rule family="ipv4" source address="{ip}" reject'
        ]
        subprocess.run(cmd, check=True)
        logging.info(f"Blocked IP {ip} using firewalld.")

        # Persist the rule (survives firewalld reload) unless it's temporary
        if config.get("block_duration_seconds", 0) == 0:
            subprocess.run(cmd + ["--permanent"], check=True)
            logging.info(f"Permanently blocked IP {ip}.")
    except subprocess.CalledProcessError as e:
        logging.error(f"Failed to block IP {ip}: {e}")
    except FileNotFoundError:
        logging.error("firewall-cmd not found. Is firewalld installed and running?")


def unblock_ip(ip):
    """Remove a previously added firewalld block rule."""
    try:
        cmd = [
            "firewall-cmd",
            "--remove-rich-rule",
            f'rule family="ipv4" source address="{ip}" reject'
        ]
        subprocess.run(cmd, check=True)
        logging.info(f"Unblocked IP {ip} after block duration expired.")
    except subprocess.CalledProcessError as e:
        logging.error(f"Failed to unblock IP {ip}: {e}")


def monitor_log(config):
    """Tail the auth log in real time and track failed login attempts per IP."""
    log_path = config["log_file"]
    threshold = config["failed_attempt_threshold"]
    window = config["time_window_seconds"]
    block_duration = config.get("block_duration_seconds", 3600)

    attempts = defaultdict(lambda: deque())   # ip -> deque of timestamps
    blocked_ips = {}                          # ip -> unblock_time

    logging.info(f"Starting Network Intrusion Alert System, watching {log_path} ...")
    logging.info(f"Threshold: {threshold} failures within {window}s triggers a block.")

    if not os.path.exists(log_path):
        logging.error(f"Log file {log_path} not found. Check your config.json 'log_file' path.")
        return

    with open(log_path, "r") as f:
        f.seek(0, 2)  # move to end of file, only watch new lines

        while True:
            # Unblock expired IPs
            now = time.time()
            for ip in list(blocked_ips.keys()):
                if block_duration > 0 and now >= blocked_ips[ip]:
                    unblock_ip(ip)
                    del blocked_ips[ip]

            line = f.readline()
            if not line:
                time.sleep(1)
                continue

            match = FAILED_LOGIN_PATTERN.search(line)
            if match:
                ip = match.group("ip")
                user = match.group("user")
                ts = time.time()

                attempts[ip].append(ts)

                # Drop timestamps outside the time window
                while attempts[ip] and ts - attempts[ip][0] > window:
                    attempts[ip].popleft()

                count = len(attempts[ip])
                logging.info(f"Failed login #{count} for user '{user}' from {ip}")

                if count >= threshold and ip not in blocked_ips:
                    logging.warning(f"THRESHOLD EXCEEDED: {ip} had {count} failed attempts in {window}s!")
                    block_ip(ip, config)
                    send_email_alert(config, ip, user, count)
                    blocked_ips[ip] = now + block_duration if block_duration > 0 else float("inf")


if __name__ == "__main__":
    cfg = load_config()
    try:
        monitor_log(cfg)
    except KeyboardInterrupt:
        logging.info("Monitoring stopped by user.")
