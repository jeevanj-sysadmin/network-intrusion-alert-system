# Network Intrusion Alert System

A lightweight Linux-based intrusion alert system that monitors SSH login attempts, detects suspicious brute-force activity, and automatically blocks malicious IPs using `firewalld`.

Built as part of CCNA + RHCSA network security practice — demonstrates real-world skills in Linux log monitoring, firewall management, and basic intrusion detection concepts (similar in spirit to `fail2ban`).

## Features

- Real-time monitoring of SSH authentication logs (`/var/log/secure` or `/var/log/auth.log`)
- Detects repeated failed login attempts from the same IP within a configurable time window
- Automatically blocks offending IPs using `firewalld` rich rules
- Optional email alerts when an intrusion attempt is detected
- Whitelist support to prevent blocking trusted IPs
- Configurable block duration (temporary or permanent)
- Available in both Python and Bash versions

## Tech Stack

- Linux (RHEL/CentOS or Ubuntu/Debian)
- Python 3.8+ (standard library only)
- Bash
- firewalld

## How It Works

1. The script tails the system's authentication log in real time.
2. Each line is checked against a pattern matching failed SSH login attempts.
3. Failed attempts are tracked per IP within a sliding time window.
4. If an IP exceeds the configured threshold, it is logged, optionally emailed, and blocked via firewalld.
5. Blocked IPs are automatically unblocked after the configured block duration (if not permanent).

## Setup & Usage

### Python Version
```bash
sudo python3 monitor.py
```

### Bash Version
```bash
chmod +x monitor.sh unblock_ip.sh
sudo ./monitor.sh
```

### Manually Unblocking an IP
```bash
sudo ./unblock_ip.sh 192.168.1.100
```

## Testing

Attempt SSH login with wrong password 5+ times within the time window, then check:
```bash
firewall-cmd --list-rich-rules
```

## License

MIT License — for educational purposes.
