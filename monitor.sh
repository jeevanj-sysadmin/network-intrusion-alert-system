#!/bin/bash
###############################################################################
# Network Intrusion Alert System - Bash Version
#
# Monitors /var/log/secure (RHEL/CentOS) or /var/log/auth.log (Debian/Ubuntu)
# for repeated failed SSH login attempts from the same IP, and blocks the IP
# using firewalld once a threshold is exceeded.
#
# Usage: sudo ./monitor.sh
###############################################################################

# ---------------- CONFIGURATION ----------------
LOG_FILE="/var/log/secure"          # change to /var/log/auth.log on Debian/Ubuntu
THRESHOLD=5                          # failed attempts before blocking
TIME_WINDOW=120                      # seconds
BLOCKED_IPS_FILE="blocked_ips.txt"
ALERT_LOG="intrusion_alerts.log"
WHITELIST=("127.0.0.1")

# ---------------- FUNCTIONS ----------------

log_message() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" | tee -a "$ALERT_LOG"
}

is_whitelisted() {
    local ip="$1"
    for w in "${WHITELIST[@]}"; do
        [[ "$ip" == "$w" ]] && return 0
    done
    return 1
}

is_blocked() {
    local ip="$1"
    grep -q "^$ip$" "$BLOCKED_IPS_FILE" 2>/dev/null
}

block_ip() {
    local ip="$1"

    if is_whitelisted "$ip"; then
        log_message "IP $ip is whitelisted, skipping."
        return
    fi

    if is_blocked "$ip"; then
        return
    fi

    firewall-cmd --add-rich-rule="rule family='ipv4' source address='$ip' reject" 2>>"$ALERT_LOG"
    if [ $? -eq 0 ]; then
        echo "$ip" >> "$BLOCKED_IPS_FILE"
        log_message "BLOCKED IP: $ip (exceeded $THRESHOLD failed attempts in ${TIME_WINDOW}s)"
    else
        log_message "ERROR: Failed to block IP $ip. Is firewalld running?"
    fi
}

# ---------------- MAIN MONITOR LOOP ----------------

log_message "Starting Network Intrusion Alert System (Bash version)..."
log_message "Watching: $LOG_FILE | Threshold: $THRESHOLD attempts / ${TIME_WINDOW}s"

touch "$BLOCKED_IPS_FILE"

declare -A ATTEMPT_TIMESTAMPS   # associative array: ip -> space-separated timestamps

tail -Fn0 "$LOG_FILE" | while read -r line; do
    if echo "$line" | grep -q "Failed password"; then
        ip=$(echo "$line" | grep -oP '(?<=from )\d+\.\d+\.\d+\.\d+')
        user=$(echo "$line" | grep -oP '(?<=for )(invalid user )?\K\S+')
        now=$(date +%s)

        if [ -n "$ip" ]; then
            # Append current timestamp
            ATTEMPT_TIMESTAMPS[$ip]="${ATTEMPT_TIMESTAMPS[$ip]} $now"

            # Filter timestamps within the time window
            valid_ts=()
            for ts in ${ATTEMPT_TIMESTAMPS[$ip]}; do
                if (( now - ts <= TIME_WINDOW )); then
                    valid_ts+=("$ts")
                fi
            done
            ATTEMPT_TIMESTAMPS[$ip]="${valid_ts[*]}"

            count=${#valid_ts[@]}
            log_message "Failed login #$count for user '$user' from $ip"

            if (( count >= THRESHOLD )); then
                log_message "THRESHOLD EXCEEDED for $ip ($count attempts)"
                block_ip "$ip"
            fi
        fi
    fi
done
