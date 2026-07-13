#!/bin/bash
###############################################################################
# unblock_ip.sh
# Manually removes a firewalld block rule for a given IP.
#
# Usage: sudo ./unblock_ip.sh <ip_address>
###############################################################################

if [ -z "$1" ]; then
    echo "Usage: $0 <ip_address>"
    exit 1
fi

IP="$1"

firewall-cmd --remove-rich-rule="rule family='ipv4' source address='$IP' reject"

if [ $? -eq 0 ]; then
    echo "Unblocked IP: $IP"
    # Remove from tracking file if using the bash monitor
    if [ -f "blocked_ips.txt" ]; then
        sed -i "/^$IP$/d" blocked_ips.txt
    fi
else
    echo "Failed to unblock IP: $IP (was it actually blocked?)"
fi
