#!/usr/bin/env bash
# Read-only Linux Security & Attack Audit Script
set -u

NGINX_ACCESS="/var/log/nginx/access.log"
NGINX_ERROR="/var/log/nginx/error.log"

if [[ $EUID -ne 0 ]]; then
   echo "Please run as root (e.g., sudo $0)"
   exit 1
fi

echo "=========================================="
echo "  SERVER SECURITY AUDIT - $(date)"
echo "=========================================="

# 1. ACTIVE CONNECTIONS & LISTENING PORTS
echo -e "\n[+] TOP 10 IPs BY ACTIVE CONNECTIONS (IPv4 & IPv6):"
ss -ntu state established | awk 'NR>1 {print $5}' | sed -E 's/:[0-9]+$//' | sort | uniq -c | sort -nr | head -n 10

echo -e "\n[+] LISTENING PORTS:"
ss -tulnp

# 2. SSH HARDENING POSTURE
echo -e "\n[+] SSH EFFECTIVE CONFIG (Key Security Settings):"
if command -v sshd &>/dev/null; then
    sshd -T 2>/dev/null | grep -E "^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|authenticationmethods|port) "
fi

# 3. FAIL2BAN STATUS
echo -e "\n[+] FAIL2BAN STATUS & JAILS:"
if command -v fail2ban-client &>/dev/null; then
    fail2ban-client status
    JAILS=$(fail2ban-client status | grep "Jail list" | sed -E 's/^[^:]+:[ \t]+//' | sed 's/,//g')
    for JAIL in $JAILS; do
        echo -e "\n--- Jail: $JAIL ---"
        fail2ban-client status "$JAIL"
    done
else
    echo "Fail2ban is not installed."
fi

# 4. IPTABLES & IP6TABLES RULES
echo -e "\n[+] IPTABLES RULES (IPv4 INPUT & DROPS):"
if command -v iptables &>/dev/null; then
    iptables -L INPUT -n -v --line-numbers | head -n 30
    echo "--- Recent Dropped/Rejected Counts ---"
    iptables -L -n -v | grep -E "DROP|REJECT" | head -n 15
else
    echo "iptables is not installed."
fi

echo -e "\n[+] IP6TABLES POLICIES (IPv6):"
if command -v ip6tables &>/dev/null; then
    ip6tables -L -n -v | grep "^Chain "
fi

# 5. NGINX & MODSECURITY LOG AUDIT
echo -e "\n[+] NGINX & MODSECURITY LOG AUDIT:"
if [[ -f "$NGINX_ACCESS" ]]; then
    echo "--- Top 10 Requesting IPs ---"
    awk '{print $1}' "$NGINX_ACCESS" | sort | uniq -c | sort -nr | head -n 10

    echo "--- Top 10 IPs Generating 403/404/444 Errors (Scanners) ---"
    awk '$9 ~ /403|404|444/ {print $1}' "$NGINX_ACCESS" | sort | uniq -c | sort -nr | head -n 10

    echo "--- Possible Attack Patterns (SQLi, Traversal, Sensitive Files) ---"
    grep -iE "(union.*select|or.*1=1|sleep\(|information_schema|\.\./|\.env|\.git|wp-login|xmlrpc\.php|eval\()" "$NGINX_ACCESS" | tail -n 15
else
    echo "Nginx access log not found at $NGINX_ACCESS"
fi

if [[ -f "$NGINX_ERROR" ]]; then
    MODSEC_COUNT=$(grep -c "ModSecurity: Access denied" "$NGINX_ERROR" 2>/dev/null || true)
    echo "--- ModSecurity Total Blocks in Current Log: ${MODSEC_COUNT:-0} ---"
    echo "--- Recent Nginx/ModSecurity Errors (Last 5) ---"
    tail -n 5 "$NGINX_ERROR"
fi

# 6. AUTHENTICATION, SESSIONS & SSH BRUTE-FORCE LOGS
echo -e "\n[+] FAILED SSH LOGINS (Last 10):"
if [[ -f /var/log/auth.log ]]; then
    grep "Failed password" /var/log/auth.log | tail -n 10
elif [[ -f /var/log/secure ]]; then
    grep "Failed password" /var/log/secure | tail -n 10
else
    journalctl -u ssh -u sshd --since "24 hours ago" | grep -i "Failed password" | tail -n 10
fi

echo -e "\n[+] ACTIVE SESSIONS (w & loginctl):"
w
if command -v loginctl &>/dev/null; then
    echo "--- systemd-logind Sessions ---"
    loginctl list-sessions --no-pager
fi

# 7. AUDITD & APPARMOR AVC SUMMARY
echo -e "\n[+] AUDITD SUMMARY (Last 24h Failed Events):"
if command -v aureport &>/dev/null; then
    aureport --failed --start today | tail -n 15
else
    echo "auditd/aureport is not installed."
fi

echo -e "\n[+] APPARMOR / SELINUX AVC DENIALS TODAY (Grouped by Process & Target):"
if command -v ausearch &>/dev/null; then
    ausearch -m avc -ts today 2>/dev/null | grep 'apparmor="DENIED"' | \
        sed -nE 's/.*operation="([^"]+)".*profile="([^"]+)".*name="([^"]+)".*/profile=\2 op=\1 target=\3/p' | \
        sort | uniq -c | sort -nr | head -n 15
else
    echo "ausearch is not installed."
fi

echo -e "\n=========================================="
echo "  AUDIT COMPLETE"
echo "=========================================="
