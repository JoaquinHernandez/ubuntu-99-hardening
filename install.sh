#!/usr/bin/env bash
# Ubuntu 99% Server Hardening Installer
# Configures: iptables/ip6tables (DROP), Nginx + ModSecurity WAF (OWASP CRS),
# Fail2ban (DROP mode), auditd, and SSH + PAM + Google Authenticator MFA.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo ./install.sh <non-root-ssh-username>"
  exit 1
fi

SSH_USER="${1:-${SUDO_USER:-}}"
if [[ -z "$SSH_USER" || "$SSH_USER" == "root" ]]; then
  echo "Usage: sudo ./install.sh <non-root-ssh-username>"
  exit 1
fi

if ! id "$SSH_USER" &>/dev/null; then
  echo "Error: User '$SSH_USER' does not exist on this system."
  exit 1
fi

BACKUP_DIR="/root/hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

echo "[1/6] Installing packages (Nginx, ModSecurity WAF, Fail2ban, iptables-persistent, Google Authenticator, auditd)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
  nginx libnginx-mod-http-modsecurity modsecurity-crs \
  fail2ban iptables iptables-persistent \
  libpam-google-authenticator auditd audispd-plugins

echo "[2/6] Configuring ModSecurity WAF (OWASP CRS) in blocking mode..."
cp -a /etc/nginx/modsecurity.conf "$BACKUP_DIR/" 2>/dev/null || true
cp -a /etc/nginx/modsecurity_includes.conf "$BACKUP_DIR/" 2>/dev/null || true
sed -i 's/^SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/nginx/modsecurity.conf
sed -i 's|^#\(Include /usr/share/modsecurity-crs/owasp-crs.load\)|\1|' /etc/nginx/modsecurity_includes.conf
install -m 644 configs/nginx/snippets/hardening.conf /etc/nginx/snippets/hardening.conf
nginx -t && systemctl enable --now nginx && systemctl reload nginx

echo "[3/6] Configuring Fail2ban (DROP mode + ModSecurity + recidive)..."
cp -a /etc/fail2ban/jail.local "$BACKUP_DIR/" 2>/dev/null || true
install -m 644 configs/fail2ban/filter.d/nginx-modsec.conf /etc/fail2ban/filter.d/nginx-modsec.conf
install -m 644 configs/fail2ban/jail.local /etc/fail2ban/jail.local
fail2ban-client -t && systemctl enable --now fail2ban && systemctl restart fail2ban

echo "[4/6] Configuring IPv4 & IPv6 Firewalls (Default DROP)..."
systemctl stop fail2ban

# IPv4
iptables -F
iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# IPv6 (Default DROP)
ip6tables -F
ip6tables -A INPUT -i lo -j ACCEPT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -P OUTPUT DROP

netfilter-persistent save
systemctl start fail2ban

echo "[5/6] Setting up Google Authenticator MFA for user: $SSH_USER..."
echo "Scan the QR code and save your 5 emergency scratch codes offline!"
su - "$SSH_USER" -c "google-authenticator -t -d -f -r 3 -R 30 -w 3"

echo "[6/6] Enabling PAM + SSH 2FA..."
cp -a /etc/pam.d/sshd "$BACKUP_DIR/pam-sshd.bak"
if ! grep -q "pam_google_authenticator.so" /etc/pam.d/sshd; then
  echo "auth required pam_google_authenticator.so" >> /etc/pam.d/sshd
fi

sed "s/__SSH_USER__/${SSH_USER}/g" configs/ssh/99-hardening-2fa.conf > /etc/ssh/sshd_config.d/99-hardening-2fa.conf
sshd -t && systemctl reload ssh

echo "============================================================"
echo " HARDENING COMPLETE! Backups saved to: $BACKUP_DIR"
echo " IMPORTANT: Keep this session open and test SSH login in a"
echo " NEW terminal before disconnecting!"
echo " Add 'include snippets/hardening.conf;' inside your Nginx"
echo " server {} blocks, then run: sudo nginx -t && sudo systemctl reload nginx"
echo "============================================================"
