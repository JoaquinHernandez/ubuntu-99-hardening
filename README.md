# ubuntu-99-hardening
hit 99% Security Hardening  
# Ubuntu 99% Server Hardening Stack
<img width="1202" height="674" alt="image" src="https://github.com/user-attachments/assets/43ba7c9d-5254-463a-8520-de6e7ac3e761" />


Automated, production-safe security baseline for Ubuntu 24.04 / 26.04 LTS servers.

## What It Configures
- **IPv4 & IPv6 Firewalls (`iptables` / `ip6tables`):** Default `DROP` on inbound/forward IPv4 and all IPv6 chains, allowing only ports `22`, `80`, `443`, loopback, and established traffic, persisted via `netfilter-persistent`.
- **Nginx + ModSecurity v3 WAF (OWASP CRS):** Installs `libnginx-mod-http-modsecurity` and `modsecurity-crs` in blocking mode (`SecRuleEngine On`), hides Nginx version tokens, and silently drops (`444`) `.env`, `.git`, `wp-login.php`, `xmlrpc.php`, and exploit probes.
- **Fail2ban (`DROP` mode):** Silently blackholes attackers (`blocktype=DROP`) across `sshd`, `nginx-http-auth`, `nginx-botsearch`, `nginx-modsec`, and `recidive` (1-week ban for repeat offenders).
- **SSH + PAM + TOTP MFA:** Enforces `PermitRootLogin no`, `AllowUsers`, and Password + Google Authenticator 6-digit OTP via PAM.
- **Read-Only Audit Script:** `scripts/security_audit.sh` audits active connections, listening ports, SSH effective config, Fail2ban jails, IPv4/IPv6 firewall rules, Nginx/ModSecurity logs, `loginctl` sessions, and `auditd`/AppArmor AVC denials.

## Quick Start
```bash
git clone [https://github.com/](https://github.com/)<YOUR_GITHUB_USER>/ubuntu-99-hardening.git
cd ubuntu-99-hardening
chmod +x install.sh scripts/security_audit.sh
sudo ./install.sh <your-non-root-user>
```

> **Warning:** Keep your current SSH terminal open and test logging in (Password + 6-digit Verification code) in a **second terminal** before disconnecting.

## Enable WAF on Your Nginx Site
Add this line inside your `server { ... }` block in `/etc/nginx/sites-available/<your-site>`:
```nginx
include snippets/hardening.conf;
```
Then validate and reload Nginx:
```bash
sudo nginx -t && sudo systemctl reload nginx
```

## Run the Security Audit
```bash
sudo ./scripts/security_audit.sh
```
