#!/usr/bin/env bash
# PrivateByte Read-Only Linux VPS Audit (December 2026 Advisories)
# Checks (strictly read-only; modifies nothing on the host):
#   1. Distribution, running kernel, pending reboot & CVE-2026-143532 / CVE-2026-139281 tracker pointers
#   2. cloud-init version & world-readable metadata permissions (CVE-2026-122155 / USN-9759-1)
#   3. Dual-stack IPv6 & wildcard 0.0.0.0 listening sockets + firewall state
#   4. OpenSSH hybrid post-quantum key exchange (mlkem768x25519-sha256 / sntrup761x25519-sha512)
#
# Full guides & readiness checker:
#   https://privatebyte.com/blog/cve-2026-143532-linux-tcp-port-hijacking-kvm-isolation
#   https://privatebyte.com/blog/cve-2026-139281-linux-ipv6-firewall
#   https://privatebyte.com/blog/cve-2026-122155-ubuntu-cloud-init-usn-9759-1
#   https://privatebyte.com/post-quantum-checker

set -euo pipefail

RED='\033[0;31m'
YEL='\033[0;33m'
GRN='\033[0;32m'
DIM='\033[0;90m'
RST='\033[0m'

if [ ! -t 1 ]; then
  RED=''; YEL=''; GRN=''; DIM=''; RST=''
fi

hdr() { printf "\n=== %s ===\n" "$1"; }
ok()  { printf "${GRN}[OK]${RST}   %s\n" "$1"; }
wrn() { printf "${YEL}[WARN]${RST} %s\n" "$1"; }
bad() { printf "${RED}[FAIL]${RST} %s\n" "$1"; }
inf() { printf "${DIM}[INFO]${RST} %s\n" "$1"; }

printf "PrivateByte Linux VPS Read-Only Audit (Dec 2026)\n"
printf "Host: %s | Date: %s\n" "$(hostname 2>/dev/null || echo unknown)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# ---------------------------------------------------------------------------
# 1. OS, Kernel & Pending Reboot (CVE-2026-143532 & CVE-2026-139281)
# ---------------------------------------------------------------------------
hdr "1. Kernel & Distro Advisories (CVE-2026-143532 / CVE-2026-139281)"

OS_NAME="Unknown"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_NAME="${PRETTY_NAME:-$NAME}"
fi
KREL="$(uname -r)"
inf "OS: ${OS_NAME}"
inf "Running kernel (uname -r): ${KREL}"

if [ -f /var/run/reboot-required ]; then
  wrn "System has /var/run/reboot-required set. Installed kernel updates are NOT active until reboot."
else
  ok "No /var/run/reboot-required flag present."
fi

if command -v dpkg-query >/dev/null 2>&1; then
  inf "Installed linux-image packages (Debian/Ubuntu):"
  dpkg-query -W -f='  - ${Package}: ${Version}\n' 'linux-image-*' 2>/dev/null | grep -v ': $' | head -n 10 || true
  inf "Verify exact distro backport status (do not judge by uname -r alone):"
  inf "  Debian: https://security-tracker.debian.org/tracker/CVE-2026-143532"
  inf "  Debian: https://security-tracker.debian.org/tracker/CVE-2026-139281"
  inf "  Ubuntu: https://ubuntu.com/security/CVE-2026-139281"
elif command -v rpm >/dev/null 2>&1; then
  inf "Installed kernel RPMs:"
  rpm -q kernel 2>/dev/null | sed 's/^/  - /' || true
  if rpm -q --changelog "kernel-${KREL}" 2>/dev/null | grep -qi "CVE-2026-139281"; then
    ok "Booted RPM changelog references CVE-2026-139281."
  else
    wrn "CVE-2026-139281 not found in booted kernel RPM changelog (check vendor errata)."
  fi
  if rpm -q --changelog "kernel-${KREL}" 2>/dev/null | grep -qi "CVE-2026-143532"; then
    ok "Booted RPM changelog references CVE-2026-143532."
  else
    wrn "CVE-2026-143532 not found in booted kernel RPM changelog (check vendor errata)."
  fi
fi

inf "Upstream fixed baselines for CVE-2026-143532: 6.1.194, 6.6.164, 6.12.121, 6.18.67, 7.3.8, 7.4-rc4."

# ---------------------------------------------------------------------------
# 2. cloud-init (CVE-2026-122155 / USN-9759-1)
# ---------------------------------------------------------------------------
hdr "2. cloud-init Provisioning Hygiene (CVE-2026-122155 / USN-9759-1)"

if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W cloud-init >/dev/null 2>&1; then
  CI_VER="$(dpkg-query -W -f='${Version}' cloud-init 2>/dev/null || echo unknown)"
  inf "Installed cloud-init package: ${CI_VER}"
  if [ -r /run/cloud-init/ds-identify.log ] && grep -qi "OpenStack" /run/cloud-init/ds-identify.log 2>/dev/null; then
    wrn "OpenStack datasource detected in /run/cloud-init/ds-identify.log. Verify USN-9759-1 fixed version!"
  else
    ok "No OpenStack datasource signature found in /run/cloud-init/ds-identify.log (or log absent)."
  fi
elif command -v cloud-init >/dev/null 2>&1; then
  inf "cloud-init binary version: $(cloud-init --version 2>&1 | head -n 1)"
else
  ok "cloud-init is not installed on this host."
fi

WORLD_READABLE_CI=0
for p in /run/cloud-init/instance-data-sensitive.json /var/lib/cloud/instance/user-data.txt /var/lib/cloud/instance/user-data.txt.i; do
  if [ -e "$p" ]; then
    PERM="$(stat -c '%a' "$p" 2>/dev/null || stat -f '%Lp' "$p" 2>/dev/null || echo '')"
    if [ -n "$PERM" ] && [ "$((8#$PERM & 4))" -ne 0 ]; then
      bad "Sensitive cloud-init file is world-readable (mode ${PERM}): ${p}"
      WORLD_READABLE_CI=1
    else
      ok "Permissions restricted (mode ${PERM:-?}): ${p}"
    fi
  fi
done
if [ "$WORLD_READABLE_CI" -eq 0 ]; then
  ok "No world-readable sensitive cloud-init files detected in standard paths."
fi

# ---------------------------------------------------------------------------
# 3. IPv6 & Wildcard Socket Exposure + Firewall Checks
# ---------------------------------------------------------------------------
hdr "3. IPv6 & Wildcard Listening Sockets + Host Firewall"

if command -v ss >/dev/null 2>&1; then
  IPV6_COUNT="$(ss -tuln6 2>/dev/null | awk 'NR>1 && $5 !~ /^\[::1\]:/' | wc -l | tr -d ' ')"
  WILD4_COUNT="$(ss -tuln4 2>/dev/null | awk 'NR>1 && $5 ~ /^0\.0\.0\.0:/' | wc -l | tr -d ' ')"
  inf "Non-loopback IPv6 listeners: ${IPV6_COUNT} | Wildcard IPv4 (0.0.0.0) listeners: ${WILD4_COUNT}"
  if [ "${IPV6_COUNT:-0}" -gt 0 ]; then
    wrn "Review IPv6 listeners independently of IPv4 rules (CVE-2026-139281):"
    ss -tuln6 2>/dev/null | awk 'NR>1 && $5 !~ /^\[::1\]:/ {print "  - " $1 " " $5}' | head -n 15
  fi
else
  inf "ss command not available; skipping socket enumeration."
fi

if [ -r /etc/default/ufw ]; then
  if grep -q '^IPV6=yes' /etc/default/ufw; then
    ok "UFW has IPV6=yes enabled in /etc/default/ufw."
  else
    wrn "UFW exists, but IPV6=yes is NOT set in /etc/default/ufw."
  fi
fi

if command -v nft >/dev/null 2>&1; then
  inf "nftables is installed (run 'sudo nft list ruleset' as root to verify ip6/inet chains)."
fi

# ---------------------------------------------------------------------------
# 4. OpenSSH Hybrid Post-Quantum Key Exchange Readiness
# ---------------------------------------------------------------------------
hdr "4. OpenSSH Post-Quantum Key Exchange Readiness"

if command -v ssh >/dev/null 2>&1; then
  inf "OpenSSH client: $(ssh -V 2>&1)"
  KEX_LIST="$(ssh -Q kex 2>/dev/null || true)"
  if echo "$KEX_LIST" | grep -q 'mlkem768x25519-sha256'; then
    ok "OpenSSH supports NIST ML-KEM hybrid KEX (mlkem768x25519-sha256)."
  elif echo "$KEX_LIST" | grep -q 'sntrup761x25519-sha512'; then
    wrn "OpenSSH supports sntrup761x25519-sha512, but not mlkem768x25519-sha256 (consider OpenSSH 10.0+)."
  else
    bad "No post-quantum hybrid KEX algorithms found in 'ssh -Q kex'."
  fi
else
  inf "ssh client binary not found."
fi

printf "\nAudit complete (read-only). Full remediation guides & readiness checker:\n"
printf "  https://privatebyte.com/post-quantum-checker\n"
printf "  https://privatebyte.com/blog/cve-2026-143532-linux-tcp-port-hijacking-kvm-isolation\n"
printf "  https://privatebyte.com/blog/cve-2026-139281-linux-ipv6-firewall\n"
printf "  https://privatebyte.com/blog/cve-2026-122155-ubuntu-cloud-init-usn-9759-1\n"
